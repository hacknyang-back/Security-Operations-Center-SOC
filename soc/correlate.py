"""상관분석·억제. 새 경보를 id 순으로 읽어 (1) 억제 규칙 적용 (2) 상관 규칙 평가 → 사건 생성/증거 추가.
Wazuh의 탐지는 건드리지 않는다: 억제된 경보도 events.db에 그대로 남고 조회할 수 있다."""
import logging
import sqlite3
import threading
import time

from . import auth, incidents, related, store
from .db import now_ms
from .normalize import same_ip
from .related import AUTH_FAIL, groups, is_fail
from .store import is_local, node

log = logging.getLogger("hnsoc.correlate")
_fail_sql = "(" + " OR ".join(f"rule_groups LIKE '%,{g},%'" for g in AUTH_FAIL) + ")"


def _actor_key(a):
    """인증 계열의 묶음 기준: 출발지 IP 우선, 없으면 자산+사용자. 127.0.0.1은 노드마다 있으므로 그 노드 안에서만 같은 출발지다."""
    host, cond, params = node(a)
    if a["src_ip"] and is_local(a["src_ip"]):
        return f"local:{host}/{a['src_ip']}", f"{cond} AND src_ip=?", params + [a["src_ip"]]
    if a["src_ip"]:
        return f"ip:{a['src_ip']}", "src_ip=?", [a["src_ip"]]
    if a["user"]:
        return f"user:{host}/{a['user']}", f"{cond} AND user=?", params + [a["user"]]
    return None, None, None


def _rule_key(a):
    host, cond, params = node(a)
    return f"agent:{host}/rule:{a['rule_id']}", f"{cond} AND rule_id=?", params + [a["rule_id"]]


def _host_key(a):
    host, cond, params = node(a)
    return f"agent:{host}", cond, params


# 각 규칙: match(경보) → 평가 대상인가, key(경보) → (묶음 키, SQL 조건, 파라미터), members_sql → 같은 묶음의 구성원 조건
RULES = [
    {"id": "auth_bruteforce", "name": "반복 인증 실패", "window": 600, "threshold": 5,
     "desc": "같은 출발지 IP(없으면 자산+사용자)에서 10분 안에 인증 실패 경보 5건 이상",
     "match": is_fail, "key": _actor_key, "members": _fail_sql},
    {"id": "auth_fail_then_success", "name": "인증 실패 뒤 성공", "window": 600, "threshold": 3,
     "desc": "같은 출발지 IP(없으면 자산+사용자)에서 10분 안에 인증 실패 3건 이상 뒤 인증 성공",
     "match": lambda a: "authentication_success" in groups(a), "key": _actor_key, "members": _fail_sql,
     "include_trigger": True},
    {"id": "high_severity", "name": "고위험 단일 경보", "window": 1800, "threshold": 1,
     "desc": "rule.level 12 이상 경보 (같은 자산·규칙의 경보가 30분 안에 이어지면 한 사건으로 묶음)",
     "match": lambda a: (a["rule_level"] or 0) >= 12,
     "key": _rule_key, "members": "rule_level>=12"},
    # SCA(설정 점검) 결과는 뺀다: 점검 때마다 level 7 경보가 수십~수백 건 나오지만 침해 신호가 아니다(실데이터에서 확인)
    {"id": "host_multi_signal", "name": "한 자산의 다중 신호", "window": 900, "threshold": 3, "distinct": "rule_id",
     "desc": "같은 자산에서 15분 안에 level 7 이상인 서로 다른 규칙 3종 이상 (설정 점검 SCA 결과는 제외)",
     "match": lambda a: (a["rule_level"] or 0) >= 7 and "sca" not in groups(a),
     "key": _host_key,
     "members": "rule_level>=7 AND ifnull(rule_groups,'') NOT LIKE '%,sca,%'"},
]


MEMBERS = 200      # 사건 하나를 판단할 때 읽는 최근 경보 수


def suppression_for(c, a, now=None):
    """경보에 맞는 유효한 억제 규칙(승인됨·기간 내). 조건 필드는 모두 AND, 비어 있으면 무시."""
    for s in c.execute("SELECT * FROM suppressions WHERE enabled=1 AND approved_by IS NOT NULL AND expires>?",
                       (now or now_ms(),)):
        # 자산 조건은 에이전트 번호나 자산 이름. 에이전트 없는 장비는 번호가 모두 000이라 이름(보낸 주소)으로만 하나를 가리킬 수 있다
        conds = [(s["rule_id"], (a["rule_id"],)), (s["agent_id"], (a["agent_id"], a["agent_name"])),
                 (same_ip(s["src_ip"]), (a["src_ip"],)), (s["user"], (a["user"],))]      # 예전 판이 ::ffff: 모양으로 저장한 주소도 맞게
        if any(want for want, _ in conds) and all(not want or want in got for want, got in conds):
            return s
    return None


def evaluate(c, a, stale=None):
    """경보 한 건을 상관 규칙에 대어 본다. 반환: 영향받은 사건 ID 목록.
    stale(집합)을 주면 이미 있던 사건의 위험 점수는 다시 계산하지 않고 거기에 적어 둔다. 점수는 증거 전체를 읽으므로
    경보마다 계산하면 한 출발지의 경보가 몰릴 때 증거 수의 제곱으로 느려진다(실측: 2,000건에 45초)."""
    hit = []
    for r in RULES:
        if not r["match"](a):
            continue
        key, cond, params = r["key"](a)
        if not key:
            continue
        lo = a["ts"] - r["window"] * 1000
        # 같은 규칙·묶음의 사건을 사람이 닫았으면 그 시각까지의 경보는 이미 판단한 것이다. 창에 남은 옛 경보로 닫자마자
        # 같은 사건이 다시 열리던 것(실데이터, STEP 04)을 막는다. 닫은 뒤의 경보는 기준을 처음부터 다시 채워야 한다.
        closed = c.execute("SELECT max(closed_at) FROM incidents WHERE corr_rule=? AND corr_key=? AND status='closed'",
                           (r["id"], key)).fetchone()[0]
        within, args = (f"FROM ev.events WHERE kind='alert' AND test=0 AND ts BETWEEN ? AND ? AND {cond} AND {r['members']}",
                        [max(lo, (closed or 0) + 1), a["ts"]] + params)
        members = c.execute(f"SELECT id, uid, rule_id {within} ORDER BY ts DESC LIMIT {MEMBERS}", args).fetchall()
        full = len(members) == MEMBERS
        # 억제된 경보는 근거에서 뺀다
        sup = {x["uid"] for x in c.execute(
            f"SELECT uid FROM alert_state WHERE suppressed_by IS NOT NULL AND uid IN ({','.join('?' * len(members))})",
            [m["uid"] for m in members])} if members else set()
        members = [m for m in members if m["uid"] not in sup]
        kind = r.get("distinct")
        n = len({m[kind] for m in members}) if kind else len(members)
        if kind and full and n < r["threshold"] and not any(m[kind] == a[kind] and m["id"] < a["id"] for m in members):
            # 한 규칙이 쏟아져 앞의 다른 규칙이 최근 200건 밖으로 밀렸을 수 있다. 종류마다 최신 1건씩 더 본다. 종류가 늘 수 있는 것은
            # 앞서 판단한 경보 가운데 없던 규칙이 왔을 때뿐이므로 그때만 창 전체를 읽는다(경보마다 읽으면 제곱으로 느려진다)
            have = {m["uid"] for m in members}
            members += [m for m in c.execute(
                f"SELECT id, uid, rule_id, max(ts) {within} AND uid NOT IN (SELECT uid FROM alert_state WHERE suppressed_by IS NOT NULL)"
                f" GROUP BY {kind}", args) if m["uid"] not in have]
            n = len({m[kind] for m in members})
        if n < r["threshold"]:
            continue
        uids = [m["uid"] for m in members] + ([a["uid"]] if r.get("include_trigger") else [])
        # 경보의 시간 창과 겹치는 사건만: 위쪽 경계가 없으면 옛 경보를 다시 볼 때 나중에 생긴 사건에 섞인다
        inc = c.execute("SELECT id FROM incidents WHERE corr_rule=? AND corr_key=? AND status!='closed' AND ifnull(last_event_ts,created)>=?"
                        " AND ifnull(first_event_ts,created)<=? ORDER BY id DESC LIMIT 1", (r["id"], key, lo, a["ts"] + r["window"] * 1000)).fetchone()
        new = inc is None
        iid = inc["id"] if inc else incidents.create(
            c, f"{r['name']} — {key.split(':', 1)[1][:120]}", "correlation", "correlation", "automation",
            corr_rule=r["id"], corr_key=key)
        defer = stale is not None and not new
        if defer:
            stale.add(iid)
        added, _ = incidents.add_evidence(c, iid, uids, "correlation", "automation", note=r["desc"], rescore=not defer)
        if new:
            incidents.tl(c, iid, "analysis", "correlation",
                         f"상관 규칙 '{r['name']}' 충족: {r['desc']} (관측 {n}건, 기준 {r['threshold']})", "automation")
            auth.audit(c, "correlation", "incident.create", iid, {"rule": r["id"], "key": key}, actor_type="automation")
            hit.append((iid, True))
        elif added:
            hit.append((iid, False))
    return hit


HOP_WINDOW = 1800_000   # ms. 침입 뒤 이 시간 안에 그 노드에서 나간 로그인을 같은 사건으로 본다
HOP_AGAIN = 600_000     # ms. 같은 (출발 노드, 도착 노드, 계정)의 로그인은 이만큼 지나야 다시 붙인다
HOP_MAX = 50            # 한 사건에 이렇게 붙이는 로그인 수. 배포 서버처럼 수십 대로 나가는 노드가 사건을 채우지 않게
HOP_FULL = f"노드 사이 이동으로 보이는 로그인이 {HOP_MAX}건을 넘어 더 붙이지 않습니다. 로그 탐색에서 직접 확인하세요."


class Hops:
    """로그인 성공의 출발지가 우리 노드이고, 그 노드의 침입 경보가 30분 안에 열린 사건에 연결돼 있으면 이 경보도 그 사건에 넣는다.
    출발지 주소가 노드마다 바뀌므로 위의 묶음 규칙으로는 이어지지 않는다. 넣은 로그인은 다시 그다음 노드로 이어지는 근거가 된다(related.DEPTH단계까지).
    한 주기(run_once) 동안만 쓴다. 증거는 새로 늘어난 것만 읽으므로 로그인마다 처음부터 다시 훑지 않는다."""

    def __init__(self, c, rows, agents):
        ts = [r["ts"] for r in rows]
        self.c, self.since = c, min(ts) - HOP_WINDOW * related.DEPTH
        self.addr = store.node_addresses(c, self.since, max(ts), agents)
        self.last, self.entries, self.done = 0, {}, {}    # entries: {노드: [(시각, 사건, 단계)]}, done: {사건: {(출발 노드, 도착 노드, 계정): 마지막 시각}}
        self.count = {}

    def _refresh(self):
        for r in self.c.execute("SELECT v.id, v.incident_id, v.note, e.ts, e.kind, e.rule_id, e.rule_level, e.rule_groups, e.src_ip, e.dst_ip, e.user, e.agent_id, e.agent_name, e.location"
                                " FROM evidence v JOIN incidents i ON i.id=v.incident_id AND i.status!='closed' JOIN ev.events e ON e.uid=v.event_uid"
                                " WHERE v.id>? AND v.event_ts>=? ORDER BY v.id", (self.last, self.since)).fetchall():
            self.last = r["id"]
            note = r["note"] or ""
            # 조회에서 붙은 것은 공격의 길로 붙은 것만 침입의 근거로 삼는다. 같은 계정이라 붙은 로그인은 관리자의 평소 로그인일 수 있다
            if note.startswith(related.NOTE) and not note.endswith((related.SOURCE, related.ONWARD, related.INBOUND)):
                continue
            if note.endswith(related.SOURCE) and any(not k.startswith("000@") for k in self.addr.get(r["src_ip"], ())):
                continue      # 우리 노드에서 나간 평소의 배포·백업 로그인이 섞인다
            depth = self._remember(r["incident_id"], r) if note == related.HOP_NOTE or note.endswith(related.ONWARD) else 0
            for key in related.entered(r, self.addr):
                self.entries.setdefault(key, []).append((r["ts"], r["incident_id"], depth))

    def _parents(self, a):
        """{사건: (단계, 출발 노드)}: 이 로그인의 출발지 노드에 30분 안의 침입 근거를 둔 사건들."""
        out, here = {}, node(a)[0]
        for key in related.owners(self.addr, a["src_ip"]):
            for ts, iid, depth in self.entries.get(key, ()) if key != here else ():
                if ts <= a["ts"] <= ts + HOP_WINDOW and depth < out.get(iid, (99,))[0]:
                    out[iid] = (depth, key)
        return out

    def _remember(self, iid, a, parent=None):
        depth, key = parent or self._parents(a).get(iid, (0, None))
        self.done.setdefault(iid, {})[key, node(a)[0], a["user"]] = a["ts"]
        return depth + 1

    def follow(self, a):
        """a를 넣은 사건 번호의 목록."""
        if not related.is_login(a) or a["src_ip"] not in self.addr:
            return []
        self._refresh()
        hit = []
        for iid, parent in self._parents(a).items():
            if parent[0] >= related.DEPTH or a["ts"] - self.done.get(iid, {}).get((parent[1], node(a)[0], a["user"]), -HOP_AGAIN) < HOP_AGAIN:
                continue
            if iid not in self.count:
                self.count[iid] = self.c.execute("SELECT count(*) FROM evidence WHERE incident_id=? AND note=?", (iid, related.HOP_NOTE)).fetchone()[0]
            if self.count[iid] >= HOP_MAX:
                if not self.c.execute("SELECT 1 FROM timeline WHERE incident_id=? AND body=?", (iid, HOP_FULL)).fetchone():
                    incidents.tl(self.c, iid, "analysis", "correlation", HOP_FULL, "automation")
                continue
            self._remember(iid, a, parent)
            self.count[iid] += 1
            if incidents.add_evidence(self.c, iid, [a["uid"]], "correlation", "automation", note=related.HOP_NOTE, rescore=False)[0]:
                incidents.tl(self.c, iid, "analysis", "correlation", related.HOP_NOTE, "automation", ref=a["uid"])
                hit.append(iid)
        return hit


def run_once(c, on_incident=None, limit=2000, agents=()):
    """커서 이후의 새 경보를 처리한다. agents는 Manager가 아는 노드의 주소(related.known_nodes). 처리한 경보 수를 돌려준다."""
    cursor = auth.setting(c, "corr_cursor")
    if cursor is None:  # 최초 실행: 과거 전체가 아니라 지금부터
        auth.set_setting(c, "corr_cursor", store.max_id(c))
        return 0
    last = store.max_id(c)
    if cursor > last:
        # events.db를 새로 만들었거나 soc.db만 복구했거나, 보존 정리가 가장 큰 번호의 행을 지웠다. 그대로 두면 새 번호가 커서를
        # 따라잡을 때까지 탐지가 조용히 멈춘다. 마지막으로 본 시각보다 뒤의 첫 경보부터 본다: 이미 본 경보로 사건이나 자동 대응을 다시 만들지 않는다.
        first = c.execute("SELECT min(id) FROM ev.events WHERE kind='alert' AND ts>?", (auth.setting(c, "corr_seen_ts") or 0,)).fetchone()[0]
        restart = first - 1 if first else last
        log.warning("event db is behind the correlation cursor (%s > %s); restarting at %s", cursor, last, restart)
        auth.audit(c, "correlation", "correlation.cursor_reset", None, {"cursor": cursor, "max_id": last, "restart": restart}, actor_type="automation")
        auth.set_setting(c, "corr_cursor", restart)
        cursor = restart
    rows, stale, hops = store.alerts_after(c, cursor, limit), set(), None
    for a in rows:
        if a["test"]:
            continue
        s = suppression_for(c, a)
        if s:
            if c.execute("INSERT INTO alert_state(uid,suppressed_by,updated) VALUES (?,?,?) ON CONFLICT(uid) DO UPDATE SET suppressed_by=excluded.suppressed_by"
                         " WHERE suppressed_by IS NOT excluded.suppressed_by", (a["uid"], s["id"], now_ms())).rowcount:
                c.execute("UPDATE suppressions SET hits=hits+1 WHERE id=?", (s["id"],))   # 같은 경보를 다시 처리해도 한 번만 센다
            continue
        try:
            hits = evaluate(c, a, stale)
            if related.is_login(a):
                hops = hops or Hops(c, rows, agents)      # 로그인 성공이 있는 주기에만 읽는다
                stale.update(hops.follow(a))
        except (ValueError, TypeError, KeyError, AttributeError) as e:
            # 형식이 비정상인 경보 한 건만 건너뛴다(감사 로그에 남김). DB 오류는 위로 올려 커서를 전진시키지 않고 재시도한다.
            log.exception("correlation skipped alert %s", a["uid"])
            auth.audit(c, "correlation", "correlation.skip", a["uid"], {"error": f"{type(e).__name__}: {e}"[:200]},
                       actor_type="automation")
            continue
        for iid, new in hits:
            if new and on_incident:
                try:
                    on_incident(c, iid)
                except Exception:
                    log.exception("on_incident hook failed for incident %s", iid)
    for iid in stale:
        try:
            incidents.score(c, iid)
        except sqlite3.Error:
            raise                      # DB 오류는 커서를 두고 다음 주기에 다시 한다
        except Exception:              # 점수 하나를 계산하지 못해도 그 뒤 경보의 탐지는 이어져야 한다
            log.exception("scoring incident %s failed", iid)
    if rows:
        auth.set_setting(c, "corr_seen_ts", max(auth.setting(c, "corr_seen_ts") or 0, max(a["ts"] for a in rows)))
        auth.set_setting(c, "corr_cursor", rows[-1]["id"])
    return len(rows)


def start(state):
    from .webcore import cfg, get_db

    def hooks(c, iid):
        for name in ("soar", "ai"):
            mod = state.get(name + "_mod")
            if mod:
                mod.on_incident_created(c, iid)

    def loop():
        while True:
            try:
                n = run_once(get_db(), hooks, agents=related.known_nodes(state.get("wazuh"), cfg))
            except Exception:
                log.exception("correlation cycle failed")
                n = 0
            time.sleep(1 if n >= 2000 else 5)
    threading.Thread(target=loop, daemon=True, name="correlate").start()
