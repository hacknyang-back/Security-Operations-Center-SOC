"""상관분석·억제. 새 경보를 id 순으로 읽어 (1) 억제 규칙 적용 (2) 상관 규칙 평가 → 사건 생성/증거 추가.
Wazuh의 탐지는 건드리지 않는다: 억제된 경보도 events.db에 그대로 남고 조회할 수 있다."""
import logging
import sqlite3
import threading
import time

from . import auth, incidents, store
from .db import now_ms

log = logging.getLogger("hnsoc.correlate")
AUTH_FAIL = ("authentication_failed", "authentication_failures", "invalid_login", "win_authentication_failed")
_fail_sql = "(" + " OR ".join(f"rule_groups LIKE '%,{g},%'" for g in AUTH_FAIL) + ")"


def _groups(a):
    return (a["rule_groups"] or "").strip(",").split(",")


def _is_fail(a):
    return any(g in AUTH_FAIL for g in _groups(a))


def _host(a):
    """묶음 기준의 자산: (키, SQL 조건, 파라미터). 에이전트가 없는 Syslog 장비는 모두 agent 000으로 들어오므로 보낸 주소로 가른다."""
    if a["agent_id"] != "000":
        return a["agent_id"], "agent_id=?", [a["agent_id"]]
    dev = a["agent_name"] if a["agent_name"] == a["location"] else None
    return f"000@{dev}" if dev else "000", "agent_id=? AND agent_name IS ?", ["000", a["agent_name"]]


def _actor_key(a):
    """인증 계열의 묶음 기준: 출발지 IP 우선, 없으면 자산+사용자."""
    if a["src_ip"]:
        return f"ip:{a['src_ip']}", "src_ip=?", [a["src_ip"]]
    if a["user"]:
        host, cond, params = _host(a)
        return f"user:{host}/{a['user']}", f"{cond} AND user=?", params + [a["user"]]
    return None, None, None


def _rule_key(a):
    host, cond, params = _host(a)
    return f"agent:{host}/rule:{a['rule_id']}", f"{cond} AND rule_id=?", params + [a["rule_id"]]


def _host_key(a):
    host, cond, params = _host(a)
    return f"agent:{host}", cond, params


# 각 규칙: match(경보) → 평가 대상인가, key(경보) → (묶음 키, SQL 조건, 파라미터), members_sql → 같은 묶음의 구성원 조건
RULES = [
    {"id": "auth_bruteforce", "name": "반복 인증 실패", "window": 600, "threshold": 5,
     "desc": "같은 출발지 IP(없으면 자산+사용자)에서 10분 안에 인증 실패 경보 5건 이상",
     "match": _is_fail, "key": _actor_key, "members": _fail_sql},
    {"id": "auth_fail_then_success", "name": "인증 실패 뒤 성공", "window": 600, "threshold": 3,
     "desc": "같은 출발지 IP(없으면 자산+사용자)에서 10분 안에 인증 실패 3건 이상 뒤 인증 성공",
     "match": lambda a: "authentication_success" in _groups(a), "key": _actor_key, "members": _fail_sql,
     "include_trigger": True},
    {"id": "high_severity", "name": "고위험 단일 경보", "window": 1800, "threshold": 1,
     "desc": "rule.level 12 이상 경보 (같은 자산·규칙의 경보가 30분 안에 이어지면 한 사건으로 묶음)",
     "match": lambda a: (a["rule_level"] or 0) >= 12,
     "key": _rule_key, "members": "rule_level>=12"},
    # SCA(설정 점검) 결과는 뺀다: 점검 때마다 level 7 경보가 수십~수백 건 나오지만 침해 신호가 아니다(실데이터에서 확인)
    {"id": "host_multi_signal", "name": "한 자산의 다중 신호", "window": 900, "threshold": 3, "distinct": "rule_id",
     "desc": "같은 자산에서 15분 안에 level 7 이상인 서로 다른 규칙 3종 이상 (설정 점검 SCA 결과는 제외)",
     "match": lambda a: (a["rule_level"] or 0) >= 7 and "sca" not in _groups(a),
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
                 (s["src_ip"], (a["src_ip"],)), (s["user"], (a["user"],))]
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
            c, f"{r['name']} — {key.split(':', 1)[1]}", "correlation", "correlation", "automation",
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


def run_once(c, on_incident=None, limit=2000):
    """커서 이후의 새 경보를 처리한다. 처리한 경보 수를 돌려준다."""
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
    rows, stale = store.alerts_after(c, cursor, limit), set()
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
    from .webcore import get_db

    def hooks(c, iid):
        for name in ("soar", "ai"):
            mod = state.get(name + "_mod")
            if mod:
                mod.on_incident_created(c, iid)

    def loop():
        while True:
            try:
                n = run_once(get_db(), hooks)
            except Exception:
                log.exception("correlation cycle failed")
                n = 0
            time.sleep(1 if n >= 2000 else 5)
    threading.Thread(target=loop, daemon=True, name="correlate").start()
