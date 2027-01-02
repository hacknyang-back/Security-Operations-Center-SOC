"""상관분석·억제. 새 경보를 id 순으로 읽어 (1) 억제 규칙 적용 (2) 상관 규칙 평가 → 사건 생성/증거 추가.
Wazuh의 탐지는 건드리지 않는다: 억제된 경보도 events.db에 그대로 남고 조회할 수 있다."""
from collections import Counter
import logging
import sqlite3
import threading
import time

from . import auth, incidents, related, store, detection
from .db import now_ms
from .normalize import same_ip
from .related import AUTH_FAIL, SUCCESS_RULES, groups, is_fail, is_success
from .store import node, per_node

log = logging.getLogger("hnsoc.correlate")
_fail_sql = "(" + " OR ".join(f"rule_groups LIKE '%,{g},%'" for g in AUTH_FAIL) + ")"
_success_sql = "(rule_groups LIKE '%,authentication_success,%' OR rule_id IN (" + ",".join(f"'{x}'" for x in SUCCESS_RULES) + "))"


def _actor_key(a):
    """인증 계열의 묶음 기준: 출발지 IP 우선, 없으면 자산+사용자. 노드마다 따로 있는 주소(127.0.0.1, 링크로컬, 도커 다리)는 그 노드 안에서만 같은 출발지다."""
    host, cond, params = node(a)
    if a["src_ip"] and per_node(a["src_ip"]):
        return f"local:{host}/{a['src_ip']}", f"{cond} AND src_ip=?", params + [a["src_ip"]]
    if a["src_ip"]:
        return f"ip:{a['src_ip']}", "src_ip=?", [a["src_ip"]]
    return _user_key(a)


def _user_key(a):
    host, cond, params = node(a)
    return (f"user:{host}/{a['user']}", f"{cond} AND user=?", params + [a["user"]]) if a["user"] else (None, None, None)


def _rule_key(a):
    host, cond, params = node(a)
    return f"agent:{host}/rule:{a['rule_id']}", f"{cond} AND rule_id=?", params + [a["rule_id"]]


def _host_key(a):
    host, cond, params = node(a)
    return f"agent:{host}", cond, params


def _few_successes(c, a, members, lo, at):
    """그 출발지에서 성공한 로그인이 드문가."""
    _, cond, params = _actor_key(a)
    good = c.execute(f"SELECT count(*) FROM ev.events e WHERE kind='alert' AND test=0 AND ts BETWEEN ? AND ? AND {cond} AND {_success_sql}", [lo, at] + params).fetchone()[0]
    return good * 4 <= len(members)


def _not_just_an_update(c, a, members, lo, at):
    """패키지 설치·삭제와 그 때문에 바뀐 파일만으로는 규칙 서너 가지가 한꺼번에 울린다(2902, 2904, 550). 다른 신호가 하나라도 있으면 예전처럼 센다."""
    return any(not {"dpkg", "yum", "syscheck"} & set(groups(m)) for m in members)


def _sparse_key(a):
    # Deliberately narrower than multi-host volume correlation.
    return ("sparse:"+str((a["agent_id"],a["agent_name"],a["src_ip"])),
            "agent_id=? AND agent_name=? AND src_ip=?", [a["agent_id"],a["agent_name"],a["src_ip"]])


def _irregular(c, a, members, lo, at):
    if len(members) == MEMBERS or not detection.sparse(members):      # 200건에서 잘렸으면 앞부분을 보지 못했다: 드문 시도가 아니다
        return False
    _,cond,args = _sparse_key(a)
    return not c.execute(f"SELECT 1 FROM ev.events WHERE {cond} AND test=0 AND kind='alert' "
                         f"AND ts BETWEEN ? AND ? AND {_success_sql} LIMIT 1",[*args,lo,at]).fetchone()


def _distributed_key(a):
    # A separate namespace prevents joining this hypothesis to a ten-minute burst.
    # 같은 이름을 root, Root, ROOT로 바꿔 보내도 한 계정이다. 색인을 쓰려고 흔한 네 가지 모양만 찾는다
    host, cond, args = node(a)
    u = a["user"]
    same = sorted({u, u.lower(), u.upper(), u.capitalize()})
    return (f"distributed:user:{host}/{u.casefold()}", f"{cond} AND user IN ({','.join('?' * len(same))}) AND agent_name=?", [*args, *same, a["agent_name"]])


def _repeated(c, where, args):
    """두 번 이상 시도한 출발지. 경보 수가 아니라 시도 수로 센다. 2분 넘게 이어졌거나 200건이 넘으면 읽어 볼 것도 없이 여러 번이다:
    한 출발지가 이름을 수만 개 바꿔 가며 보낸 것을 경보마다 모두 읽으면 탐지 전체가 밀린다."""
    many, few = set(), []
    for ip, n, first, final in c.execute(f"SELECT src_ip, count(*), min(ts), max(ts) {where} GROUP BY src_ip HAVING count(*)>1", args).fetchall():
        if n > MEMBERS or final - first > detection.ATTEMPT_MS:
            many.add(ip)
        else:
            few.append(ip)
    if few:
        rows = [dict(r) for r in c.execute(f"SELECT rule_id, src_ip, user, program, ts {where} AND src_ip IN ({','.join('?' * len(few))})", [*args, *few])]
        n = Counter(t["src_ip"] for t in detection.attempts(rows))
        many |= {ip for ip, k in n.items() if k > 1}
    return many


def _distributed(c, a, members, lo, at):
    # Exclude scheduled work and dense retries. A positive observation is a
    # reason for review, not a verdict about the owner of an address.
    tries = detection.attempts(members)
    times = [t["ts"] for t in tries]
    if len(tries) < BY_ID["auth_distributed"]["threshold"]:
        return False
    gaps = [y-x for x, y in zip(times, times[1:])]
    if (times[-1]-times[0] < 3600000 or min(gaps) < 180000
            or max(gaps) > 3600000 or max(gaps)-min(gaps) < 300000 or len({t["src_ip"] for t in tries}) != len(tries)):
        return False
    _, cond, args = _distributed_key(a)
    return not c.execute(f"SELECT 1 FROM ev.events e WHERE kind='alert' AND test=0 AND {cond} "
                         f"AND ts BETWEEN ? AND ? AND {_success_sql} LIMIT 1", [*args,lo,at]).fetchone()


# 각 규칙: match(경보) → 평가 대상인가, key(경보) → (묶음 키, SQL 조건, 파라미터), members → 같은 묶음의 구성원 조건
# distinct: 건수가 아니라 이 칸의 서로 다른 값을 센다. fresh: 다른 사건에 이미 들어간 경보는 세지 않는다. ok: 센 것을 마지막으로 한 번 더 본다
RULES = [
    {"id": "auth_bruteforce", "name": "반복 인증 실패", "window": 600, "threshold": 5,
     "desc": "같은 출발지 IP(없으면 자산+사용자)에서 10분 안에 인증 실패 경보 5건 이상",
     "match": is_fail, "key": _actor_key, "members": _fail_sql},
    {"id": "auth_fail_then_success", "name": "인증 실패 뒤 성공", "window": 600, "threshold": 3,
     "desc": "같은 출발지 IP(없으면 자산+사용자)에서 10분 안에 인증 실패 3건 이상 뒤 인증 성공",
     "match": lambda a: "authentication_success" in groups(a) or is_success(a), "key": _actor_key, "members": _fail_sql, "trigger": _success_sql},
    {"id": "auth_slow", "name": "천천히 이어진 인증 실패", "window": 86400, "threshold": 25, "fresh": True,
     # 25: 한 시간마다 도는 작업이 틀린 비밀번호로 하루 종일 돌면 24건이다. 성공이 섞이면 뺀다: 여러 사람이 함께 쓰는 주소(회사 공유기)는 틀리는 사람보다 들어가는 사람이 많다
     "desc": "같은 출발지 IP(없으면 자산+사용자)에서 24시간 안에 인증 실패 25건 이상 (성공이 실패의 1/4보다 많은 출발지는 제외)",
     "match": is_fail, "key": _actor_key, "members": _fail_sql, "ok": _few_successes},
    {"id": "auth_many_sources", "name": "여러 주소에서 한 계정에 인증 실패", "window": 600, "threshold": 10, "distinct": "src_ip", "fresh": True,
     "desc": "같은 자산의 같은 계정에 10분 안에 서로 다른 출발지 10곳 이상에서 인증 실패",
     "match": lambda a: is_fail(a) and bool(a["src_ip"]), "key": _user_key, "members": _fail_sql + " AND src_ip IS NOT NULL"},
    {"id": "auth_distributed", "name": "장시간 분산 인증 실패 · 조사 후보", "window": 86400,
     "threshold": 12, "fresh": True, "attempts": True,
     "desc": "24시간 안에 한 자산·계정에서 1시간 이상 서로 다른 출발지 12곳 이상, 각 1회 시도, 간격 3~60분·편차 5분 이상, 성공 관측 없음 (2분 안의 같은 출발지·계정 경보는 시도 1회)",
     "match": lambda a: is_fail(a) and a["rule_id"] in detection.SSH_FAILURES and
                  all(a[k] for k in ("src_ip", "user", "agent_id", "agent_name")),
     "key": _distributed_key, "members": _fail_sql + " AND src_ip IS NOT NULL AND rule_id IN ('5710','5716','5760')",
     "ok": _distributed},
    {"id": "high_severity", "name": "고위험 단일 경보", "window": 1800, "threshold": 1,
     "desc": "rule.level 12 이상 경보 (같은 자산·규칙의 경보가 30분 안에 이어지면 한 사건으로 묶음)",
     "match": lambda a: (a["rule_level"] or 0) >= 12,
     "key": _rule_key, "members": "rule_level>=12"},
    # SCA(설정 점검) 결과는 뺀다: 점검 때마다 level 7 경보가 수십~수백 건 나오지만 침해 신호가 아니다(실데이터에서 확인)
    {"id": "host_multi_signal", "name": "한 자산의 다중 신호", "window": 900, "threshold": 3, "distinct": "rule_id",
     "desc": "같은 자산에서 15분 안에 level 7 이상인 서로 다른 규칙 3종 이상 (설정 점검 SCA 결과는 제외, 패키지와 파일 변경만 있는 것도 제외)",
     "match": lambda a: (a["rule_level"] or 0) >= 7 and "sca" not in groups(a),
     "key": _host_key, "ok": _not_just_an_update,
     "members": "rule_level>=7 AND ifnull(rule_groups,'') NOT LIKE '%,sca,%'"},
    {"id": "auth_sparse", "name": "비정기적인 미등록 계정 시도 · 조사 후보", "window":86400,
     "threshold":3, "fresh":True, "attempts":True, "desc":"한 자산·출발지에서 24시간 안에 없는 계정 3개 이상, 간격 불규칙, 성공 관측 없음 (2분 안의 같은 계정 경보는 시도 1회)",
     "match": lambda a: a["rule_id"] in detection.SSH_FAILURES and is_fail(a) and all(a[k] for k in ("src_ip","user","agent_id","agent_name")),
     "key":_sparse_key, "members":_fail_sql, "ok":_irregular},
]
AUTH = [r["id"] for r in RULES if r["id"].startswith("auth_")]      # 같은 출발지의 인증 계열은 한 공격이다
_AUTH_IN = "corr_rule IN (" + ",".join(f"'{x}'" for x in AUTH) + ")"
BY_ID = {r["id"]: r for r in RULES}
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


def evaluate(c, a, stale=None, seen=None):
    """경보 한 건을 상관 규칙에 대어 본다. 반환: 영향받은 사건 [(번호, 새로 알려야 하는가)].
    stale(집합)을 주면 이미 있던 사건의 위험 점수는 다시 계산하지 않고 거기에 적어 둔다. 점수는 증거 전체를 읽으므로
    경보마다 계산하면 한 출발지의 경보가 몰릴 때 증거 수의 제곱으로 느려진다(실측: 2,000건에 45초).
    seen은 지금까지 본 가장 늦은 경보의 시각이다. 이보다 이른 경보는 순서가 바뀌어 늦게 온 것이므로, 먼저 와 있던 뒤쪽 경보에서 끝나는 창도 본다."""
    hit = []
    for r in RULES:
        if r["match"](a):
            key, cond, params = r["key"](a)
            if not key or r.get("fresh") and _taken(c, a, r):
                continue
            late = seen is not None and a["ts"] < seen
            if late and r["id"] in ("auth_sparse", "auth_distributed"):
                # Judge the full known sequence before accepting a shorter prefix.
                # One attempt is several alerts, so a 25th attempt can be far beyond the 24th alert.
                after = _later(c, r, a, cond, params, r["members"], MEMBERS)
                got = _judge(c, r, a, after[-1] if after else a, key, cond, params, stale)
            else:
                got = _judge(c, r, a, a, key, cond, params, stale)
                if late and got is None:
                    for b in _later(c, r, a, cond, params, r["members"]):
                        got = _judge(c, r, a, b, key, cond, params, stale)
                        if got:
                            break
        elif r.get("trigger") and seen is not None and a["ts"] < seen and is_fail(a):      # 성공이 먼저 오고 그 앞의 실패가 늦게 왔다
            key, cond, params = r["key"](a)
            got = None
            for b in _later(c, r, a, cond, params, r["trigger"], 10) if key else ():
                got = got or _judge(c, r, a, b, key, cond, params, stale)
        else:
            continue
        if got:
            hit.append(got)
    return hit


def _taken(c, a, r):
    """앞의 다른 규칙이 이미 사건에 넣은 경보인가. 창이 하루인 규칙이 그런 경보마다 하루치를 읽지 않게 먼저 본다."""
    return c.execute("""SELECT 1 FROM alert_state s JOIN incidents i ON i.id=s.incident_id
                      WHERE s.uid=? AND i.corr_rule IS NOT ? AND NOT
                      (?='auth_slow' AND i.corr_rule IS 'auth_sparse' AND i.status IN ('new','investigating'))""",
                     (a["uid"],r["id"],r["id"])).fetchone()


def _later(c, r, a, cond, params, members, limit=None):
    """a보다 뒤의 시각이지만 먼저 처리한 같은 묶음의 경보. a가 든 창은 이 가운데 하나에서 끝난다: 기준이 N이면 바로 뒤 N-1건까지만 보면 된다."""
    kind = r.get("distinct")
    n = limit or min(r["threshold"] - 1, 10)
    if not n:
        return []
    return c.execute(f"SELECT *{', min(ts)' if kind else ''} FROM ev.events e WHERE kind='alert' AND test=0 AND ts>? AND ts<=? AND id<? AND {cond} AND {members}"
                     f"{' GROUP BY ' + kind if kind else ''} ORDER BY ts LIMIT ?", [a["ts"], a["ts"] + r["window"] * 1000, a["id"], *params, n]).fetchall()


def _judge(c, r, a, end, key, cond, params, stale):
    """end의 시각에서 끝나는 창으로 규칙 r을 판단한다. a는 지금 온 경보(end와 다르면 늦게 온 것). 기준에 못 미치면 None."""
    at, lo = end["ts"], end["ts"] - r["window"] * 1000
    auth_rule = r["id"] in AUTH
    # 같은 묶음의 사건을 사람이 닫았으면 그 시각까지의 경보는 이미 판단한 것이다. 창에 남은 옛 경보로 닫자마자
    # 같은 사건이 다시 열리던 것(실데이터, STEP 04)을 막는다. 닫은 뒤의 경보는 기준을 처음부터 다시 채워야 한다.
    # '실패 뒤 성공'은 두드리기만 하던 사건을 닫은 것과 상관없이 본다: 닫은 사람은 아직 들어온 것을 보지 못했다
    family = auth_rule and not r.get("trigger")
    closed = c.execute(f"SELECT max(closed_at) FROM incidents WHERE {_AUTH_IN if family else 'corr_rule=?'} AND corr_key=? AND status='closed'",
                       ([] if family else [r["id"]]) + [key]).fetchone()[0]
    lo = max(lo, (closed or 0) + 1)
    # 억제된 경보는 근거에서 뺀다. 200건을 고른 뒤에 빼면 억제된 것이 쏟아질 때 진짜 근거가 밀려난다. 아직 처리하지 않은 뒤쪽 줄(id)도 세지 않는다: 억제할 것인지 아직 모른다
    old = f"distributed:{_user_key(a)[0]}" if r["id"] == "auth_distributed" else key      # v1.5.0은 계정 이름의 대소문자를 그대로 적었다
    own = c.execute("SELECT id FROM incidents WHERE corr_rule=? AND corr_key IN (?,?) AND status!='closed' AND ifnull(last_event_ts,created)>=?"
                    " AND ifnull(first_event_ts,created)<=? ORDER BY id DESC LIMIT 1", (r["id"], key, old, lo, at + r["window"] * 1000)).fetchone()
    # A sparse review may later cross the ordinary volume threshold. Keep its evidence
    # eligible on the same asset and upgrade that one open incident in place.
    candidate = None
    if not own and r["id"] in ("auth_slow","auth_bruteforce","auth_fail_then_success") and a["src_ip"]:
        sparse_key = _sparse_key(a)[0]
        candidate = c.execute("""SELECT id FROM incidents WHERE corr_rule='auth_sparse' AND corr_key=?
                     AND status IN ('new','investigating') AND last_event_ts>=? AND first_event_ts<=?
                     ORDER BY id DESC LIMIT 1""",(sparse_key,max(at-86400000,(closed or 0)+1),at)).fetchone()
        if candidate:
            own=candidate
    taken = f"OR (s.incident_id IS NOT NULL AND s.incident_id IS NOT {own['id'] if own else 'NULL'})" if r.get("fresh") else ""
    if taken and r["id"] in ("auth_slow", "auth_many_sources"):
        # '드문 시도' 후보가 먼저 모아 둔 경보도 그대로 센다. 그 규칙이 없을 때와 같은 수에서 울려야 한다.
        # 사람이 그 사건을 닫거나 격리로 둔 것은 이미 판단한 것이므로 세지 않는다
        taken = taken[:-1] + (" AND NOT EXISTS (SELECT 1 FROM evidence v JOIN incidents i ON i.id=v.incident_id WHERE v.incident_id=s.incident_id AND v.event_uid=s.uid"
                              f" AND i.status IN ('new','investigating') AND v.note='{BY_ID['auth_sparse']['desc']}'))")
    within, args = (f"FROM ev.events e WHERE kind='alert' AND test=0 AND ts BETWEEN ? AND ? AND id<=? AND {cond} AND {r['members']}"
                    f" AND NOT EXISTS (SELECT 1 FROM alert_state s WHERE s.uid=e.uid AND (s.suppressed_by IS NOT NULL {taken}))",
                    [lo, at, max(a["id"], end["id"])] + params)
    if r.get("fresh") and c.execute("SELECT 1 FROM alert_state WHERE uid=? AND incident_id IS NOT NULL AND incident_id IS NOT ?", (a["uid"], own and own["id"])).fetchone():
        return None      # 앞의 규칙이 이미 사건에 넣었다
    members = c.execute(f"SELECT id, uid, rule_id, src_ip, rule_groups, user, program, ts {within} ORDER BY ts DESC LIMIT {MEMBERS}", args).fetchall()
    if r.get("attempts"):
        members = [dict(m) for m in members]
    if r["id"] == "auth_distributed" and len(members) >= r["threshold"]:
        # One attempt per source on the asset across accounts. Otherwise an
        # account rotation by a single origin contaminates a distributed case.
        _, asset, asset_args = node(a)
        sources = sorted({m["src_ip"] for m in members})
        repeated = _repeated(c,
            f"FROM ev.events e WHERE {asset} AND agent_name=? AND kind='alert' "
            f"AND test=0 AND ts BETWEEN ? AND ? AND id<=? AND {_fail_sql} "
            f"AND src_ip IN ({','.join('?' * len(sources))})",
            [*asset_args, a["agent_name"],lo,at,max(a["id"],end["id"]),*sources])
        members = [m for m in members if m["src_ip"] not in repeated]
        if a["src_ip"] in repeated or end["src_ip"] in repeated:
            return None
    kind = r.get("distinct")
    n = len({m[kind] for m in members}) if kind else len(detection.attempts(members)) if r.get("attempts") else len(members)
    if kind and len(members) == MEMBERS and n < r["threshold"] and not any(m[kind] == a[kind] and m["id"] < a["id"] for m in members):
        # 한 규칙이 쏟아져 앞의 다른 규칙이 최근 200건 밖으로 밀렸을 수 있다. 종류마다 최신 1건씩 더 본다. 종류가 늘 수 있는 것은
        # 앞서 판단한 경보 가운데 없던 규칙이 왔을 때뿐이므로 그때만 창 전체를 읽는다(경보마다 읽으면 제곱으로 느려진다)
        have = {m["uid"] for m in members}
        members += [m for m in c.execute(f"SELECT id, uid, rule_id, src_ip, rule_groups, max(ts) {within} GROUP BY {kind}", args) if m["uid"] not in have]
        n = len({m[kind] for m in members})
    if n < r["threshold"] or r.get("ok") and not r["ok"](c, a, members, lo, at):
        return None
    if r["id"] == "auth_many_sources":
        # Keep a source with its own three-failure sequence separate from
        # scattered one-off retries. Never discard the ten-source signal.
        counts = Counter(m["src_ip"] for m in members)
        # Out-of-order arrival: the third attempt may already be known beyond
        # this event-time boundary. Do not count it toward the threshold.
        later = c.execute(f"SELECT src_ip FROM ev.events e WHERE kind='alert' AND test=0 "
                          f"AND id<? AND ts>? AND ts<=? AND {cond} AND {r['members']} "
                          "AND NOT EXISTS (SELECT 1 FROM alert_state s WHERE s.uid=e.uid "
                          "AND s.suppressed_by IS NOT NULL) ORDER BY ts LIMIT ?",
                          [a["id"],at,at+600000,*params,MEMBERS]).fetchall()
        counts.update(row[0] for row in later if row[0] in counts)
        single = {ip for ip, count in counts.items() if count < 3}
        if len(single) >= r["threshold"] - 1 and len(single) < len(counts):
            members = [m for m in members if m["src_ip"] in single]
        if own and a["ts"] == at and c.execute(
                "SELECT 1 FROM incidents WHERE id=? AND last_event_ts<?",
                (own["id"], at - 300000)).fetchone() and c.execute(
                "SELECT 1 FROM incidents WHERE corr_rule='auth_distributed' AND corr_key IN (?,?) "
                "AND status IN ('new','investigating') AND last_event_ts BETWEEN ? AND ?",
                (_distributed_key(a)[0], f"distributed:{_user_key(a)[0]}", at-86400000, at)).fetchone():
            return None
    if candidate:
        c.execute("UPDATE incidents SET corr_rule=?,corr_key=?,title=? WHERE id=?",
                  (r["id"],key,incidents.mask(_title(r,key))[0],candidate["id"]))
        incidents.tl(c,candidate["id"],"analysis","correlation",r["name"],"automation")
    uids = [m["uid"] for m in members] + [a["uid"], end["uid"]]
    if candidate:      # 이제 이 경보들의 까닭은 드문 시도가 아니라 이 규칙이다
        c.executemany("UPDATE evidence SET note=? WHERE incident_id=? AND event_uid=? AND note=?",
                      [(r["desc"], candidate["id"], u, BY_ID["auth_sparse"]["desc"]) for u in uids])
    if r["id"] == "auth_many_sources":
        uids = [m["uid"] for m in members]  # triggering row can itself be ambiguous
    join = None if own or not auth_rule else c.execute(      # 같은 출발지의 인증 계열 사건이 열려 있으면 거기에 잇는다. 사람이 '격리됨'으로 둔 것은 건드리지 않는다: 그 뒤의 일은 새로 알려야 한다
        f"SELECT id, corr_rule FROM incidents WHERE {_AUTH_IN} AND corr_key=? AND status IN ('new','investigating') AND ifnull(last_event_ts,created)>=?"
        " AND ifnull(first_event_ts,created)<=? ORDER BY id DESC LIMIT 1", (key, lo, at + r["window"] * 1000)).fetchone()
    if not own and not auth_rule and _covered(c, a, uids):
        return None
    new = not own and not join
    iid = own["id"] if own else join["id"] if join else incidents.create(
        c, _title(r, key), "correlation", "correlation", "automation", corr_rule=r["id"], corr_key=key)
    defer = stale is not None and not new
    if defer:
        stale.add(iid)
    added, _ = incidents.add_evidence(c, iid, uids, "correlation", "automation", note=r["desc"], rescore=not defer)
    worse = bool(join) and r["id"] == "auth_fail_then_success"      # 두드리기만 하던 출발지가 들어왔다: 사건의 이름을 바꾸고 새 사건처럼 다시 알린다
    if new or worse:
        if worse:
            c.execute("UPDATE incidents SET corr_rule=?, title=?, updated=? WHERE id=?", (r["id"], incidents.mask(_title(r, key))[0], now_ms(), iid))
        incidents.tl(c, iid, "analysis", "correlation",
                     f"상관 규칙 '{r['name']}' 충족: {r['desc']} (관측 {n}건{' 시도' if r.get('attempts') else ''}, 기준 {r['threshold']})", "automation")
        auth.audit(c, "correlation", "incident.create" if new else "incident.escalate", iid, {"rule": r["id"], "key": key}, actor_type="automation")
        return iid, True
    return (iid, False) if added else None


def _title(r, key):
    return f"{r['name']} — {key.split(':', 1)[1][:120]}"


def _covered(c, a, uids):
    """이 경보들이 모두 열린 인증 계열 사건 하나에 이미 들어 있는가. 같은 공격의 같은 경보로 사건을 하나 더 만들지 않는다
    (무차별 대입 하나가 '반복 실패', '실패 뒤 성공', '고위험 경보', '다중 신호'의 네 사건이 됐다)."""
    want = set(uids)
    for (iid,) in c.execute(f"SELECT v.incident_id FROM evidence v JOIN incidents i ON i.id=v.incident_id WHERE v.event_uid=? AND i.status IN ('new','investigating') AND i.{_AUTH_IN}", (a["uid"],)).fetchall():
        if c.execute(f"SELECT count(*) FROM evidence WHERE incident_id=? AND event_uid IN ({','.join('?' * len(want))})", [iid, *want]).fetchone()[0] == len(want):
            return True
    return False


CURSOR_STEP = 5000
CHAIN_LIMIT = 6
HOP_WINDOW = 1800_000   # ms. 침입 뒤 이 시간 안에 그 노드에서 나간 로그인을 같은 사건으로 본다
HOP_AGAIN = 600_000     # ms. 같은 (출발 노드, 도착 노드, 계정)의 로그인은 이만큼 지나야 다시 붙인다
HOP_MAX = 50            # 한 사건에 이렇게 붙이는 로그인 수. 배포 서버처럼 수십 대로 나가는 노드가 사건을 채우지 않게
HOP_FULL = f"노드 사이 이동으로 보이는 로그인이 {HOP_MAX}건을 넘어 더 붙이지 않습니다. 로그 탐색에서 직접 확인하세요."


class Hops:
    """로그인 성공의 출발지가 우리 노드이고, 그 노드의 침입 경보가 30분 안에 열린 사건에 연결돼 있으면 이 경보도 그 사건에 넣는다.
    출발지 주소가 노드마다 바뀌므로 위의 묶음 규칙으로는 이어지지 않는다. 넣은 로그인은 다시 그다음 노드로 이어지는 근거가 된다(기본 3단계, 계정이 이어지는 단순 경로는 최대 6단계).
    한 주기(run_once) 동안만 쓴다. 증거는 새로 늘어난 것만 읽으므로 로그인마다 처음부터 다시 훑지 않는다."""

    def __init__(self, c, rows, agents, seen=0):
        ts = [r["ts"] for r in rows]
        self.c, self.since = c, min(ts) - HOP_WINDOW * CHAIN_LIMIT
        self.addr = store.node_addresses(c, self.since, max(*ts, min(seen, max(ts) + HOP_WINDOW * CHAIN_LIMIT)), agents)
        self.last, self.entries, self.done = 0, {}, {}    # entries: {노드: [(시각, 사건, 단계)]}, done: {사건: {(출발 노드, 도착 노드, 계정): 마지막 시각}}
        self.count = {}

    def _refresh(self):
        for r in self.c.execute("SELECT v.id, v.incident_id, v.note, e.ts, e.kind, e.rule_id, e.rule_level, e.rule_groups, e.src_ip, e.dst_ip, e.user, e.agent_id, e.agent_name, e.location"
                                " FROM evidence v JOIN incidents i ON i.id=v.incident_id AND i.status!='closed' JOIN ev.events e ON e.uid=v.event_uid"
                                " WHERE v.id>? AND v.event_ts>=? AND v.event_ts=e.ts AND v.snapshot=e.raw AND e.test=0 ORDER BY v.id", (self.last, self.since)).fetchall():
            self.last = r["id"]
            note = r["note"] or ""
            # 조회에서 붙은 것은 공격의 길로 붙은 것만 침입의 근거로 삼는다. 같은 계정이라 붙은 로그인은 관리자의 평소 로그인일 수 있다
            if note.startswith(related.NOTE) and not note.endswith((related.SOURCE, related.ONWARD, related.INBOUND)):
                continue
            if note.endswith(related.SOURCE) and any(not k.startswith("000@") for k in self.addr.get(r["src_ip"], ())):
                continue      # 우리 노드에서 나간 평소의 배포·백업 로그인이 섞인다
            iid = r["incident_id"]
            if note == related.HOP_NOTE or note.endswith(related.ONWARD):
                parent = self._parents(r).get(iid)
                if not parent:
                    continue   # an orphaned hop cannot become a fresh point of entry
                depth, source, path, account = parent
                self.done.setdefault(iid, {})[source, node(r)[0], r["user"]] = r["ts"]
                depth += 1
            else:
                depth, path = 0, ()
                account = r["user"] if related.is_login(r) else None
            for key in related.entered(r, self.addr):
                self.entries.setdefault(key, []).append((r["ts"], iid, depth, path+(key,), account))

    def _parents(self, a):
        """Prefer a continuing login chain over an unrelated alert on the same host."""
        out, here = {}, node(a)[0]
        for key in related.owners(self.addr, a["src_ip"]):
            for ts, iid, depth, path, account in self.entries.get(key, ()) if key != here else ():
                if not ts <= a["ts"] <= ts + HOP_WINDOW or depth >= CHAIN_LIMIT:
                    continue
                same = account if account and account == a["user"] else None
                if depth >= related.DEPTH and (not same or here in path or len(set(path)) != len(path)):
                    continue
                old = out.get(iid)
                if not old or (not same, depth) < (not old[3], old[0]):
                    out[iid] = (depth, key, path, same)
        if any(p[3] for p in out.values()):
            return {iid:p for iid,p in out.items() if p[3]}
        return out

    def follow(self, a):
        """a를 넣은 사건 번호의 목록."""
        if not related.is_login(a) or a["src_ip"] not in self.addr:
            return []
        self._refresh()
        hit = []
        for iid, parent in self._parents(a).items():
            if a["ts"] - self.done.get(iid, {}).get((parent[1], node(a)[0], a["user"]), -HOP_AGAIN) < HOP_AGAIN:
                continue
            if iid not in self.count:
                self.count[iid] = self.c.execute("SELECT count(*) FROM evidence WHERE incident_id=? AND note=?", (iid, related.HOP_NOTE)).fetchone()[0]
            if self.count[iid] >= HOP_MAX:
                if not self.c.execute("SELECT 1 FROM timeline WHERE incident_id=? AND body=?", (iid, HOP_FULL)).fetchone():
                    incidents.tl(self.c, iid, "analysis", "correlation", HOP_FULL, "automation")
                continue
            self.count[iid] += 1
            if incidents.add_evidence(self.c, iid, [a["uid"]], "correlation", "automation", note=related.HOP_NOTE, rescore=False)[0]:
                incidents.tl(self.c, iid, "analysis", "correlation", related.HOP_NOTE, "automation", ref=a["uid"])
                hit.append(iid)
        return hit


    def again(self, since, last):
        """침입의 근거가 늦게 왔다: 먼저 처리한 그 뒤의 로그인을 시각 순서로 다시 대어 본다."""
        if not self.addr:
            return []
        rows = self.c.execute(f"SELECT {store.COLS} FROM ev.events e WHERE kind='alert' AND test=0 AND id<=? AND ts BETWEEN ? AND ? AND {_success_sql}"
                              f" AND src_ip IN ({','.join('?' * len(self.addr))}) AND NOT EXISTS (SELECT 1 FROM alert_state s WHERE s.uid=e.uid AND s.suppressed_by IS NOT NULL)"
                              " ORDER BY ts LIMIT 2000", (last, since, since + HOP_WINDOW * CHAIN_LIMIT, *self.addr)).fetchall()
        return [iid for a in rows for iid in self.follow(a)]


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
        first = c.execute("SELECT min(id) FROM ev.events WHERE kind='alert' AND ts>?", (min(auth.setting(c, "corr_seen_ts") or 0, now_ms()),)).fetchone()[0]      # 시계가 앞선 로그 하나 때문에 그때까지 탐지가 멈추지 않게
        restart = first - 1 if first else last
        log.warning("event db is behind the correlation cursor (%s > %s); restarting at %s", cursor, last, restart)
        auth.audit(c, "correlation", "correlation.cursor_reset", None, {"cursor": cursor, "max_id": last, "restart": restart}, actor_type="automation")
        auth.set_setting(c, "corr_cursor", restart)
        cursor = restart
    rows, stale, hops = store.alerts_after(c, cursor, limit), set(), None
    seen, late = auth.setting(c, "corr_seen_ts") or 0, []
    eligible = []
    for a in rows:
        before, seen = seen, max(seen, a["ts"])
        if a["test"]:
            continue
        s = suppression_for(c, a)
        if s:
            if c.execute("INSERT INTO alert_state(uid,suppressed_by,updated) VALUES (?,?,?) ON CONFLICT(uid) DO UPDATE SET suppressed_by=excluded.suppressed_by"
                         " WHERE suppressed_by IS NOT excluded.suppressed_by", (a["uid"], s["id"], now_ms())).rowcount:
                c.execute("UPDATE suppressions SET hits=hits+1 WHERE id=?", (s["id"],))   # 같은 경보를 다시 처리해도 한 번만 센다
            continue
        try:
            eligible.append(a)
            hits = evaluate(c, a, stale, before)
            if related.is_login(a):
                hops = hops or Hops(c, rows, agents, seen)      # 로그인 성공이 있는 주기에만 읽는다
                stale.update(moved := hops.follow(a))
                hits = hits + [(i, False) for i in moved]
            if hits and a["ts"] < before and related.is_entry(a):
                late.append(a["ts"])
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
    detection.apply(c, eligible)
    if late:
        hops = hops or Hops(c, rows, agents, seen)
        stale.update(hops.again(min(late), rows[-1]["id"]))
    for iid in stale:
        try:
            incidents.score(c, iid)
        except sqlite3.Error:
            raise                      # DB 오류는 커서를 두고 다음 주기에 다시 한다
        except Exception:              # 점수 하나를 계산하지 못해도 그 뒤 경보의 탐지는 이어져야 한다
            log.exception("scoring incident %s failed", iid)
    if rows:
        auth.set_setting(c, "corr_seen_ts", seen)
        auth.set_setting(c, "corr_cursor", rows[-1]["id"])
    elif last - cursor > CURSOR_STEP:      # 경보 없이 이벤트만 쌓였다. 커서를 옮겨 두면 '아직 보지 않은 경보가 있는가'를 싸게 물을 수 있다(store.waiting_for_correlation)
        auth.set_setting(c, "corr_cursor", last)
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
