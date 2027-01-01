"""사건·증거·타임라인·위험 점수. 증거는 soc.db에 원본 JSON 스냅샷+해시로 보존된다(이벤트 보존 삭제와 무관)."""
import hashlib
import json
import math
from datetime import datetime

from . import store
from .db import now_ms, rollback
from . import intelligence
from .masking import mask
from .normalize import fields, loads, same_ip

STATUSES = ("new", "investigating", "contained", "closed")
CLASSIFICATIONS = ("true_positive", "false_positive", "benign", "test")
SEV_ORDER = ("low", "medium", "high", "critical")
# 사건의 대표 자산: 처음 연결된 증거의 자산 (incidents i 를 조회할 때 SELECT에 붙인다)
HOST_SQL = "(SELECT ev_host(snapshot) FROM evidence WHERE id=(SELECT min(e.id) FROM evidence e WHERE e.incident_id=i.id)) host"   # ORDER BY … LIMIT 1은 정렬 전에 증거 전부의 JSON을 푼다


def tl(c, incident_id, type_, actor, body, actor_type="human", ref=None, ts=None):
    c.execute("INSERT INTO timeline(incident_id,ts,type,actor,actor_type,body,ref) VALUES (?,?,?,?,?,?,?)",
              (incident_id, ts or now_ms(), type_, actor, actor_type, body, ref))


def create(c, title, source, actor, actor_type="human", severity="medium", corr_rule=None, corr_key=None, is_test=0):
    now, title = now_ms(), mask(title)[0]      # 제목은 규칙 설명이나 계정 이름처럼 로그의 값으로 만들어지고, 모든 역할의 화면에 나온다
    cur = c.execute("INSERT INTO incidents(title,severity,source,corr_rule,corr_key,is_test,created,created_by,updated)"
                    " VALUES (?,?,?,?,?,?,?,?,?)", (title, severity, source, corr_rule, corr_key, is_test, now, actor, now))
    tl(c, cur.lastrowid, "status", actor, f"사건 생성 ({source})", actor_type)
    return cur.lastrowid


def add_evidence(c, incident_id, uids, actor, actor_type="human", note=None, rescore=True):
    """이벤트 원본을 스냅샷으로 복사한다. 저장이 확인된 것만 연결된 것으로 센다. 반환: (추가 수, 못 찾은 uid 목록).
    rescore=False면 위험 점수를 다시 계산하지 않는다(여러 번 나눠 넣는 쪽이 끝에 한 번 score를 부른다)."""
    uids = list(dict.fromkeys(uids))
    have = {r[0] for r in c.execute(f"SELECT event_uid FROM evidence WHERE incident_id=? AND event_uid IN ({','.join('?' * len(uids))})",
                                    [incident_id] + uids)}
    uids = [u for u in uids if u not in have]
    if not uids:
        return 0, []
    rows = {r["uid"]: r for r in store.get_many(c, uids)}
    missing = [u for u in uids if u not in rows]
    added = 0
    c.execute("BEGIN IMMEDIATE")
    try:
        for uid, r in rows.items():
            # 가린 뒤에 자른다: 먼저 자르면 비밀번호 뒤의 @나 토큰의 끝이 잘려 나가 가리는 규칙에 걸리지 않는다
            summary = mask(f"[{r['rule_id']}] {r['rule_desc']}" if r["rule_id"] and r["rule_level"] else (r["message"] or ""))[0][:300]
            cur = c.execute(
                "INSERT OR IGNORE INTO evidence(incident_id,event_uid,kind,event_ts,summary,snapshot,sha256,added_by,"
                "actor_type,added_at,note) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (incident_id, uid, r["kind"], r["ts"], summary, r["raw"], hashlib.sha256(r["raw"].encode()).hexdigest(),
                 actor, actor_type, now_ms(), note))
            added += cur.rowcount
            if r["kind"] == "alert":
                c.execute("INSERT INTO alert_state(uid,incident_id,updated) VALUES (?,?,?) ON CONFLICT(uid) DO UPDATE"
                          " SET incident_id=excluded.incident_id, updated=excluded.updated", (uid, incident_id, now_ms()))
        span = c.execute("SELECT min(event_ts) a, max(event_ts) b FROM evidence WHERE incident_id=?", (incident_id,)).fetchone()
        c.execute("UPDATE incidents SET first_event_ts=?, last_event_ts=?, updated=? WHERE id=?",
                  (span["a"], span["b"], now_ms(), incident_id))
        c.execute("COMMIT")
    except BaseException:
        rollback(c)
        raise
    if added and rescore:
        score(c, incident_id)
    return added, missing


def evidence_ok(row):
    """무결성 확인: 저장된 스냅샷의 해시가 기록된 해시와 같은가(진위·변조 불가능성의 보증은 아님)."""
    return hashlib.sha256(row["snapshot"].encode()).hexdigest() == row["sha256"]


def set_status(c, incident_id, status, actor, classification=None, reason=None, actor_type="human"):
    inc = c.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
    if not inc or status not in STATUSES:
        raise ValueError("unknown incident or status")
    if status == inc["status"]:
        return
    now = now_ms()
    if status == "closed":
        if classification not in CLASSIFICATIONS or not (reason or "").strip():
            raise ValueError("사건을 종료하려면 분류와 종료 사유가 필요합니다.")
        c.execute("UPDATE incidents SET status='closed', classification=?, close_reason=?, closed_at=?,"
                  " acked_at=ifnull(acked_at,?), updated=? WHERE id=?", (classification, reason, now, now, now, incident_id))
        tl(c, incident_id, "status", actor, f"종료: {classification} — {reason}", actor_type)
    else:
        reopened = inc["status"] == "closed"
        c.execute("UPDATE incidents SET status=?, closed_at=NULL, acked_at=ifnull(acked_at,?), updated=? WHERE id=?",
                  (status, now if status != "new" else None, now, incident_id))
        tl(c, incident_id, "status", actor, ("재개: " if reopened else "") + f"{inc['status']} → {status}"
           + (f" — {reason}" if reason else ""), actor_type)


def _dict(v):
    """로그 내용이 정하는 자리는 문자열이나 목록일 수 있다."""
    return v if isinstance(v, dict) else {}


def users_of(j, f):
    """증거 한 건의 계정. 공통 매핑의 값을 쓰고, Linux 경보에 둘(dstuser·srcuser)이 함께 있으면(sudo·su) 실행한 쪽도 더한다."""
    data = _dict(j.get("data"))
    return {str(v) for v in (f["user"], data.get("dstuser") and data.get("srcuser")) if v}


def score(c, incident_id, *, persist=True, at=None):
    """설명 가능한 위험 점수 = 근거 항목 점수의 합. 각 항목은 (요인, 점수, 이유)로 저장·표시한다."""
    ev = c.execute("SELECT snapshot, kind FROM evidence WHERE incident_id=?", (incident_id,)).fetchall()
    at = now_ms() if at is None else at
    connected = c.execute("SELECT 1 FROM intel_sources WHERE issued<=? AND expires>? LIMIT 1", (at,at)).fetchone()
    levels, agents, users, ips, tactics, alerts, indicators = [], set(), set(), set(), set(), 0, set()
    for e in ev:
        j = loads(e["snapshot"])
        rule, data, f = _dict(j.get("rule")), _dict(j.get("data")), fields(j)
        if e["kind"] == "alert":
            alerts += 1
            levels.append(rule.get("level") if isinstance(rule.get("level"), int) else 0)
            tactic = _dict(rule.get("mitre")).get("tactic")
            tactics.update(t for t in ([tactic] if isinstance(tactic, str) else tactic if isinstance(tactic, list) else ()) if isinstance(t, str))
            if connected:
                intelligence.observe(j, f, indicators)
        agents.add(str(f["agent_name"]))
        users.update(users_of(j, f))
        ips.update(v for v in (f["src_ip"], f["dst_ip"]) if v and isinstance(v, str))
    items = []
    if levels:
        m = max(levels)
        items.append(("최고 규칙 레벨", m * 4, f"rule.level 최댓값 {m} × 4"))
    if alerts > 1:
        items.append(("반복", min(20, round(5 * math.log2(alerts))), f"연결된 경보 {alerts}건 (5·log2, 상한 20)"))
    if tactics:
        items.append(("MITRE 전술", min(20, 5 * len(tactics)), "관측된 전술: " + ", ".join(sorted(tactics))))
    wl = c.execute("SELECT type, value, label, weight FROM watchlist").fetchall()
    for w in wl:
        hit = {"asset": agents, "user": users, "ip": ips}.get(w["type"], ())
        if (same_ip(w["value"]) if w["type"] == "ip" else w["value"]) in hit:
            name = {"asset": "자산 중요도", "user": "주요 사용자", "ip": "워치리스트 IP"}[w["type"]]
            items.append((name, w["weight"], f"{w['value']} — {w['label'] or '워치리스트'}"))
    if connected:
        items.extend(intelligence.contributions(c, indicators, at))
    total = sum(i[1] for i in items)
    if not persist:
        return total, items
    if ev:
        c.execute("INSERT OR IGNORE INTO first_risk VALUES(?,?,?,?,?)",
                  (incident_id, at, intelligence.VERSION, total, json.dumps(items,ensure_ascii=False)))
    sev = "critical" if total >= 90 else "high" if total >= 65 else "medium" if total >= 40 else "low"
    c.execute("UPDATE incidents SET risk_score=?, risk_detail=?, severity=?, updated=? WHERE id=?",
              (total, json.dumps(items, ensure_ascii=False), sev, now_ms(), incident_id))
    return total, items


def timeline(c, incident_id):
    """관측 사실(증거 이벤트)과 사람·AI·자동화의 기록을 시간순으로 합친다. type으로 사실/의견을 구분한다."""
    out = [dict(ts=e["event_ts"], type="observed", actor=e["kind"], actor_type="engine", body=e["summary"],
                ref=e["event_uid"], evidence_id=e["id"])
           for e in c.execute("SELECT * FROM evidence WHERE incident_id=?", (incident_id,))]
    out += [dict(r) for r in c.execute("SELECT * FROM timeline WHERE incident_id=?", (incident_id,))]
    return sorted(out, key=lambda x: x["ts"])


def entities(c, incident_id):
    """증거에서 엔터티(호스트·사용자·IP·규칙)를 뽑는다. 동시 발생이지 인과가 아니다."""
    ent = {}
    for e in c.execute("SELECT snapshot FROM evidence WHERE incident_id=?", (incident_id,)):
        j = loads(e["snapshot"])
        f = fields(j)
        for k in {(typ, str(val)) for typ, val in (
                ("host", f["agent_name"]), *(("user", u) for u in users_of(j, f)),
                ("ip", f["src_ip"]), ("ip", f["dst_ip"]), ("rule", _dict(j.get("rule")).get("id"))) if val}:
            ent[k] = ent.get(k, 0) + 1
    return sorted(((t, v, n) for (t, v), n in ent.items()), key=lambda x: (x[0], -x[2]))


# 지표에 넣는 사건: 테스트로 만든 것과, 종료할 때 테스트로 분류한 것은 뺀다
REAL = "is_test=0 AND ifnull(classification,'')!='test'"


def daily(c, since_ms, tz):
    """날짜별 생성·종료 건수. 날짜는 화면의 시간대로 나누고, 종료는 만든 날이 아니라 종료한 날에 센다."""
    out = {}
    for col, key in (("created", "n"), ("closed_at", "closed")):
        for (ms,) in c.execute(f"SELECT {col} FROM incidents WHERE {col}>=? AND {REAL}", (since_ms,)):
            day = datetime.fromtimestamp(ms / 1000, tz).strftime("%Y-%m-%d")
            out.setdefault(day, {"d": day, "n": 0, "closed": 0})[key] += 1
    return [out[k] for k in sorted(out)]


def metrics(c, since_ms):
    """MTTD(첫 이벤트→사건 생성), MTTA(생성→확인), MTTR(생성→종료). 사건 상태 변경 시각에서 계산. 테스트 사건 제외(REAL)."""
    r = c.execute(
        "SELECT count(*) total, sum(status='closed') closed, sum(status!='closed') open,"
        " avg(created-first_event_ts) mttd, avg(acked_at-created) mtta, avg(closed_at-created) mttr"
        f" FROM incidents WHERE created>=? AND {REAL}", (since_ms,)).fetchone()
    by = c.execute("SELECT ifnull(assignee,'(미배정)') who, count(*) n, sum(status='closed') closed,"
                   f" avg(closed_at-created) mttr FROM incidents WHERE created>=? AND {REAL} GROUP BY who ORDER BY n DESC",
                   (since_ms,)).fetchall()
    return dict(r), by
