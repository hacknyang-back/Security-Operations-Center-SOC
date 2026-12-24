"""이벤트 저장소 접근 경계. events.db를 읽는 SQL은 이 파일에만 둔다(웹은 `ev` 스키마로 읽기 전용 ATTACH).
모든 값은 파라미터 바인딩. 페이지네이션은 (ts,id) 키셋."""
import collections
import json
import re
import sqlite3
import time

RANGES = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800, "30d": 2592000}
TOP_FIELDS = {"agent_name", "rule_id", "rule_level", "src_ip", "dst_ip", "user", "decoder", "program", "location"}
COLS = ("id,uid,kind,ts,orig_ts,ingested_at,agent_id,agent_name,rule_id,rule_level,rule_desc,rule_groups,mitre,"
        "src_ip,dst_ip,user,decoder,program,location,message,test")


class QueryError(ValueError):
    pass


def fts_query(q):
    """사용자 입력 → 안전한 FTS5 식. 공백 = AND, 각 단어는 구문으로 인용, 끝의 *는 접두 검색, OR는 그대로."""
    out = []
    for tok in re.findall(r'"[^"]*"|\S+', q or ""):
        if tok.upper() == "OR" and out:
            if out[-1] != "OR":
                out.append("OR")
            continue
        prefix = tok.endswith("*") and not tok.startswith('"')
        body = tok.strip('"').rstrip("*").replace('"', '""')
        if body:
            out.append(f'"{body}"' + ("*" if prefix else ""))
    while out and out[-1] == "OR":
        out.pop()
    return " ".join(out)


def time_window(f, now=None):
    """필터의 range/from/to → (from_ms, to_ms)."""
    now = now or int(time.time() * 1000)
    if f.get("from") or f.get("to"):
        try:
            return int(f.get("from") or 0), int(f.get("to") or now)
        except (TypeError, ValueError):
            raise QueryError("from/to must be epoch milliseconds")
    secs = RANGES.get(f.get("range") or "24h")
    if not secs:
        raise QueryError("unknown range")
    return now - secs * 1000, now


def where(f, scan=False, by_level=False):
    """전문 조건의 형태 두 가지(결과는 같고 비용이 다르다. 실측은 DECISIONS 18·22):
    기본 — 일치 집합을 먼저 만들고 그 행들을 읽는다. 드문 단어에 빠르다.
    scan — 다른 조건에 맞는 인덱스를 따라가며 일치 여부만 본다. 흔한 단어(일치가 많은 검색어)에 쓴다.
    by_level — 레벨 색인으로 찾는다: 범위(>=) 대신 레벨을 하나씩 적어야 뒤의 시간 범위까지 색인으로 좁혀진다. kind의 +는 kind 색인을 고르지 않게 한다."""
    lo, hi = time_window(f)
    w, p = ["e.ts BETWEEN ? AND ?"], [lo, hi]
    if f.get("kind") in ("alert", "event"):
        w.append(("+" if by_level else "") + "e.kind=?"); p.append(f["kind"])
    for key, col in (("agent", "e.agent_id"), ("rule", "e.rule_id"), ("user", "e.user"), ("decoder", "e.decoder"),
                     ("location", "e.location")):
        if f.get(key):
            w.append(f"{col}=?"); p.append(f[key])
    if f.get("agent_name"):
        w.append("e.agent_name=?"); p.append(f["agent_name"])
    if f.get("ip"):
        w.append("(e.src_ip=? OR e.dst_ip=?)"); p += [f["ip"], f["ip"]]
    if f.get("group"):
        w.append("e.rule_groups LIKE ?"); p.append(f"%,{f['group']},%")
    if f.get("level"):
        try:
            level = int(f["level"])
        except ValueError:
            raise QueryError("level must be a number")
        if by_level:
            w.append(f"e.rule_level IN ({','.join(map(str, range(max(level, 0), 100)))})")   # normalize가 0~99만 넣는다
        else:
            w.append("e.rule_level>=?"); p.append(level)
    if f.get("max_id"):   # 화면을 연 때까지 반입된 것만(일괄 처리). 로그 시각으로는 늦게 반입된 줄을 가려내지 못한다
        try:
            w.append("e.id<=?"); p.append(int(f["max_id"]))
        except ValueError:
            raise QueryError("max_id must be a number")
    if not f.get("test"):
        w.append("e.test=0")
    if f.get("no_twins"):
        # 경보가 된 로그는 archives에도 같은 Wazuh id·규칙으로 한 번 더 있다(실데이터 확인). 그 이벤트 쪽을 뺀다.
        w.append("NOT (e.kind='event' AND e.rule_id IS NOT NULL AND EXISTS (SELECT 1 FROM ev.events a"
                 " WHERE a.uid = 'a:' || json_extract(e.raw, '$.id') AND a.rule_id = e.rule_id))")
    q = fts_query(f.get("q"))
    if q:
        # scan: 단항 +로 rowid 조회를 막아 인덱스를 훑으며 일치 여부만 본다
        w.append(("+" if scan else "") + "e.id IN (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ?)"); p.append(q)
    return " AND ".join(w), p


def _run(c, sql, p):
    try:
        return c.execute(sql, p).fetchall()
    except sqlite3.OperationalError as e:
        if "fts5" in str(e) or "syntax" in str(e):
            raise QueryError(f"검색식 오류: {e}")
        raise


COMMON_HITS = 5000   # 일치가 이보다 많은 검색어는 '흔한 단어'로 보고 scan 형태를 쓴다


def _common(c, q):
    return _run(c, "SELECT count(*) FROM (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ? LIMIT ?)",
                [q, COMMON_HITS + 1])[0][0] > COMMON_HITS


def _level_only(f):
    """레벨이 가장 좁은 조건인가. 자산·규칙·사용자·IP·검색어가 있으면 그쪽 색인이 낫다."""
    return bool(f.get("level")) and not any(f.get(k) for k in ("agent", "rule", "user", "ip", "q"))


def _rare_level(c, f):
    """그 레벨 이상이 드문가. 흔하면 시간순으로 읽다가 한 쪽이 차면 멈추는 편이 빠르다."""
    if not _level_only(f):
        return False
    w, p = where({k: f.get(k) for k in ("range", "from", "to", "level")} | {"test": "1"}, by_level=True)
    return _run(c, f"SELECT count(*) FROM (SELECT 1 FROM ev.events e WHERE {w} LIMIT ?)", p + [COMMON_HITS + 1])[0][0] <= COMMON_HITS


def search(c, f, limit=100, cursor=None):
    """반환: (rows, next_cursor). cursor = 'ts,id' (이전 페이지의 마지막 행)."""
    try:
        after = [int(x) for x in cursor.split(",")] if cursor else None
        if after and len(after) != 2:
            raise ValueError
    except ValueError:
        raise QueryError("bad cursor")
    limit = max(1, min(int(limit), 500))

    q = fts_query(f.get("q"))
    # 흔한 단어에 기본 형태를 쓰면 일치 행을 전부 읽는다(실데이터: 일치 11.8만 건의 대부분이 다른 조건에서 빠질 때 6.5초 → scan 0.05초)
    w, p = where(f, scan=bool(q) and _common(c, q), by_level=_rare_level(c, f))
    if after:
        w += " AND (e.ts, e.id) < (?, ?)"; p += after
    rows = _run(c, f"SELECT {COLS} FROM ev.events e WHERE {w} ORDER BY e.ts DESC, e.id DESC LIMIT ?", p + [limit + 1])
    nxt = None
    if len(rows) > limit:
        rows = rows[:limit]
        nxt = f"{rows[-1]['ts']},{rows[-1]['id']}"
    return rows, nxt


def histogram(c, f, buckets=48):
    lo, hi = time_window(f)
    step = max(1000, (hi - lo) // buckets)
    out = [{"t": lo + i * step, "alert": 0, "event": 0} for i in range(buckets + 1)]
    q = fts_query(f.get("q"))
    # 흔한 단어는 일치 행을 하나씩 읽으면 느리다(실측 23만 건: 1.3초 → 0.08초). 드문 단어는 기존 형태가 빠르다(0.5 ms vs 55 ms)
    w, p = where(f, scan=bool(q) and _common(c, q), by_level=_level_only(f))
    if not q:
        # 칸마다 시간 범위로 센다: 한 번에 묶으면 모든 행을 임시로 정렬한다(실측 40만 건, 7일: 280 ms → 80 ms). where()의 앞 두 값이 시간 범위다
        for i, b in enumerate(out):
            r = _run(c, f"SELECT count(*) n, sum(e.kind='alert') a FROM ev.events e WHERE {w}", [b["t"], min(hi, b["t"] + step - 1)] + p[2:])[0]
            b["alert"], b["event"] = r["a"] or 0, r["n"] - (r["a"] or 0)
        return {"step": step, "buckets": out}
    # 검색어가 있으면 일치 집합을 한 번만 만들도록 한 문장으로 묶는다
    for r in _run(c, f"SELECT (e.ts-?)/? b, e.kind, count(*) n FROM ev.events e WHERE {w} GROUP BY b, e.kind", [lo, step] + p):
        if 0 <= r["b"] <= buckets:
            out[r["b"]][r["kind"]] = r["n"]
    return {"step": step, "buckets": out}


def top(c, f, field, n=10):
    if field not in TOP_FIELDS:
        raise QueryError("unknown field")
    w, p = where(f)
    return _run(c, f"SELECT e.{field} v, count(*) n FROM ev.events e WHERE {w} AND e.{field} IS NOT NULL"
                   f" GROUP BY e.{field} ORDER BY n DESC LIMIT ?", p + [n])


FACET_SAMPLE = 20000


def facets(c, f, fields, n=6):
    """필드별 상위 값. 조건에 맞는 최근 FACET_SAMPLE건만 센다 — 전체를 세면 100만 건에서 필드마다 1초가 넘는다(실측, DECISIONS 18).
    반환: ({필드: [{v, n}]}, 표본 여부). 표본이 아니라고 돌려주면 목록 전체를 센 정확한 값이다."""
    if any(x not in TOP_FIELDS for x in fields):
        raise QueryError("unknown field")
    q = fts_query(f.get("q"))
    w, p = where(f, scan=bool(q) and _common(c, q), by_level=_rare_level(c, f))
    rows = _run(c, f"SELECT {', '.join('e.' + x for x in fields)} FROM ev.events e WHERE {w} ORDER BY e.ts DESC LIMIT ?",
                p + [FACET_SAMPLE + 1])
    sampled, rows, out = len(rows) > FACET_SAMPLE, rows[:FACET_SAMPLE], {}
    for i, x in enumerate(fields):
        cnt = collections.Counter(r[i] for r in rows if r[i] is not None)
        out[x] = [{"v": v, "n": k} for v, k in cnt.most_common(n)]
    return out, sampled


def count(c, f):
    w, p = where(f)
    return _run(c, f"SELECT count(*) n FROM ev.events e WHERE {w}", p)[0]["n"]


def get(c, uid):
    return c.execute("SELECT * FROM ev.events WHERE uid=?", (uid,)).fetchone()


def get_many(c, uids):
    return c.execute(f"SELECT * FROM ev.events WHERE uid IN ({','.join('?' * len(uids))})", list(uids)).fetchall() if uids else []


def alerts_after(c, last_id, limit=2000):
    """상관분석용: id 순으로 새 경보."""
    return c.execute(f"SELECT {COLS} FROM ev.events e WHERE e.id>? AND e.kind='alert' ORDER BY e.id LIMIT ?",
                     (last_id, limit)).fetchall()


def max_id(c):
    return c.execute("SELECT ifnull(max(id),0) FROM ev.events").fetchone()[0]


def related_event(c, alert):
    """경보 → archives 원본 이벤트 연결(실험적): 같은 agent·location·message, 시각 ±2초. 없으면 None(연결 불확실)."""
    return c.execute(
        "SELECT uid FROM ev.events WHERE kind='event' AND agent_id IS ? AND ts BETWEEN ? AND ? AND location IS ?"
        " AND message IS ? ORDER BY abs(ts-?) LIMIT 1",
        (alert["agent_id"], alert["ts"] - 2000, alert["ts"] + 2000, alert["location"], alert["message"], alert["ts"])
    ).fetchone()


def sources(c, now=None):
    """데이터 소스(agent × location)별 마지막 수신·유입량. events(archives) 기준, 없으면 alert도 포함.
    24시간 창 안의 온전한 시간은 시간별 집계(source_hours)에서, 창의 앞쪽 끝이 잘라 낸 한 시간 조각만 로그에서 센다. 숫자는 sources_scan과 같다."""
    now = now or int(time.time() * 1000)
    t24, t1 = now - 86400_000, now - 3600_000
    h24, h1 = -(-t24 // 3600_000), -(-t1 // 3600_000)   # 창 안에 통째로 드는 첫 시간
    try:
        return c.execute(
            "SELECT nullif(agent_id,x'') agent_id, agent_name, nullif(location,x'') location, decoder, max(last_ts) last_ts,"
            " sum(n) n24, sum(n>0) hours, sum(n1h) n1h, sum(alerts) alerts FROM ("
            "SELECT agent_id, location, agent_name, decoder, last_ts, n, iif(hour>=?,n,0) n1h, alerts FROM ev.source_hours WHERE hour>=?"
            " UNION ALL SELECT ifnull(agent_id,x''), ifnull(location,x''), agent_name, decoder, max(ts), count(*), 0, sum(kind='alert')"
            " FROM ev.events INDEXED BY ev_ts WHERE ts>=? AND ts<? AND test=0 GROUP BY agent_id, location"
            " UNION ALL SELECT ifnull(agent_id,x''), ifnull(location,x''), NULL, NULL, 0, 0, count(*), 0"
            " FROM ev.events INDEXED BY ev_ts WHERE ts>=? AND ts<? AND test=0 GROUP BY agent_id, location"
            ") GROUP BY 1, 3 ORDER BY 1, n24 DESC", (h1, h24, t24, h24 * 3600_000, t1, h1 * 3600_000)).fetchall()
    except sqlite3.OperationalError as e:
        if "no such table" not in str(e):
            raise
        return sources_scan(c, now)   # 예전 판의 DB: 반입기가 새로 떠서 표를 만들 때까지


def sources_scan(c, now=None):
    """sources와 같은 답을 24시간의 로그를 모두 읽어 구한다. 집계 표가 아직 없을 때 쓰고, 시험이 집계를 이것과 비교한다."""
    now = now or int(time.time() * 1000)
    return c.execute(
        # 시간 단위로 먼저 묶고 다시 묶는다: 서로 다른 시간 수를 count(DISTINCT)로 세는 것보다 가볍다
        "SELECT agent_id, agent_name, location, decoder, max(last_ts) last_ts, sum(n) n24, count(*) hours, sum(n1h) n1h, sum(alerts) alerts"
        " FROM (SELECT agent_id, agent_name, location, decoder, max(ts) last_ts, count(*) n,"
        # INDEXED BY: 시간 인덱스(ts,kind,test)로 부하·합성 행을 먼저 거른다. 없으면 자산 인덱스로 표 전체를 훑는다(47만 건에서 2.5초 → 0.1초)
        " sum(ts>=?) n1h, sum(kind='alert') alerts FROM ev.events INDEXED BY ev_ts WHERE ts>=? AND test=0"
        " GROUP BY agent_id, location, ts/3600000) GROUP BY agent_id, location ORDER BY agent_id, n24 DESC", (now - 3600_000, now - 86400_000)).fetchall()


def agent_last_seen(c):
    return {r["agent_id"]: r["t"] for r in
            c.execute("SELECT agent_id, max(ts) t FROM ev.events WHERE ts>=? GROUP BY agent_id",
                      (int(time.time() * 1000) - 7 * 86400_000,))}


def ingest_status(c):
    return c.execute("SELECT * FROM ev.ingest_status ORDER BY path").fetchall()


def ingest_errors(c, limit=50):
    return c.execute("SELECT * FROM ev.ingest_errors ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


DELAY_SAMPLE = 20000


def ingest_delay(c, minutes=15):
    """반입 지연(Manager timestamp → DB 저장) p50/p95/최대 ms와 건수. 최근 N분.
    줄 세우기가 비싸므로 DELAY_SAMPLE건이 넘으면 그 시간 전체에서 고르게 뽑아 p50·p95를 구한다(건수와 최대는 전체).
    최근 것만 보면 안 된다: 밀렸던 로그가 들어온 직후 새 로그가 쏟아지면 있던 지연이 사라져 보인다."""
    since = int(time.time() * 1000) - minutes * 60_000
    n, top = c.execute("SELECT count(*), max(ingested_at-ts) FROM ev.events WHERE ingested_at>=?", (since,)).fetchone()
    if not n:
        return None
    step = -(-n // DELAY_SAMPLE)
    v = sorted(r[0] for r in c.execute("SELECT ingested_at-ts FROM ev.events WHERE ingested_at>=? AND id%?=0", (since, step))) or [top]
    return {"n": n, "p50": v[len(v) // 2], "p95": v[min(len(v) - 1, len(v) * 95 // 100)], "max": top, "sampled": step > 1}


def totals(c):
    return {r["kind"]: r["n"] for r in c.execute("SELECT kind, count(*) n FROM ev.events GROUP BY kind")}


# ---- 경보 센터(경보 + soc.db의 분류 상태) -----------------------------------
_STATE = {"open": "(s.status IS NULL OR s.status IN ('new','ack')) AND s.suppressed_by IS NULL",
          "new": "s.status IS NULL OR (s.status='new' AND s.suppressed_by IS NULL)", "ack": "s.status='ack'",
          "closed": "s.status='closed'", "false_positive": "s.status='false_positive'",
          "suppressed": "s.suppressed_by IS NOT NULL", "all": "1"}


def _alert_where(f, by_level=None):
    f = dict(f, kind="alert")
    w, p = where(f, by_level=_level_only(f) if by_level is None else by_level)
    state = f.get("status") or "open"
    if state not in _STATE:
        raise QueryError("unknown status")
    w += f" AND ({_STATE[state]})"
    if f.get("assignee"):
        w += " AND s.assignee=?"; p.append(f["assignee"])
    return w, p


def alerts(c, f, limit=100, cursor=None):
    w, p = _alert_where(f, by_level=_rare_level(c, f))
    if cursor:
        try:
            ts, i = (int(x) for x in cursor.split(","))
        except ValueError:
            raise QueryError("bad cursor")
        w += " AND (e.ts, e.id) < (?, ?)"; p += [ts, i]
    rows = _run(c, f"SELECT {','.join('e.' + x for x in COLS.split(','))}, ifnull(s.status,'new') status, s.assignee,"
                   f" s.incident_id, s.suppressed_by FROM ev.events e LEFT JOIN alert_state s ON s.uid=e.uid"
                   f" WHERE {w} ORDER BY e.ts DESC, e.id DESC LIMIT ?", p + [limit + 1])
    nxt = None
    if len(rows) > limit:
        rows = rows[:limit]
        nxt = f"{rows[-1]['ts']},{rows[-1]['id']}"
    return rows, nxt


def alert_groups(c, f, limit=200):
    """중복 묶음: 같은 규칙·자산의 경보를 한 줄로. 에이전트 없는 Syslog 장비는 번호가 모두 000이라 이름으로도 가른다."""
    w, p = _alert_where(f)
    return _run(c, f"SELECT e.rule_id, e.rule_level, e.rule_desc, e.agent_id, e.agent_name, count(*) n, max(e.ts) last_ts,"
                   f" min(e.ts) first_ts, count(DISTINCT e.src_ip) ips, sum(s.incident_id IS NOT NULL) linked"
                   f" FROM ev.events e LEFT JOIN alert_state s ON s.uid=e.uid WHERE {w}"
                   f" GROUP BY e.rule_id, e.agent_id, CASE WHEN e.agent_id='000' THEN e.agent_name END ORDER BY e.rule_level DESC, last_ts DESC LIMIT ?", p + [limit])


def _todo(f, done):
    """_alert_where에 '아직 이 작업이 되지 않은 경보만'을 더한다. done: (alert_state의 열, 값) 또는 None"""
    w, p = _alert_where(f)
    if done:
        w += f" AND s.{done[0]} IS NOT ?"; p.append(done[1])   # 열 이름은 부르는 쪽 코드의 상수다
    return w, p


def alert_uids(c, f, limit=500, done=None):
    w, p = _todo(f, done)
    return [r["uid"] for r in _run(c, f"SELECT e.uid FROM ev.events e LEFT JOIN alert_state s ON s.uid=e.uid WHERE {w}"
                                      f" ORDER BY e.ts DESC LIMIT ?", p + [limit])]


def alert_count(c, f, done=None):
    w, p = _todo(f, done)
    return _run(c, f"SELECT count(*) FROM ev.events e LEFT JOIN alert_state s ON s.uid=e.uid WHERE {w}", p)[0][0]


def severity_distribution(c, since):
    r = c.execute("SELECT sum(rule_level>=15) critical, sum(rule_level BETWEEN 12 AND 14) high,"
                  " sum(rule_level BETWEEN 7 AND 11) medium, sum(rule_level<7) low FROM ev.events"
                  " WHERE kind='alert' AND test=0 AND ts>=?", (since,)).fetchone()
    return {k: r[k] or 0 for k in ("critical", "high", "medium", "low")}


def alert_summary(c, since, n=8):
    """개요 화면의 심각도 분포·상위 규칙·상위 자산을 한 번의 조회로 만든다(따로 세면 같은 경보를 네 번 읽는다)."""
    sev, rules, agents, names = dict.fromkeys(("critical", "high", "medium", "low"), 0), collections.Counter(), collections.Counter(), {}
    for r in c.execute("SELECT rule_id, rule_level, agent_name, max(rule_desc) d, count(*) n FROM ev.events WHERE kind='alert' AND test=0"
                       " AND ts>=? GROUP BY rule_id, rule_level, agent_name", (since,)):
        lv = r["rule_level"]
        if lv is not None:
            sev["critical" if lv >= 15 else "high" if lv >= 12 else "medium" if lv >= 7 else "low"] += r["n"]
        for cnt, v in ((rules, r["rule_id"]), (agents, r["agent_name"])):
            if v is not None:
                cnt[v] += r["n"]
        names[r["rule_id"]] = r["d"]
    top_ = lambda cnt: [{"v": v, "n": k} for v, k in cnt.most_common(n)]
    return {"sev": sev, "rules": top_(rules), "agents": top_(agents), "names": names}


def mitre_counts(c, since, owner=None):
    """실제 경보의 rule.mitre 매핑 집계. 관측되지 않은 전술·기법은 만들지 않는다.
    경보에는 기법 목록과 전술 목록이 따로 있어 어느 기법이 어느 전술인지 적혀 있지 않다. owner(기법 → 전술 이름들, ATT&CK)로
    자기 전술에만 놓는다. 모르는 기법은 지어내지 않고 경보에 적힌 전술 모두에 둔다."""
    tactics, owner = {}, owner or {}
    for r in c.execute("SELECT mitre, rule_id, max(rule_desc) d, count(*) n, max(ts) last FROM ev.events WHERE kind='alert'"
                       " AND test=0 AND mitre IS NOT NULL AND ts>=? GROUP BY mitre, rule_id", (since,)):
        m = json.loads(r["mitre"])
        for i, tid in enumerate(m.get("id") or []):
            tech = (m.get("technique") or [])[i] if i < len(m.get("technique") or []) else ""
            tacs = m.get("tactic") or ["(전술 미지정)"]
            for tac in [t for t in tacs if t in owner.get(tid, ())] or tacs:
                t = tactics.setdefault(tac, {}).setdefault(tid, {"name": tech, "n": 0, "rules": {}, "last": 0})
                t["n"] += r["n"]; t["rules"][r["rule_id"]] = r["d"]; t["last"] = max(t["last"], r["last"])
    return tactics


def rule_history(c, since, limit=300):
    """규칙별 건수와 마지막 시각. 색인(ev_rule_t)에 있는 열만 읽는다: 이름·등급은 화면이 Manager의 규칙 목록에서 가져온다."""
    return c.execute("SELECT rule_id, count(*) n, max(ts) last FROM ev.events INDEXED BY ev_rule_t"
                     " WHERE rule_id IS NOT NULL AND kind='alert' AND test=0 AND ts>=? GROUP BY rule_id ORDER BY n DESC LIMIT ?",
                     (since, limit)).fetchall()


def live(c, after_id, f, limit=100):
    """실시간 모니터: id가 after보다 큰 최신 레코드(반입 순). 반환: (행들, 한 번에 다 싣지 못해 건너뛴 건수)."""
    w, p = ["e.id>?"], [after_id]
    if f.get("kind") in ("alert", "event"):
        w.append("e.kind=?"); p.append(f["kind"])
    if f.get("agent"):
        w.append("e.agent_id=?"); p.append(f["agent"])
    if f.get("level"):
        w.append("e.rule_level>=?"); p.append(int(f["level"]))
    if not f.get("test"):
        w.append("e.test=0")
    q = fts_query(f.get("q"))
    if q:
        w.append("e.id IN (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ? AND rowid>?)"); p += [q, after_id]
    w = " AND ".join(w)
    rows = _run(c, f"SELECT {COLS} FROM ev.events e WHERE {w} ORDER BY e.id DESC LIMIT ?", p + [limit])
    # 목록의 가장 새 행까지만 센다: 그 뒤에 들어온 행은 건너뛴 것이 아니라 다음 조회에 나온다
    skipped = _run(c, f"SELECT count(*) FROM ev.events e WHERE {w} AND e.id<=?", p + [rows[0]["id"]])[0][0] - limit if len(rows) == limit else 0
    return rows[::-1], max(0, skipped)


def cves(c, since_ms):
    """우리 경보 원문에 나온 CVE만 모은다(외부 피드·패키지 대조 없음).
    설정 점검(SCA) 경보는 자산·점검 항목별 최신 결과로 영향 여부를 가른다: 실패 = 영향, 통과 = 조치됨."""
    from .humanize import CVE_RE
    out = {}
    for r in c.execute("SELECT uid, ts, rule_id, rule_desc, agent_id, agent_name, raw FROM ev.events"
                       " WHERE kind='alert' AND test=0 AND ts>=? AND instr(raw,'CVE-')>0 ORDER BY ts", (since_ms,)):
        j = json.loads(r["raw"])
        data = j.get("data") if isinstance(j.get("data"), dict) else {}
        chk = (data.get("sca") or {}).get("check") if isinstance(data.get("sca"), dict) else None
        chk = chk if isinstance(chk, dict) else {}
        src = (f"sca:{chk.get('id')}", str(chk.get("title") or r["rule_desc"])) if chk else (f"rule:{r['rule_id']}", r["rule_desc"])
        state = {"failed": "affected", "passed": "passed"}.get(chk.get("result"), "na") if chk else "seen"
        for cve in set(CVE_RE.findall(r["raw"])):
            d = out.setdefault(cve, {"cve": cve, "n": 0, "last": 0, "sources": {}, "_h": {}})
            d["n"] += 1
            d["last"] = max(d["last"], r["ts"])
            d["sources"][src[0]] = {"title": src[1], "rule_id": r["rule_id"], "sca": bool(chk)}
            d["_h"][(r["agent_id"], src[0])] = (state, r["agent_name"])  # 시간순이라 마지막에 남는 것이 최신 결과
    for d in out.values():
        hit = {(aid, name) for (aid, _), (st, name) in d["_h"].items() if st in ("affected", "seen")}
        d["affected"] = sorted(hit)
        for key, s in d["sources"].items():
            s["failed"] = any(st == "affected" for (_, k), (st, _) in d["_h"].items() if k == key)
        d["cleared"] = sorted({(aid, name) for (aid, _), (st, name) in d.pop("_h").items()} - hit)
        d["attack"] = any(not s["sca"] for s in d["sources"].values())
    return sorted(out.values(), key=lambda d: (-len(d["affected"]), -d["last"]))
