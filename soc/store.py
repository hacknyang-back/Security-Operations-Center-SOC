"""이벤트 저장소 접근 경계. events.db를 읽는 SQL은 이 파일에만 둔다(웹은 `ev` 스키마로 읽기 전용 ATTACH).
모든 값은 파라미터 바인딩. 페이지네이션은 (ts,id) 키셋."""
import collections
import contextlib
import functools
import ipaddress
import json
import re
import sqlite3
import threading
import time
import unicodedata
import zlib

from . import alert_hours as ah, maskcheck
from .db import rollback

RANGES = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800, "30d": 2592000}
TOP_FIELDS = {"agent_name", "rule_id", "rule_level", "src_ip", "dst_ip", "user", "decoder", "program", "location"}
COLS = ("id,uid,kind,ts,orig_ts,ingested_at,agent_id,agent_name,rule_id,rule_level,rule_desc,rule_groups,mitre,"
        "src_ip,dst_ip,user,decoder,program,location,message,test")


class QueryError(ValueError):
    pass


def fts_query(q):
    """사용자 입력 → 안전한 FTS5 식. 공백 = AND, 각 단어는 구문으로 인용, 끝의 *는 접두 검색, OR는 그대로."""
    out = []
    for tok in re.findall(r'"[^"]*"|\S+', (q or "").replace("\0", " ")):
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


def _viewer_query(q):
    """마스킹 사본만 보는 역할의 검색식. 단어마다 줄마다 Python으로 확인하므로 길이를 제한한다(1,000단어 검색 한 번에 9초)."""
    if q.count('"') > 2 * VIEWER_TERMS or len(q) > 400:
        raise QueryError(f"검색어는 {VIEWER_TERMS}개까지 쓸 수 있습니다")
    return q


def _words(s):
    """검색 색인(unicode61)과 같은 단어 나누기: 글자·숫자가 이어진 것이 한 단어이고, 대소문자와 라틴 글자의 강세 표시는 가리지 않는다."""
    s = (s or "").lower()
    if not s.isascii():
        s = unicodedata.normalize("NFC", re.sub("[\u0300-\u036f]", "", unicodedata.normalize("NFD", s)))
    return re.findall(r"[^\W_]+", s)


@functools.lru_cache(maxsize=64)
def _terms(q):
    """fts_query가 만든 식 → [[(단어들, 접두 검색인가), …AND], …OR]"""
    out = [[]]
    for body, star, word in re.findall(r'"((?:[^"]|"")*)"(\*?)|(OR)', q):
        if word:
            out.append([])
        elif _words(body):
            out[-1].append((_words(body), bool(star)))
    return out


VIEWER_TERMS = 12


@functools.lru_cache(maxsize=512)
def _masked_desc(text):      # 규칙 설명은 몇 가지가 되풀이된다
    from .masking import mask
    return mask(text)


def visible(message, rule_desc, q):
    """마스킹한 사본에서도 검색어가 보이는가(1/0). SQL 함수 hn_visible로 쓴다.
    검색 색인은 원문으로 만든다. 화면에서 가려도 '이 단어가 든 줄이 있는가'를 되물으면 가려진 값을 한 글자씩, 또는 후보를 늘어놓아 알아낼 수 있다.
    줄마다 마스킹하므로 줄당 약 30 µs가 든다. 가릴 것이 없는 줄은 여기까지 오지 않는다(_VISIBLE, maskcheck.py)."""
    from .masking import mask
    masked = [m for m in (mask(message) if message else None, _masked_desc(rule_desc) if rule_desc else None) if m]
    if not any(n for _, n in masked):
        return 1               # 가린 것이 없으면 색인이 찾은 그대로다
    # 가린 자리의 표시([MASKED:secret])는 로그의 글자가 아니므로 뺀다. 그대로 두면 'h* OR masked'처럼 늘 맞는 단어를 붙여 되물을 수 있다.
    # 그 자리에서 글을 나눈다: 앞뒤를 이어 붙이면 떨어져 있던 두 단어가 구문으로 맞아, 가려진 글자의 첫머리를 되물을 수 있다
    out = [_words(p) for t, _ in masked for p in maskcheck.shown(t).split(maskcheck.GAP)]
    raw = [_words(t) for t in (message, rule_desc) if t]

    def has(fields, words, star):
        n = len(words)
        for w in fields:
            for i in range(len(w) - n + 1):
                if w[i:i + n - 1] == words[:-1] and (w[i + n - 1].startswith(words[-1]) if star else w[i + n - 1] == words[-1]):
                    return True
        return False
    # 한 묶음(AND)의 단어가 원문과 사본 양쪽에 모두 있어야 한다. 원문은 이 단어로, 사본은 저 단어로 맞는 것은 맞은 것이 아니다
    return int(any(all(has(raw, *t) and has(out, *t) for t in group) for group in _terms(q) if group))      # 글자가 없는 검색어(★, -)만 있는 묶음은 아무것도 보여 주지 않는다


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


# 경보가 된 로그는 archives에도 한 번 더 있다. 그 사본(e)을 뺀다.
# Wazuh의 id로는 짝을 찾지 못한다: 같은 로그인데 두 파일의 id가 다를 때가 많고, archives에서는 여러 줄이 같은 id를 갖기도 한다(실측 59,982건 가운데 39%만 찾음).
# 시각(ms)·자산·위치·규칙·원문은 두 파일에 똑같이 적힌다(같은 자료에서 모두 찾음).
_NOT_TWIN = ("NOT (e.kind='event' AND e.rule_id IS NOT NULL AND EXISTS (SELECT 1 FROM ev.events a WHERE a.agent_id IS e.agent_id AND a.ts=e.ts"
             " AND a.kind='alert' AND a.rule_id=e.rule_id AND a.location IS e.location AND a.message IS e.message))")


# CASE로 적는다: OR로 적으면 SQLite가 하위 질의가 없는 쪽(비싼 함수)부터 계산한다
_VISIBLE = f"CASE WHEN {maskcheck.CLEAN} THEN 1 ELSE hn_visible(e.message, e.rule_desc, ?) END"
_GUESSABLE = ("user", "ip", "location", "decoder", "agent", "agent_name", "rule", "group")


def _no_guessing(f):
    """마스킹 사본만 보는 역할이 '가려지는 값'을 필터에 넣으면 거절한다. 화면에서는 [MASKED]로 보이는 값도 똑같이 넣으면 줄이 나오고 틀리면 나오지 않아,
    후보를 늘어놓아 맞혀 볼 수 있었다. 판단은 넣은 값만 보고 한다: 그런 로그가 있는지 없는지는 거절 여부로도 알 수 없다."""
    if f.get("masked_only"):
        from .masking import mask
        if any(mask(str(f[k]))[1] for k in _GUESSABLE if f.get(k)):
            raise QueryError("화면에서 가려지는 값(비밀번호, 이메일 주소 등)으로는 거를 수 없습니다. 분석가 이상의 권한이 필요합니다")


def where(f, scan=False, by_level=False):
    """전문 조건의 형태 두 가지(결과는 같고 비용이 다르다. 실측은 DECISIONS 18·22):
    기본 — 일치 집합을 먼저 만들고 그 행들을 읽는다. 드문 단어에 빠르다.
    scan — 다른 조건에 맞는 인덱스를 따라가며 일치 여부만 본다. 흔한 단어(일치가 많은 검색어)에 쓴다.
    by_level — 레벨 색인으로 찾는다: 범위(>=) 대신 레벨을 하나씩 적어야 뒤의 시간 범위까지 색인으로 좁혀진다. kind의 +는 kind 색인을 고르지 않게 한다."""
    _no_guessing(f)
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
        w.append(_NOT_TWIN)
    q = fts_query(f.get("q"))
    if _collected(f):
        w.append(("+" if f["_hits"] is _MANY else "") + "e.id IN (SELECT id FROM temp.hit)")
    elif q:
        # scan: 단항 +로 rowid 조회를 막아 인덱스를 훑으며 일치 여부만 본다
        w.append(("+" if scan else "") + "e.id IN (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ?)"); p.append(q)
        if f.get("masked_only"):      # 마스킹 사본만 보는 역할: 건수·그래프·상위 값까지 모두 이 조건을 지난다
            w.append(_VISIBLE); p.append(_viewer_query(q))
    return " AND ".join(w), p


# viewer의 전문 검색은 가릴 것이 있는 줄을 Python으로 확인한다. 그런 줄이 많은 검색이 몰려도 콘솔의 나머지가 돌게 한다:
# 웹의 작업 스레드 8개 가운데 이 검색이 쓰는 것은 줄 서는 것까지 VIEWER_LINE개이고, 실제로 도는 것은 VIEWER_AT_ONCE개, 하나는 VIEWER_SECONDS초까지다.
VIEWER_AT_ONCE, VIEWER_LINE, VIEWER_SECONDS = 2, 5, 8
_line, _turn = threading.BoundedSemaphore(VIEWER_LINE), threading.BoundedSemaphore(VIEWER_AT_ONCE)


def _run_viewer(c, sql, p):
    if not _line.acquire(blocking=False):
        raise QueryError("지금 검색이 몰려 있습니다. 잠시 뒤에 다시 검색하세요")
    try:
        if not _turn.acquire(timeout=VIEWER_SECONDS):
            raise QueryError("지금 검색이 몰려 있습니다. 잠시 뒤에 다시 검색하세요")
        try:
            end = time.monotonic() + VIEWER_SECONDS
            c.set_progress_handler(lambda: time.monotonic() > end, 200)
            try:
                return c.execute(sql, p).fetchall()
            except sqlite3.OperationalError as e:
                if "interrupted" in str(e):
                    raise QueryError("검색이 오래 걸려 멈췄습니다. 기간을 줄이거나 더 드문 단어로 찾으세요")
                if "mask_check" in str(e):      # 예전 판의 DB: 반입기가 새로 떠서 표를 만들 때까지 줄마다 확인한다
                    return c.execute(sql.replace(maskcheck.CLEAN, "0"), p).fetchall()
                raise
            finally:
                c.set_progress_handler(None, 0)
        finally:
            _turn.release()
    finally:
        _line.release()


def _run(c, sql, p):
    try:
        return _run_viewer(c, sql, p) if _VISIBLE in sql else c.execute(sql, p).fetchall()
    except sqlite3.OperationalError as e:
        if "fts5" in str(e) or "syntax" in str(e) or "unterminated" in str(e):
            raise QueryError(f"검색식 오류: {e}")
        raise


COMMON_HITS = 5000   # 일치가 이보다 많은 검색어는 '흔한 단어'로 보고 scan 형태를 쓴다


def _common(c, q):
    return _run(c, "SELECT count(*) FROM (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ? LIMIT ?)",
                [q, COMMON_HITS + 1])[0][0] > COMMON_HITS


_FEW, _MANY = object(), object()      # 모아 둔 번호가 적으면 그 줄들을 바로 읽고, 많으면 시간순으로 가며 들어 있는지 본다


@contextlib.contextmanager
def matched(c, f):
    """한 화면이 같은 검색어로 목록·그래프·상위 값을 따로 물을 때, 맞는 줄의 번호를 한 번만 모아 셋이 함께 쓴다.
    흔한 단어에서는 이 모으기가 가장 비싸다(100만 건 가운데 68만 건이 맞는 단어: 한 번에 약 0.2초). viewer는 가린 사본에서도 보이는지까지 여기서 한 번만 확인한다.
    모으고 읽는 동안 한 스냅샷을 본다: 그사이 지워진 번호를 새 로그가 다시 써도 섞이지 않는다."""
    q = fts_query(f.get("q"))
    if not q or c.in_transaction or not (f.get("masked_only") or _common(c, q)):
        yield f
        return
    _no_guessing(f)
    lo, hi = time_window(f)
    c.execute("CREATE TEMP TABLE IF NOT EXISTS hit(id INTEGER PRIMARY KEY)")
    c.execute("BEGIN")
    try:
        c.execute("DELETE FROM temp.hit")
        _run(c, "INSERT INTO temp.hit SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ?", [q])
        if f.get("masked_only"):
            # 가릴 것이 있는 줄은 가린 사본의 색인에 다시 묻고, 사본이 없는 줄만 한 줄씩 마스킹해 본다. 나머지는 색인이 찾은 그대로다
            _viewer_query(q)
            scope, unknown = _doubtful(c)
            if unknown:
                c.execute("DELETE FROM temp.hit WHERE id IN (SELECT id FROM ev.mask_shown) AND id NOT IN (SELECT rowid FROM ev.mask_fts WHERE mask_fts MATCH ?)", (q,))
            _run(c, f"DELETE FROM temp.hit WHERE id IN (SELECT e.id FROM {scope} WHERE e.ts BETWEEN ? AND ? {unknown} AND NOT {_VISIBLE})", [lo, hi, q])
        few = c.execute("SELECT count(*) FROM (SELECT 1 FROM temp.hit LIMIT ?)", (COMMON_HITS + 1,)).fetchone()[0] <= COMMON_HITS
        yield {**f, "_hits": _FEW if few else _MANY}
    finally:
        rollback(c)      # 읽기만 했다. 모은 번호도 함께 버린다


def _doubtful(c):
    """맞은 줄 가운데 '가릴 것이 없다'고 확인되지 않은 것이 모두 들어 있는 가장 좁은 범위와, 가린 사본이 있는 줄을 빼는 조건(사본을 믿을 수 없으면 빈 글자).
    무엇을 뺄지는 _VISIBLE이 다시 정한다."""
    scope, unknown = "temp.hit h CROSS JOIN ev.events e ON e.id=h.id", ""
    meta = dict(c.execute("SELECT key, value FROM ev.meta WHERE key LIKE 'mask_%' OR key='shown_rules'").fetchall())
    if meta.get("mask_rules") == maskcheck.RULES_ID:
        if int(meta.get("mask_from") or 2) <= 1:
            scope = "ev.mask_check m CROSS JOIN temp.hit h ON h.id=m.id CROSS JOIN ev.events e ON e.id=m.id"
        if meta.get("shown_rules") == maskcheck.SHOWN_ID:
            unknown = "AND e.id NOT IN (SELECT id FROM ev.mask_shown)"
    return scope, unknown


def _collected(f):
    return f.get("_hits") in (_FEW, _MANY)


def _wide(c, f, q):
    return bool(q) and not _collected(f) and _common(c, q)


def _level_only(f):
    """레벨이 가장 좁은 조건인가. 자산·규칙·사용자·IP·검색어가 있으면 그쪽 색인이 낫다."""
    return bool(f.get("level")) and not any(f.get(k) for k in ("agent", "rule", "user", "ip", "q"))


def _rare_level(c, f):
    """그 레벨 이상이 드문가. 흔하면 시간순으로 읽다가 한 쪽이 차면 멈추는 편이 빠르다."""
    if not _level_only(f):
        return False
    w, p = where({k: f.get(k) for k in ("range", "from", "to", "level")} | {"test": "1"}, by_level=True)
    return _run(c, f"SELECT count(*) FROM (SELECT 1 FROM ev.events e WHERE {w} LIMIT ?)", p + [COMMON_HITS + 1])[0][0] <= COMMON_HITS


def search_page(c, f, limit=100, cursor=None):
    """목록만 필요할 때 최근 후보의 FTS 구간부터 확인한다. 후보가 부족하면 기존 검색을 그대로 쓴다."""
    q = fts_query(f.get("q"))
    if q and set(f) <= {"from", "to", "range", "kind", "q", "test"} and not c.in_transaction and 1 <= limit <= 100:
        c.execute("BEGIN")
        try:
            w, args = where({k:v for k,v in f.items() if k != "q"})
            if cursor:
                try:
                    ts, index = map(int, cursor.split(","))
                except ValueError:
                    raise QueryError("bad cursor")
                w += " AND (e.ts,e.id)<(?,?)"
                args.extend((ts,index))
            ids = [r[0] for r in _run(c, f"SELECT e.id FROM ev.events e WHERE {w} ORDER BY e.ts DESC,e.id DESC LIMIT 512", args)]
            spans = []
            for i in sorted(ids):
                if not spans or i > spans[-1][1]+32:
                    spans.append([i,i])
                else:
                    spans[-1][1] = i
            if 0 < len(spans) <= 8:
                hits = {r[0] for a,b in spans for r in _run(c, "SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ? AND rowid BETWEEN ? AND ?", (q,a,b))}
                selected = [i for i in ids if i in hits][:limit+1]
                if len(selected)>limit:
                    rows = _run(c, f"SELECT {COLS} FROM ev.events WHERE id IN ({','.join('?'*limit)}) ORDER BY ts DESC,id DESC", selected[:-1])
                    return rows, f"{rows[-1]['ts']},{rows[-1]['id']}"
        finally:
            rollback(c)
    with matched(c, f) as g:
        return search(c, g, limit, cursor)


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
    w, p = where(f, scan=_wide(c, f, q), by_level=_rare_level(c, f))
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
    w, p = where(f, scan=_wide(c, f, q), by_level=_level_only(f))
    if not q or f.get("_hits") is _MANY:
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
    w, p = where(f, scan=_wide(c, f, q), by_level=_rare_level(c, f))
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


def public_uid(r, full):
    """화면과 API에 내보내는 이벤트 번호. uid에는 원문 줄의 해시가 들어 있어, 가린 사본만 보는 사람이 가려진 값을 짐작해 넣고
    해시를 맞춰 보면 몇 번이든 조용히 확인할 수 있다. 그런 사람에게는 행 번호만 준다."""
    return r["uid"] if full else f"n:{r['id']}"


def masked_columns(d):
    """로그의 값이 들어가는 칸을 가린다. 본문만 가리면 같은 값이 계정·규칙 설명 칸으로 새어 나간다."""
    from .masking import mask
    for k in ("message", "rule_desc", "src_ip", "dst_ip", "user", "location", "program", "orig_ts"):
        if isinstance(d.get(k), str):
            d[k] = mask(d[k])[0]
    return d


def by_id(c, i):
    return c.execute("SELECT * FROM ev.events WHERE id=?", (i,)).fetchone()


def get_many(c, uids):
    return c.execute(f"SELECT * FROM ev.events WHERE uid IN ({','.join('?' * len(uids))})", list(uids)).fetchall() if uids else []


def alerts_after(c, last_id, limit=2000):
    """상관분석용: id 순으로 새 경보."""
    return c.execute(f"SELECT {COLS} FROM ev.events e WHERE e.id>? AND e.kind='alert' ORDER BY e.id LIMIT ?",
                     (last_id, limit)).fetchall()


def waiting_for_correlation(c, cursor):
    """상관분석이 아직 보지 않은 가장 오래된 경보가 반입된 시각. 없으면 None."""
    r = c.execute("SELECT ingested_at FROM ev.events WHERE +kind='alert' AND id>? ORDER BY id LIMIT 1", (cursor,)).fetchone()
    return r[0] if r else None


def max_id(c):
    return c.execute("SELECT ifnull(max(id),0) FROM ev.events").fetchone()[0]


def related_event(c, alert):
    """경보 → archives 원본 이벤트 연결(실험적): 같은 agent·location·message, 시각 ±2초. 없으면 None(연결 불확실)."""
    return c.execute(
        "SELECT id, uid FROM ev.events WHERE kind='event' AND agent_id IS ? AND ts BETWEEN ? AND ? AND location IS ?"
        " AND message IS ? ORDER BY abs(ts-?) LIMIT 1",
        (alert["agent_id"], alert["ts"] - 2000, alert["ts"] + 2000, alert["location"], alert["message"], alert["ts"])
    ).fetchone()


def node(a):
    """자산 하나를 가리키는 값: (키, SQL 조건, 파라미터). 에이전트가 없는 Syslog 장비는 모두 agent 000으로 들어오므로 보낸 주소로 가른다."""
    if a["agent_id"] != "000":
        return a["agent_id"], "agent_id=?", [a["agent_id"]]
    dev = a["agent_name"] if a["agent_name"] == a["location"] else None
    return f"000@{dev}" if dev else "000", "agent_id=? AND agent_name IS ?", ["000", a["agent_name"]]


@functools.lru_cache(4096)
def is_local(ip):
    """자기 자신을 가리키는 주소인가. 노드마다 127.0.0.1이 있으므로 이 값이 같다고 같은 상대가 아니다."""
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return str(ip).lower() in ("localhost", "localhost.localdomain")
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_loopback or a.is_unspecified


@functools.lru_cache(4096)
def per_node(ip):
    """노드마다 따로 있어서, 두 노드에 같은 글자로 적혀도 같은 상대가 아닌 주소인가: 자기 자신, 링크로컬(fe80::1), 도커 기본 다리(172.17.0.1)."""
    if is_local(ip) or ip == "172.17.0.1":
        return True
    try:
        return ipaddress.ip_address(ip).is_link_local
    except (ValueError, TypeError):
        return False


def node_cond(key):
    """node가 만든 노드 키 → SQL 조건과 값. '000@주소'는 에이전트 없는 Syslog 장비, '000'은 Manager 자신이다."""
    aid, _, dev = key.partition("@")
    if dev:
        return "agent_id=? AND agent_name=?", [aid, dev]
    return ("agent_id=? AND agent_name IS NOT location", ["000"]) if aid == "000" else ("agent_id=?", [aid])


def spellings(ip):
    """같은 주소가 DB에 적혀 있을 수 있는 두 모양. 지금은 반입할 때 한 모양으로 맞추지만(normalize.same_ip) 예전에 반입한 줄은 그대로다."""
    return [ip, f"::ffff:{ip}" if "." in ip and ":" not in ip else ip]


class Addresses(dict):
    """{주소: {노드 키}}와, 살펴보는 기간에 이름이 다른 에이전트 둘 이상이 써서 누구인지 알 수 없는 주소(unclear). 다시 등록해 번호만 바뀐 노드는 이름이 같다."""

    def __init__(self, found=(), names=()):
        super().__init__(found)
        self.names = dict(names)      # {에이전트 번호: 이름}
        self.unclear = {ip for ip, keys in self.items() if len({self.names.get(k) for k in keys}) > 1}

    def add(self, ip, aid, name):
        self.names.setdefault(aid, name)
        self.setdefault(ip, set()).add(aid)
        if len({self.names.get(k) for k in self[ip] if not k.startswith("000@")}) > 1:
            self.unclear.add(ip)


def node_addresses(c, lo, hi, agents=()):
    """우리 노드의 주소 {주소: {노드 키}}. 에이전트마다 기간의 시작과 끝에 적힌 주소를 쓰고(그 사이 바뀌었으면 둘 다), 기간에 기록이 없으면 앞선 일주일, 그것도 없으면 Manager의 목록(agents)을 쓴다.
    그 기간에 실제로 쓴 노드가 있는 주소에는 예전 주인(다시 등록하기 전의 번호 등)을 넣지 않는다.
    Syslog 장비는 보낸 주소가 곧 노드의 주소다. 같은 주소를 쓰는 노드가 둘이면 둘 다 넣는다."""
    from .normalize import same_ip
    out, before, known, names = {}, {}, set(), {}
    # 번호를 하나씩 건너뛰며 읽는다(색인만). DISTINCT는 색인 전체를 훑는다
    for (aid,) in c.execute("WITH RECURSIVE a(id) AS (SELECT min(agent_id) FROM ev.events UNION ALL"
                            " SELECT (SELECT min(agent_id) FROM ev.events WHERE agent_id>a.id) FROM a WHERE a.id IS NOT NULL)"
                            " SELECT id FROM a WHERE id IS NOT NULL").fetchall():
        if aid == "000":
            continue
        # 오래전에 떠난 에이전트의 주소가 지금은 남의 것일 수 있어 일주일 전까지만 본다
        for to, args, order in ((out, (lo, hi), "DESC"), (out, (lo, hi), "ASC"), (before, (lo - 7 * 86400_000, lo), "DESC")):
            if to is before and aid in known:
                continue
            r = c.execute(f"SELECT agent_ip, agent_name FROM (SELECT agent_ip, agent_name FROM ev.events WHERE agent_id=? AND ts BETWEEN ? AND ? ORDER BY ts {order} LIMIT 200)"
                          " WHERE agent_ip IS NOT NULL LIMIT 1", (aid, *args)).fetchone()
            if r and not is_local(r[0]):
                to.setdefault(same_ip(r[0]), set()).add(aid)
                known.add(aid)
                names[aid] = r[1]
    listed = {}
    for a in agents:
        aid, ip = str(a.get("id") or ""), a.get("ip")
        if aid and aid not in known and ip and ip != "any" and not is_local(ip):
            listed.setdefault(same_ip(ip), set()).add(aid)
            names[aid] = a.get("name")
    out = Addresses({**listed, **before, **out}, names)
    devices = []
    try:
        devices = c.execute("SELECT DISTINCT location FROM ev.source_hours WHERE agent_id='000' AND agent_name=location").fetchall()
    except sqlite3.OperationalError as e:   # 예전 판의 DB: 반입기가 새로 떠서 표를 만들 때까지
        if "no such table" not in str(e):
            raise
    if not devices or lo < time.time() * 1000 - 86400_000:   # 집계 표는 최근 것만 있다. 지난 사건이면 그 기간의 로그에서 찾는다
        devices += c.execute("SELECT DISTINCT location FROM ev.events WHERE agent_id='000' AND ts BETWEEN ? AND ? AND agent_name=location", (lo, hi)).fetchall()
    for (dev,) in devices:
        out.setdefault(same_ip(dev), set()).add(f"000@{dev}")
    return out


# 노드와 규칙마다 최신 것부터 번호(nth)를 매겨 번호가 작은 것부터 돌려준다. 한 노드나 한 규칙의 로그가 쏟아져도 나머지가 잘리지 않는다.
# 로그인 성공은 출발지와 계정마다 따로 매긴다: 감시·백업 계정의 로그인이 수십 번 있어도 공격자의 한 번이 밀려나지 않는다. 묶음마다 가장 오래된 것(old=1)도 늘 남긴다.
_PART = ("PARTITION BY have, agent_id, CASE WHEN agent_id='000' THEN agent_name END, kind, rule_id,"
         " CASE WHEN rule_groups LIKE '%,authentication_success,%' OR rule_id='40112' THEN ifnull(src_ip,'')||' '||ifnull(user,'') END")
_RELATED = ("SELECT * FROM (SELECT *, row_number() OVER (" + _PART + " ORDER BY ts DESC, id DESC) nth, row_number() OVER (" + _PART + " ORDER BY ts, id) old"
            " FROM (SELECT uid, id, ts, kind, agent_id, agent_name, location, user, src_ip, dst_ip, rule_id, rule_level, rule_groups,"
            " e.uid IN (SELECT event_uid FROM evidence WHERE incident_id=?) have"
            " FROM ev.events e WHERE ({cond}) AND e.ts BETWEEN ? AND ? AND e.test=0{extra}"
            " AND " + _NOT_TWIN + "))"
            " WHERE nth<=? OR old=1 ORDER BY min(nth, old), kind, rule_level DESC, ts DESC LIMIT 5000")


def related(c, iid, cond, params, lo, hi, limit, extra=""):
    """조건에 맞는 로그. have는 이미 사건 iid의 증거인가. cond·extra는 related.py의 상수로만 만든다(값은 모두 params)."""
    return c.execute(_RELATED.format(cond=cond, extra=extra), [iid, *params, lo, hi, limit]).fetchall()


def user_nodes(c, user, lo, hi):
    """그 이름의 기록이 있는 노드와 건수."""
    return [(node(r)[0], r["n"]) for r in c.execute(
        "SELECT agent_id, agent_name, min(location) location, count(*) n FROM ev.events WHERE user=? AND ts BETWEEN ? AND ? AND test=0"
        " GROUP BY agent_id, CASE WHEN agent_id='000' THEN agent_name END", (user, lo, hi))]


def sources(c, now=None):
    """데이터 소스(agent × location)별 마지막 수신·유입량. events(archives) 기준, 없으면 alert도 포함.
    24시간 창 안의 온전한 시간은 시간별 집계(source_hours)에서, 창의 앞쪽 끝이 잘라 낸 한 시간 조각만 로그에서 센다. 숫자는 sources_scan과 같다."""
    now = now or int(time.time() * 1000)
    t24, t1 = now - 86400_000, now - 3600_000
    # Only the 1h boundary can reuse a whole bucket when the excluded
    # prefix is empty. At 24h, retention may have removed that prefix from
    # events while leaving its counts in the summary until the next hour.
    # Probe and read in one statement so a late insert cannot race the check.
    h24 = -(-t24 // 3600_000)
    floor, part = divmod(t1, 3600_000)
    try:
        return c.execute(
            "WITH bounds(h1) AS (SELECT CASE WHEN EXISTS("
            "SELECT 1 FROM ev.events INDEXED BY ev_ts WHERE ts>=? AND ts<? AND test=0) THEN ? ELSE ? END) "
            "SELECT nullif(agent_id,x'') agent_id, agent_name, nullif(location,x'') location, decoder, max(last_ts) last_ts,"
            " sum(n) n24, sum(n>0) hours, sum(n1h) n1h, sum(alerts) alerts FROM ("
            "SELECT agent_id, location, agent_name, decoder, last_ts, n, iif(hour>=(SELECT h1 FROM bounds),n,0) n1h, alerts FROM ev.source_hours WHERE hour>=?"
            " UNION ALL SELECT ifnull(agent_id,x''), ifnull(location,x''), agent_name, decoder, max(ts), count(*), 0, sum(kind='alert')"
            " FROM ev.events INDEXED BY ev_ts WHERE ts>=? AND ts<? AND test=0 GROUP BY agent_id, location"
            " UNION ALL SELECT ifnull(agent_id,x''), ifnull(location,x''), NULL, NULL, 0, 0, count(*), 0"
            " FROM ev.events INDEXED BY ev_ts WHERE ts>=? AND ts<(SELECT h1*3600000 FROM bounds) AND test=0 GROUP BY agent_id, location"
            ") GROUP BY 1, 3 ORDER BY 1, n24 DESC",
            (floor * 3600_000, t1, floor + bool(part), floor, h24, t24, h24 * 3600_000, t1)).fetchall()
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


def ingest_gaps(c, since):
    """로그가 빠졌을 수 있는 구간(원문이 없는 기록)과 읽지 못한 줄(원문이 있는 기록)의 수. 모든 화면이 부르므로 색인만 읽는다(db.EVENTS_SCHEMA의 ie_gap, ie_bad)."""
    return tuple(c.execute(f"SELECT count(*) FROM ev.ingest_errors WHERE ts>=? AND line{op}''", (since,)).fetchone()[0] for op in ("=", "!="))


SILENT_DAYS, SILENT_HOURS = 7, 6


def silent_nodes(c, now=None):
    """들어오던 로그가 한 시간 넘게 끊긴 노드: [(에이전트 번호, 이름, 마지막 로그의 시각)]. '들어오던'은 마지막 로그 앞의 24시간 가운데 SILENT_HOURS시간 넘게 로그가 있었다는 뜻이다.
    지금부터 24시간을 되돌아보면 안 된다: 끊긴 지 오래될수록 그 안에 든 시간이 줄어, 하루쯤 지나면 끊긴 노드가 조용히 목록에서 사라진다.
    에이전트 없는 장비는 번호가 모두 000이라 이름으로 가른다. SILENT_DAYS가 지나면 치운 장비로 보고 더 말하지 않는다."""
    now, nodes = now or int(time.time() * 1000), {}
    try:
        got = c.execute("SELECT agent_id, agent_name, hour, max(last_ts) last FROM ev.source_hours WHERE hour>=? GROUP BY agent_id, agent_name, hour ORDER BY hour",
                        ((now - SILENT_DAYS * 86400_000) // 3600_000,)).fetchall()
    except sqlite3.OperationalError as e:
        if "no such table" not in str(e):
            raise
        return []      # 예전 판의 DB: 반입기가 새로 떠서 표를 만들 때까지. 그동안은 반입기가 멈췄다고 화면에 나온다
    for r in got:
        nodes.setdefault((r["agent_id"], r["agent_name"] if r["agent_id"] == "000" else None), []).append(r)
    out = []
    for (aid, _), rows in nodes.items():
        last = max(r["last"] for r in rows)
        if last < now - 3600_000 and len({r["hour"] for r in rows if r["hour"] > last // 3600_000 - 24}) >= SILENT_HOURS:
            out.append((aid, rows[-1]["agent_name"], last))
    return out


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
    # 알지 못하는 조건도 원본 경로로 보낸다. viewer 검색, 노드·분류 필터를 우회하지 않는다.
    if set(f) <= {"range", "from", "to", "masked_only", "status"} and f.get("status", "open") in ("open", "new", "all"):
        w, p = _alert_where(f)
        lo, hi = p[:2]
        if lo >= 0 and 2 * ah.HOUR <= hi-lo <= ah.KEEP * ah.HOUR:
            own = not c.in_transaction
            if own:
                c.execute("BEGIN")
            try:
                rows = _hour_groups(c, w, p, limit)
                if rows is not None:
                    return rows
            finally:
                if own:
                    rollback(c)
    return alert_groups_scan(c, f, limit)


def _hour_groups(c, w, p, limit):
    lo, hi = p[:2]
    start, end = lo // ah.HOUR, hi // ah.HOUR
    # 작은 DB는 압축 해제 비용보다 원본 조회가 싸다. 행을 세지 않고 기본키 상한으로 가른다.
    if not c.execute("SELECT 1 FROM ev.events WHERE id>=20000 LIMIT 1").fetchone():
        return None
    if not c.execute("SELECT 1 FROM ev.sqlite_master WHERE name='alert_hours'").fetchone():
        return None
    # 분류 상태는 별도 DB에 있다. 한 건이라도 분류한 시간은 현재 상태와 원본을 함께 읽는다.
    if c.execute("SELECT 1 FROM alert_state LIMIT 1 OFFSET 5000").fetchone():
        return None
    dirty = {r[0] for r in c.execute(
        "SELECT DISTINCT e.ts/3600000 FROM alert_state s CROSS JOIN ev.events e ON e.uid=s.uid WHERE e.ts BETWEEN ? AND ?", (lo, hi))}
    cached = {}
    size = 0
    for h, data, check in c.execute("SELECT hour,payload,digest FROM ev.alert_hours WHERE hour>? AND hour<?", (start,end)):
        if data is None:  # 집계 한도를 넘긴 시간
            return None
        if h in dirty or not isinstance(data, bytes) or check != ah.digest(h, data):
            continue
        size += len(data)
        if size > 8 << 20:
            return None
        cached[h] = data
    if end-start+1-len(cached) > 12 or not cached:
        return None
    raw = ah.GROUP.format(source="ev.events e INDEXED BY ev_kind_ts LEFT JOIN alert_state s ON s.uid=e.uid",
                          linked="sum(s.incident_id IS NOT NULL)", condition=w)

    def chunks():
        for h in range(start, end+1):
            if h in cached:
                yield json.loads(zlib.decompress(cached[h]))
            else:
                yield ah.parts(c, raw, [max(lo,h*ah.HOUR), min(hi,(h+1)*ah.HOUR-1), *p[2:]])
    return ah.combine(chunks(), limit)


def alert_groups_scan(c, f, limit=200):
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
        if not isinstance(m, dict) or not all(isinstance(m.get(k) or [], list) for k in ("id", "technique", "tactic")):
            continue
        m = {k: [str(x) for x in m.get(k) or [] if x is not None] for k in ("id", "technique", "tactic")}      # 이상한 값 하나로 화면 전체가 멈추지 않게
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
    _no_guessing(f)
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
        if f.get("masked_only"):
            _, unknown = _doubtful(c)
            if unknown:      # 사본이 있는 줄은 사본의 색인에만 묻는다(matched와 같은 까닭). 나머지만 한 줄씩 본다
                w.append("(e.id NOT IN (SELECT id FROM ev.mask_shown) OR e.id IN (SELECT rowid FROM ev.mask_fts WHERE mask_fts MATCH ? AND rowid>?))"); p += [q, after_id]
                w.append(f"(e.id IN (SELECT id FROM ev.mask_shown) OR {_VISIBLE})"); p.append(_viewer_query(q))
            else:
                w.append(_VISIBLE); p.append(_viewer_query(q))
    w = " AND ".join(w)
    rows = _run(c, f"SELECT {COLS} FROM ev.events e WHERE {w} ORDER BY e.id DESC LIMIT ?", p + [limit])
    # 목록의 가장 새 행까지만 센다: 그 뒤에 들어온 행은 건너뛴 것이 아니라 다음 조회에 나온다
    skipped = _run(c, f"SELECT count(*) FROM ev.events e WHERE {w} AND e.id<=?", p + [rows[0]["id"]])[0][0] - limit if len(rows) == limit else 0
    return rows[::-1], max(0, skipped)


def cves(c, since_ms):
    """우리 경보 원문에 나온 CVE만 모은다(외부 피드·패키지 대조 없음).
    설정 점검(SCA) 경보는 자산·점검 항목별 최신 결과로 영향 여부를 가른다: 실패 = 영향, 통과 = 조치됨."""
    from .humanize import CVE_RE
    from .normalize import loads
    out = {}
    for r in c.execute("SELECT uid, ts, rule_id, rule_desc, agent_id, agent_name, location, raw FROM ev.events"
                       " WHERE kind='alert' AND test=0 AND ts>=? AND instr(raw,'CVE-')>0 ORDER BY ts", (since_ms,)):
        j = loads(r["raw"])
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
            d["_h"][(node(r)[0], src[0])] = (state, (r["agent_id"], r["agent_name"]))  # 시간순이라 마지막에 남는 것이 최신 결과
    for d in out.values():
        hit = {who for st, who in d["_h"].values() if st in ("affected", "seen")}
        d["affected"] = sorted(hit, key=str)
        for key, s in d["sources"].items():
            s["failed"] = any(st == "affected" for (_, k), (st, _) in d["_h"].items() if k == key)
        d["cleared"] = sorted({who for _, who in d.pop("_h").values()} - hit, key=str)
        d["attack"] = any(not s["sca"] for s in d["sources"].values())
    return sorted(out.values(), key=lambda d: (-len(d["affected"]), -d["last"]))
