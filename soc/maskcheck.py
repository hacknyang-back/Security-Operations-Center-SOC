"""가림 표시 표(events.db의 mask_check): 마스킹이 무언가를 가리는 로그의 번호.

viewer의 전문 검색은 일치한 줄마다 '가린 사본에서도 그 단어가 보이는가'를 확인한다(store.visible). 줄마다 Python으로 마스킹하면
흔한 단어에서 몇 초씩 걸리고 그동안 콘솔 전체가 느려진다. 대부분의 줄은 가릴 것이 없으므로, 반입할 때 한 번만 확인해 '가릴 것이 있는 줄'만 적어 둔다.

틀려도 새지 않게 만든 순서
- 새 줄은 트리거가 먼저 '확인 필요'로 넣는다. 확인해서 가릴 것이 없을 때만 뺀다. 이 표를 모르는 예전 판이 반입한 줄도 그래서 표에 남는다.
- 표에 없다고 깨끗한 것이 아니다: 번호가 mask_from 이상이고, 마스킹 규칙의 지문(mask_rules)이 지금 코드와 같을 때만 그렇게 본다.
- 지문이 다르면(규칙을 고친 판) 처음부터 다시 확인한다. 그동안은 예전처럼 한 줄씩 마스킹해 확인하므로 느릴 뿐 결과는 같다.
"""
import hashlib
import json
import logging
import time
from pathlib import Path

from .masking import mask

log = logging.getLogger("hnsoc.maskcheck")
RULES_ID = hashlib.sha256((Path(__file__).with_name("masking.py")).read_bytes()).hexdigest()[:32]
SCHEMA = (
    "CREATE TABLE IF NOT EXISTS mask_check(id INTEGER PRIMARY KEY)",
    "CREATE TRIGGER IF NOT EXISTS events_mi AFTER INSERT ON events BEGIN INSERT OR IGNORE INTO mask_check VALUES (new.id); END",
    "CREATE TRIGGER IF NOT EXISTS events_md AFTER DELETE ON events BEGIN DELETE FROM mask_check WHERE id=old.id; END",
)
# 이 조건이 참이면 가린 것이 없는 줄이다. 한 문장 안에서 읽으므로 표와 지문이 어긋나는 틈이 없다(지문이 다르면 값이 NULL이라 참이 되지 않는다)
CLEAN = ("(e.id>=(SELECT CAST(value AS INTEGER) FROM ev.meta WHERE key='mask_from' AND"
         f" (SELECT value FROM ev.meta WHERE key='mask_rules')='{RULES_ID}') AND e.id NOT IN (SELECT id FROM ev.mask_check))")


def _get(c, key):
    r = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r[0] if r else None


def _set(c, **kw):
    c.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", [(k, str(v)) for k, v in kw.items()])


def _write(c, fn):
    from .db import rollback
    c.execute("BEGIN IMMEDIATE")
    try:
        r = fn()
        c.execute("COMMIT")
        return r
    except BaseException:
        rollback(c)
        raise


def init(c):
    """표와 트리거를 만들고, 마스킹 규칙이 바뀌었으면 처음부터 다시 확인하게 한다."""
    def reset():
        for sql in SCHEMA:
            c.execute(sql)
        if _get(c, "mask_rules") != RULES_ID:
            top = c.execute("SELECT ifnull(max(id),0) FROM events").fetchone()[0]
            c.execute("DELETE FROM mask_check")
            _set(c, mask_from=top + 1, mask_seen=top, mask_rules=RULES_ID)
    if _get(c, "mask_rules") != RULES_ID or not c.execute("SELECT 1 FROM sqlite_master WHERE name='events_md'").fetchone():
        _write(c, reset)


LONG = 8192        # 글자. 이보다 긴 줄은 확인하지 않고 '확인 필요'로 둔다: 마스킹 비용이 길이에 비례해서, 일부러 만든 긴 줄이 반입을 붙잡을 수 있다
SECONDS = .5       # 한 번에 확인하는 시간. 남은 줄은 한가할 때 이어서 한다. 그동안은 '확인 필요'라서 새지 않는다
_TEXT = "ifnull(length(e.message),0)+ifnull(length(e.rule_desc),0)<=" + str(LONG)
_COLS = f"e.id, CASE WHEN {_TEXT} THEN e.message END, CASE WHEN {_TEXT} THEN e.rule_desc END, {_TEXT}"      # 긴 줄은 읽어 오지도 않는다(메모리)


def _scan(c, sql, params):
    """한 줄씩 읽어 확인한다. 반환: ([(번호, 가릴 것이 있는가)], 끝까지 봤는가)."""
    out, end, cur = [], time.monotonic() + SECONDS, c.execute(sql, params)
    for i, message, rule_desc, short in cur:
        out.append((i, not short or _hides(message, rule_desc)))
        if time.monotonic() > end:
            cur.close()
            return out, False
    return out, True


def _hides(message, rule_desc):
    try:
        return any(t and mask(t)[1] for t in (message, rule_desc))
    except Exception:      # 마스킹이 실패한 줄 하나로 반입이 멈추지 않게. 확인하지 못한 줄은 '확인 필요'로 남는다
        log.exception("mask check failed")
        return True


def new_rows(c, limit=5000):
    """아직 확인하지 않은 새 줄을 확인한다. 부르는 쪽의 트랜잭션 안에서 돈다."""
    seen = int(_get(c, "mask_seen") or 0)
    rows, _ = _scan(c, f"SELECT {_COLS} FROM mask_check m JOIN events e ON e.id=m.id WHERE m.id>? ORDER BY m.id LIMIT ?", (seen, limit))
    if not rows:
        return 0
    c.execute("DELETE FROM mask_check WHERE id IN (SELECT value FROM json_each(?))", (json.dumps([i for i, hides in rows if not hides]),))
    _set(c, mask_seen=rows[-1][0])
    return len(rows)


def pending(c):
    return c.execute("SELECT 1 FROM mask_check WHERE id>? LIMIT 1", (int(_get(c, "mask_seen") or 0),)).fetchone() is not None


def backfill(c, limit=2000):
    """업데이트 전에 반입한 줄을 최신 것부터 조금씩 확인한다. 반환: 확인한 줄 수(0이면 끝났다)."""
    top = int(_get(c, "mask_from") or 0)
    if top <= 0:
        return 0
    rows, done = _scan(c, f"SELECT {_COLS} FROM events e WHERE e.id<? ORDER BY e.id DESC LIMIT ?", (top, limit))      # 오래 걸리는 확인은 쓰기 잠금 밖에서 한다
    hides = [(i,) for i, h in rows if h]
    low = 0 if done and len(rows) < limit else rows[-1][0]

    def save():
        c.execute("DELETE FROM mask_check WHERE id>=? AND id<?", (low, top))
        c.executemany("INSERT OR IGNORE INTO mask_check SELECT id FROM events WHERE id=?", hides)
        _set(c, mask_from=low)
    _write(c, save)
    return len(rows)


def after_retention(c):
    """가장 새 줄까지 지웠으면 SQLite가 그 번호를 다시 쓴다. 다시 쓴 번호를 '이미 확인함'으로 보지 않게 한다."""
    top = c.execute("SELECT ifnull(max(id),0) FROM events").fetchone()[0]
    if int(_get(c, "mask_seen") or 0) > top:
        _set(c, mask_seen=top)
