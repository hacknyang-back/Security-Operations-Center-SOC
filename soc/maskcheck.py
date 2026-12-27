"""가림 표시 표(events.db의 mask_check): 마스킹이 무언가를 가리는 로그의 번호.

viewer의 전문 검색은 일치한 줄마다 '가린 사본에서도 그 단어가 보이는가'를 확인한다(store.visible). 줄마다 Python으로 마스킹하면
흔한 단어에서 몇 초씩 걸리고 그동안 콘솔 전체가 느려진다. 대부분의 줄은 가릴 것이 없으므로, 반입할 때 한 번만 확인해 '가릴 것이 있는 줄'만 적어 둔다.

틀려도 새지 않게 만든 순서
- 새 줄은 트리거가 먼저 '확인 필요'로 넣는다. 확인해서 가릴 것이 없을 때만 뺀다. 이 표를 모르는 예전 판이 반입한 줄도 그래서 표에 남는다.
- 표에 없다고 깨끗한 것이 아니다: 번호가 mask_from 이상이고, 마스킹 규칙의 지문(mask_rules)이 지금 코드와 같을 때만 그렇게 본다.
- 가릴 것이 있는 줄은 가린 사본(mask_shown)과 그 색인(mask_fts)도 함께 남긴다. viewer의 검색은 원문을 다시 마스킹하지 않고 이 색인에 묻는다:
  빠르고, 가려진 글자가 맞았는지에 따라 하는 일이 달라지지 않는다. 사본이 없는 줄(긴 줄, 아직 확인하지 않은 줄)만 한 줄씩 마스킹해 본다.
- 지문이 다르면(규칙을 고친 판) 처음부터 다시 확인한다. 그동안은 예전처럼 한 줄씩 마스킹해 확인하므로 느릴 뿐 결과는 같다.
"""
import hashlib
import json
import logging
import re
import time
from pathlib import Path

from .masking import mask

log = logging.getLogger("hnsoc.maskcheck")
RULES_ID = hashlib.sha256((Path(__file__).with_name("masking.py")).read_bytes()).hexdigest()[:32]
SHOWN_ID = RULES_ID + "-1"      # 가린 사본을 만든 방법의 지문. 사본을 만드는 법(shown)을 고치면 끝의 수를 올린다
SHOWN_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS mask_shown(id INTEGER PRIMARY KEY, message TEXT, rule_desc TEXT)",
    "CREATE VIRTUAL TABLE IF NOT EXISTS mask_fts USING fts5(message, rule_desc, content='mask_shown', content_rowid='id', tokenize='{tokenizer}')",
    "CREATE TRIGGER IF NOT EXISTS mask_shown_ai AFTER INSERT ON mask_shown BEGIN INSERT INTO mask_fts(rowid, message, rule_desc) VALUES (new.id, new.message, new.rule_desc); END",
    "CREATE TRIGGER IF NOT EXISTS mask_shown_ad AFTER DELETE ON mask_shown BEGIN"
    " INSERT INTO mask_fts(mask_fts, rowid, message, rule_desc) VALUES ('delete', old.id, old.message, old.rule_desc); END",
    # 로그가 지워지면 사본도 지운다. 예전 판으로 되돌려도 DB 안의 트리거라서 그대로 돈다
    "CREATE TRIGGER IF NOT EXISTS events_ms AFTER DELETE ON events BEGIN DELETE FROM mask_shown WHERE id=old.id; END",
)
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

    def reset_shown():
        for sql in SHOWN_SCHEMA:
            c.execute(sql.replace("{tokenizer}", _get(c, "fts_tokenizer") or "unicode61"))
        c.execute("DELETE FROM mask_shown")
        _set(c, shown_rules=SHOWN_ID, shown_from=c.execute("SELECT ifnull(max(id),0)+1 FROM events").fetchone()[0])
    if _get(c, "shown_rules") != SHOWN_ID or not c.execute("SELECT 1 FROM sqlite_master WHERE name='events_ms'").fetchone():
        _write(c, reset_shown)
    if _get(c, "shown_seen") != _get(c, "mask_seen"):      # 예전 판으로 되돌린 동안 들어온 줄은 확인만 되고 사본이 없다. 사본이 없는 줄을 처음부터 다시 찾는다
        _write(c, lambda: _set(c, shown_seen=_get(c, "mask_seen") or 0, shown_from=c.execute("SELECT ifnull(max(id),0)+1 FROM events").fetchone()[0]))


_PLACE = re.compile(r"\[MASKED:\w+\]")
_GLUED = re.compile("^(?:[^\\W_]|[\u0300-\u036f])+")
GAP = " \ue000 "      # 가린 자리. 색인에서 한 단어로 세는 글자라서, 떨어져 있던 앞뒤 단어가 구문으로 이어지지 않는다


def shown(masked):
    """마스킹한 글에서 화면에 온전히 보이는 단어만 남긴다: 가림 표시와, 표시에 바로 붙은 글자(-p[MASKED:secret]의 p)를 뺀다."""
    parts = _PLACE.split(masked)
    for i in range(len(parts)):
        if i:
            parts[i] = _GLUED.sub("", parts[i])
        if i < len(parts) - 1:      # 뒤에서부터 한 글자씩. 식으로 끝($)을 찾게 하면 글자마다 새로 시작해 긴 단어 하나에 길이의 제곱이 든다
            p, n = parts[i], len(parts[i])
            while n and (p[n - 1].isalnum() or "\u0300" <= p[n - 1] <= "\u036f"):
                n -= 1
            parts[i] = p[:n]
    return GAP.join(parts)


LONG = 8192        # 글자. 이보다 긴 줄은 확인하지 않고 '확인 필요'로 둔다: 마스킹 비용이 길이에 비례해서, 일부러 만든 긴 줄이 반입을 붙잡을 수 있다
SECONDS = .5       # 한 번에 확인하는 시간. 남은 줄은 한가할 때 이어서 한다. 그동안은 '확인 필요'라서 새지 않는다
_TEXT = "ifnull(length(e.message),0)+ifnull(length(e.rule_desc),0)<=" + str(LONG)
_COLS = f"e.id, CASE WHEN {_TEXT} THEN e.message END, CASE WHEN {_TEXT} THEN e.rule_desc END, {_TEXT}"      # 긴 줄은 읽어 오지도 않는다(메모리)


def _scan(c, sql, params):
    """한 줄씩 읽어 확인한다. 반환: ([(번호, 가릴 것이 있는가, 가린 사본)], 끝까지 봤는가)."""
    out, end, cur = [], time.monotonic() + SECONDS, c.execute(sql, params)
    for i, message, rule_desc, short in cur:
        out.append((i, *(_look(message, rule_desc) if short else (True, None))))
        if time.monotonic() > end:
            cur.close()
            return out, False
    return out, True


def _look(message, rule_desc):
    """(가릴 것이 있는가, 보이는 글). 확인하지 못했으면 사본이 없다(None)."""
    try:
        got = [mask(t) if t else (t, 0) for t in (message, rule_desc)]
        return (True, tuple(t and shown(t) for t, _ in got)) if any(n for _, n in got) else (False, None)
    except Exception:      # 마스킹이 실패한 줄 하나로 반입이 멈추지 않게. 확인하지 못한 줄은 '확인 필요'로 남는다
        log.exception("mask check failed")
        return True, None


def _keep_shown(c, rows):
    """가린 사본을 남긴다. 부르는 쪽의 트랜잭션 안에서 돈다."""
    have = [(i, *text) for i, _, text in rows if text]
    if have:
        c.execute("DELETE FROM mask_shown WHERE id IN (SELECT value FROM json_each(?))", (json.dumps([r[0] for r in have]),))
        c.executemany("INSERT INTO mask_shown SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM events WHERE id=?1)", have)


def new_rows(c, limit=5000):
    """아직 확인하지 않은 새 줄을 확인한다. 부르는 쪽의 트랜잭션 안에서 돈다."""
    seen = int(_get(c, "mask_seen") or 0)
    rows, _ = _scan(c, f"SELECT {_COLS} FROM mask_check m JOIN events e ON e.id=m.id WHERE m.id>? ORDER BY m.id LIMIT ?", (seen, limit))
    if not rows:
        return 0
    c.execute("DELETE FROM mask_check WHERE id IN (SELECT value FROM json_each(?))", (json.dumps([i for i, hides, _ in rows if not hides]),))
    _keep_shown(c, rows)
    _set(c, mask_seen=rows[-1][0], shown_seen=rows[-1][0])
    return len(rows)


def pending(c):
    return c.execute("SELECT 1 FROM mask_check WHERE id>? LIMIT 1", (int(_get(c, "mask_seen") or 0),)).fetchone() is not None


def backfill(c, limit=2000):
    """업데이트 전에 반입한 줄을 최신 것부터 조금씩 확인한다. 반환: 확인한 줄 수(0이면 끝났다)."""
    top = int(_get(c, "mask_from") or 0)
    if top <= 0:
        return 0
    rows, done = _scan(c, f"SELECT {_COLS} FROM events e WHERE e.id<? ORDER BY e.id DESC LIMIT ?", (top, limit))      # 오래 걸리는 확인은 쓰기 잠금 밖에서 한다
    hides = [(i,) for i, h, _ in rows if h]
    low = 0 if done and len(rows) < limit else rows[-1][0]

    def save():
        c.execute("DELETE FROM mask_check WHERE id>=? AND id<?", (low, top))
        c.executemany("INSERT OR IGNORE INTO mask_check SELECT id FROM events WHERE id=?", hides)
        _keep_shown(c, rows)
        _set(c, mask_from=low)
    _write(c, save)
    return len(rows)


def fill_shown(c, limit=1000):
    """업데이트 전에 '가릴 것이 있음'으로만 적힌 줄의 가린 사본을 최신 것부터 채운다. 반환: 본 줄 수(0이면 끝났다)."""
    top = int(_get(c, "shown_from") or 0)
    if top <= 0:
        return 0
    rows, done = _scan(c, f"SELECT {_COLS} FROM mask_check m JOIN events e ON e.id=m.id WHERE m.id<? AND m.id NOT IN (SELECT id FROM mask_shown) ORDER BY m.id DESC LIMIT ?", (top, limit))

    def save():
        _keep_shown(c, rows)
        _set(c, shown_from=0 if done and len(rows) < limit else rows[-1][0])
    _write(c, save)
    return len(rows)


def after_retention(c):
    """가장 새 줄까지 지웠으면 SQLite가 그 번호를 다시 쓴다. 다시 쓴 번호를 '이미 확인함'으로 보지 않게 한다."""
    top = c.execute("SELECT ifnull(max(id),0) FROM events").fetchone()[0]
    if int(_get(c, "mask_seen") or 0) > top:
        _set(c, mask_seen=top, shown_seen=top)
