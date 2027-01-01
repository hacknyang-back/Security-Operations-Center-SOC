"""데이터 소스 요약: 시간별 집계(source_hours)에서 읽은 숫자가 로그를 모두 세는 예전 방식과 같은지."""
import random
import sqlite3
import time

import pytest

from soc import db, ingest, store
from soc.normalize import INSERT_SQL

HOUR, DAY = 3600_000, 86400_000
COLS = ("uid", "kind", "ts", "orig_ts", "ingested_at", "agent_id", "agent_name", "agent_ip", "rule_id", "rule_level", "rule_desc", "rule_groups",
        "mitre", "src_ip", "dst_ip", "user", "decoder", "program", "location", "message", "test", "raw")
AGENTS = [("000", "mgr"), ("001", "web-01"), ("002", "db-02"), (None, None), ("", "빈 이름")]
PLACES = ["/var/log/auth.log", "journald", "EventChannel", "", None]


def row(uid, ts, agent=("001", "web-01"), location="journald", decoder="sshd", kind="event", test=0):
    d = {"uid": uid, "kind": kind, "ts": ts, "ingested_at": ts, "agent_id": agent[0], "agent_name": agent[1], "location": location,
         "decoder": decoder, "message": "m", "test": test, "raw": "{}"}
    return tuple(d.get(k) for k in COLS)


@pytest.fixture
def env(tmp_path):
    ev = db.init_events(str(tmp_path / "events.db"))
    c = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    yield ev, c, tmp_path
    c.close()
    ev.close()


def random_rows(rnd, now, n, tag="r"):
    """여러 소스, 이름과 디코더가 도중에 바뀌는 소스, 미래 시각, 테스트 로그가 섞인 사흘 치. 시각은 겹치지 않는다."""
    out = []
    for i, ts in enumerate(rnd.sample(range(now - 3 * DAY, now + 2 * HOUR), n)):
        aid, name = rnd.choice(AGENTS)
        out.append(row(f"{tag}{i}", ts, (aid, name and f"{name}-{rnd.randrange(3)}"), rnd.choice(PLACES), rnd.choice(["sshd", "sudo", None]),
                       rnd.choice(["event", "event", "alert"]), int(rnd.random() < .2)))
    return out


def norm(rows):
    return sorted((tuple(r) for r in rows), key=repr)


def same(c, now):
    new, old = store.sources(c, now), store.sources_scan(c, now)
    assert norm(new) == norm(old)
    key = [(r["agent_id"], -r["n24"]) for r in new]
    assert key == [(r["agent_id"], -r["n24"]) for r in old]   # 화면에 나오는 순서도 같다
    return new


def fast(c):
    """집계에서 읽고 있는가(로그 전체를 세는 쪽으로 물러서지 않았는가)."""
    seen = []
    c.set_trace_callback(seen.append)
    store.sources(c)
    c.set_trace_callback(None)
    return not any("count(*) hours" in s for s in seen)     # sources_scan의 질의


@pytest.mark.parametrize("seed", range(6))
def test_same_numbers_as_counting_every_event(env, seed):
    ev, c, _ = env
    rnd, now = random.Random(seed), int(time.time() * 1000)
    rows = random_rows(rnd, now, 4000)
    for i in range(0, len(rows), 500):                      # 시각 순서와 상관없이 들어온다
        ev.executemany(INSERT_SQL, rows[i:i + 500])
    ev.executemany(INSERT_SQL, rows[:700])                  # 다시 읽은 줄은 두 번 세지 않는다
    assert fast(c)
    top = now // HOUR * HOUR
    for t in [now, top, top - 1, top + 1, top + HOUR - 1, *(now - rnd.randrange(DAY) for _ in range(20))]:   # 정각과 그 앞뒤 포함
        assert same(c, t)


def test_window_edges_are_exact_to_the_millisecond(env):
    ev, c, _ = env
    now = int(time.time() * 1000) // HOUR * HOUR + 1234_567
    ev.executemany(INSERT_SQL, [row("a", now - DAY - 1), row("b", now - DAY), row("c", now - HOUR - 1), row("d", now - HOUR, kind="alert"), row("e", now)])
    s, = same(c, now)
    assert (s["n24"], s["n1h"], s["alerts"], s["hours"], s["last_ts"]) == (4, 2, 1, 3, now)


def test_a_rolled_back_batch_leaves_no_count(env):
    ev, c, _ = env
    now = int(time.time() * 1000)
    ev.executemany(INSERT_SQL, [row("a", now)])
    ev.execute("BEGIN IMMEDIATE")
    ev.executemany(INSERT_SQL, [row("b", now), row("c", now)])
    ev.execute("ROLLBACK")
    assert same(c, now)[0]["n24"] == 1


def downgrade(ev):
    """v1.1.1까지의 DB: 집계 표가 없다."""
    ev.execute("DROP TRIGGER events_sh")
    ev.execute("DROP TABLE source_hours")


def test_a_database_from_an_older_version_is_filled_once(env):
    ev, c, p = env
    now = int(time.time() * 1000)
    downgrade(ev)
    ev.executemany(INSERT_SQL, random_rows(random.Random(9), now, 3000))
    assert not fast(c) and same(c, now)                     # 반입기가 표를 만들기 전에 콘솔이 먼저 떠도 숫자는 나온다
    for _ in range(2):                                      # 두 번 켜도 두 번 더하지 않는다
        db.init_events(str(p / "events.db")).close()
        assert fast(c) and same(c, now)
    ev.executemany(INSERT_SQL, random_rows(random.Random(10), now, 500, "later"))
    assert same(c, now)


def test_filling_is_all_or_nothing(env, monkeypatch):
    """채우다 꺼지면 반쯤 찬 표가 남아 적은 숫자를 보이지 않는다."""
    ev, c, p = env
    now = int(time.time() * 1000)
    downgrade(ev)
    ev.executemany(INSERT_SQL, random_rows(random.Random(9), now, 300))
    monkeypatch.setattr(db, "SOURCE_HOURS", (*db.SOURCE_HOURS, "SELECT * FROM no_such_table"))
    with pytest.raises(sqlite3.OperationalError):
        db.init_events(str(p / "events.db"))
    assert not ev.execute("SELECT 1 FROM sqlite_master WHERE name IN ('source_hours','events_sh')").fetchall()
    assert not fast(c) and same(c, now)


def test_retention_trims_old_hours_and_keeps_the_numbers(env):
    ev, c, p = env
    now = int(time.time() * 1000)
    ev.executemany(INSERT_SQL, [row(f"old{d}", now - d * DAY - 1) for d in (1, 3, 9, 40)] + random_rows(random.Random(3), now, 1000))
    ingest.retention(ev, str(p / "soc.db"), {"retention": {"event_days": 1, "alert_days": 1}})
    assert ev.execute("SELECT min(hour) FROM source_hours").fetchone()[0] >= now // HOUR - db.SOURCE_HOURS_DAYS * 24
    assert fast(c) and same(c, now)


def test_retention_shorter_than_the_window_recounts(env):
    """화면은 1일 이상만 받지만 soc.yaml에는 0일도 적을 수 있다. 지운 로그가 집계에 남으면 안 된다."""
    ev, c, p = env
    now = int(time.time() * 1000)
    ev.executemany(INSERT_SQL, [row("a", now - 10 * HOUR), row("b", now - 60_000), row("c", now - 5 * HOUR, kind="alert"), row("d", now - 3 * DAY, kind="alert")])
    ingest.retention(ev, str(p / "soc.db"), {"retention": {"event_days": 0, "alert_days": 30}})
    s, = same(c, now)
    assert (s["n24"], s["alerts"]) == (1, 1)
    ev.executemany(INSERT_SQL, [row("e", now)])
    assert fast(c) and same(c, now)[0]["n24"] == 2


def test_hour_crossing_no_scan_before_first_event(env):
    """A burst just before the hour is still entirely inside the moving window."""
    ev, c, _ = env
    now = 500000 * HOUR + 600_000
    start = now - HOUR
    ev.execute("BEGIN")
    ev.executemany(INSERT_SQL, (row(str(i), start + i) for i in range(4000)))
    ev.execute("COMMIT")
    spent = []
    c.set_progress_handler(lambda: spent.append(1), 1000)
    try:
        result = store.sources(c, now)
    finally:
        c.set_progress_handler(None, 0)
    assert norm(result) == norm(store.sources_scan(c, now))
    assert len(spent) < 10  # only the index probes and the hourly summary
    ev.execute(INSERT_SQL, row("late", start - 1))
    same(c, now)
    same(c, now + 1)


def test_retention_prefix_does_not_resurrect_deleted_rows(env):
    ev, c, _ = env
    now = 500000 * HOUR + 600_000
    ev.executemany(INSERT_SQL, [row("expired", now-DAY-1), row("inside", now-DAY)])
    ev.execute("DELETE FROM events WHERE ts<?", (now-DAY,))
    # The partial 24h bucket still counts the expired row until hourly pruning.
    source, = same(c, now)
    assert source["n24"] == 1
