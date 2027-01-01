"""시간별 경보 묶음을 원본 SQL과 필드·순서까지 대조한다."""
import random
from datetime import datetime

import pytest

from soc import db, store, alert_hours

H = 3600000
END = int(datetime.fromisoformat("2026-12-31T15:00:00+00:00").timestamp()*1000)


@pytest.fixture
def pair(tmp_path):
    ev = db.init_events(str(tmp_path/'events'))
    c = db.open_soc(str(tmp_path/'soc'), str(tmp_path/'events'))
    rng = random.Random(123)
    ev.execute("BEGIN")
    for i in range(3000):
        add(ev, i, END - rng.randrange(171)*H + rng.choice((-1, 0, 1, 12345)))
    ev.execute("COMMIT")
    alert_hours.rebuild(ev, END)
    yield ev, c
    c.close()
    ev.close()


def add(ev, i, ts):
    ev.execute("""INSERT OR IGNORE INTO events(id,uid,kind,ts,ingested_at,agent_id,agent_name,
                  rule_id,rule_level,rule_desc,src_ip,test,raw) VALUES (?,?,'alert',?,?,?,?,?,?,?,?,?,'{}')""",
               (20000+i,str(i),ts,END,['000','001',None][i%3],str(i%5),str(i%7),i%11,str(i),
                str(i%23) if i%4 else None, int(i%17==0)))


def compare(c, **f):
    opts = {'from': END-168*H+1, 'to':END, **f}
    expected = [dict(r) for r in store.alert_groups_scan(c, opts)]
    assert [dict(r) for r in store.alert_groups(c, opts)] == expected


def test_exact(pair):
    ev,c = pair
    trace = []
    c.set_trace_callback(trace.append)
    compare(c)
    assert any('ev.alert_hours' in q for q in trace)
    for delta in (-1, 0, 1, H-1):
        compare(c, **{'from': END-167*H+delta,'to':END+delta})
    for f in ({'agent':'001'}, {'agent':'000','agent_name':'1','masked_only':1},
              {'level':'5','status':'all'}, {'test':1}, {'masked_only':1}, {'ip':'10'}, {'status':'new'}):
        compare(c, **f)
    for i in range(1, 8):
        c.execute("INSERT INTO alert_state(uid,status,incident_id,suppressed_by) VALUES (?,?,?,?)",
                  (str(i), 'closed' if i%2 else 'new', 1, i if i%3 else None))
    compare(c)
    compare(c,status='all')
    compare(c,status='new')


def test_late_replay_delete_damage_and_snapshot(pair):
    ev,c = pair
    c.execute("BEGIN")
    compare(c)
    for i in (5001,5001,5002):
        add(ev,i,END-3*H)
    ev.execute("DELETE FROM events WHERE uid IN ('2','51','5002')")
    compare(c)
    c.execute("COMMIT")
    compare(c)
    alert_hours.rebuild(ev, END)
    ev.execute("UPDATE alert_hours SET payload=x'ff' WHERE hour=?", (END//H-4,))
    compare(c)
    alert_hours.rebuild(ev, END)
    compare(c)


def test_page_uses_same_order_and_disjoint_fts_ranges(pair):
    ev, c = pair
    ev.execute("BEGIN")
    for offset in (0,10000):
        ev.executemany("INSERT INTO events(id,uid,kind,ts,ingested_at,message,raw) VALUES (?,?,'event',?,?,?,'{}')",
                       [(4000+offset+i, f"z{offset}.{i}", END+i//3,END,'example token' if i%3 else 'skip') for i in range(800)])
    ev.execute("COMMIT")
    for query in ('example','token OR skip','missing'):
        f = {'from':END,'to':END+2000,'q':query}
        cursor = None
        for _ in range(4):
            expected = store.search(c,f,100,cursor)
            assert store.search_page(c,f,100,cursor) == expected
            cursor=expected[1]


def test_ip_appearing_in_more_than_64_groups():
    chunks = [[(str(i), 3, 'rule', '001', 'A', 2, ts, ts, ['10.0.0.1', str(ts)], 0)
               for i in range(140)] for ts in (1, 2, 3)]
    rows = alert_hours.combine(chunks, 200)
    assert len(rows) == 140
    assert all(row['ips'] == 4 and row['n'] == 6 for row in rows)


def test_small_database_skips_decompression(tmp_path):
    ev = db.init_events(str(tmp_path/'events'))
    ev.execute("""INSERT INTO events(uid,kind,ts,ingested_at,raw)
        VALUES ('unit','alert',?,?, '{}')""", (END-2*H,END))
    alert_hours.rebuild(ev, END)
    ev.close()
    c = db.open_soc(str(tmp_path/'soc'), str(tmp_path/'events'))
    trace = []
    c.set_trace_callback(trace.append)
    compare(c)
    assert not any('ev.alert_hours' in q for q in trace)
    c.close()


def test_upgrade_rollback_and_writer_contention(tmp_path):
    import sqlite3

    path = str(tmp_path/'events')
    legacy = sqlite3.connect(path, isolation_level=None)
    legacy.executescript(db.EVENTS_SCHEMA.replace('{tokenizer}', 'unicode61'))
    add(legacy, 1, END-2*H)
    c = db.open_soc(str(tmp_path/'soc'), path)
    compare(c)
    writer = db.init_events(path)
    writer.execute('PRAGMA busy_timeout=0')
    alert_hours.rebuild(writer, END)
    compare(c)
    # 집계를 모르는 구판 연결이 쓰더라도 같은 커밋에서 그 시간만 무효화한다.
    legacy.execute('BEGIN IMMEDIATE')
    add(legacy, 3, END-2*H)
    compare(c)
    legacy.execute('COMMIT')
    compare(c)
    assert not writer.execute('SELECT 1 FROM alert_hours WHERE hour=?', (END//H-2,)).fetchone()
    legacy.execute('BEGIN IMMEDIATE')
    with pytest.raises(sqlite3.OperationalError, match='locked'):
        alert_hours.fill(writer, END)
    legacy.execute('ROLLBACK')
    alert_hours.fill(writer, END)
    compare(c)
    writer.execute("UPDATE alert_hours SET digest=x'11' WHERE hour=?", (END//H-2,))
    writer.close()
    writer = db.init_events(path)
    assert not writer.execute('SELECT 1 FROM alert_hours WHERE hour=?', (END//H-2,)).fetchone()
    alert_hours.fill(writer, END)
    compare(c)
    assert writer.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    writer.close()
    legacy.close()
    c.close()


def test_same_instant_across_local_new_year(pair):
    from soc.normalize import parse_ts

    ev, c = pair
    times = ['2027-01-01T00:00:00+0900','2026-12-31T15:00:00Z','2026-12-31T10:00:00-0500']
    for i, label in enumerate(times):
        assert parse_ts(label) == END
        add(ev, 9000+i, parse_ts(label))
    alert_hours.rebuild(ev, END+2*H)
    for boundary in (END-1, END, END+1):
        compare(c, **{'from':boundary-168*H,'to':boundary})
    compare(c, **{'from':END-166*H,'to':END+2*H})
