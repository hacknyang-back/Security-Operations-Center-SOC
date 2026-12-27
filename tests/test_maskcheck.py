"""가림 표시 표(maskcheck.py): viewer의 검색이 빨라져도 결과는 '한 줄씩 마스킹해 본 것'과 같아야 하고, 표가 낡았거나 없으면 느린 쪽으로 물러나야 한다."""
import json
import random
import sqlite3
import threading
import time

import pytest

from soc import db, maskcheck, store
from soc.ingest import Tail
from soc.masking import mask
from soc.normalize import INSERT_SQL, normalize

LOGS = ["Failed password for invalid user u{i} from 203.0.113.7 port {i} ssh2", "sudo: deploy : COMMAND=/usr/bin/mysql -pS3cretPw{i} shop",
        "session opened for user deploy sshd", "login password=hunter{i} ok sshd", "mail to alice{i}@corp.example sent sshd", "card 4111 1111 1111 {i:04d} sshd"]


def line(i, log=None, desc="sshd: attempt"):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000+0000", time.gmtime(time.time() - i))
    return json.dumps({"timestamp": ts, "id": f"1.{i}", "agent": {"id": "001", "name": "web-01"}, "rule": {"id": "5710", "level": 5, "description": desc},
                       "data": {"srcip": "203.0.113.7", "srcuser": f"alice{i}@corp.example" if i % 6 == 4 else "deploy"},
                       "location": "/var/log/auth.log", "full_log": log or LOGS[i % 6].format(i=i)})


def insert(c, lines, start=0):
    """예전 판의 반입처럼 로그만 넣는다(확인하지 않는다)."""
    c.executemany(INSERT_SQL, [normalize(x, "event", "f", start + i, db.now_ms(), False) for i, x in enumerate(lines)])


@pytest.fixture()
def dbs(tmp_path):
    ev = db.init_events(str(tmp_path / "events.db"))
    yield ev, db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db")), tmp_path
    ev.close()


def dirty(c):
    return {r[0] for r in c.execute("SELECT id FROM mask_check")}


def really_dirty(c):
    return {r[0] for r in c.execute("SELECT id, message, rule_desc FROM events") if mask(r[1])[1] or mask(r[2])[1]}


def found(c, q, **f):
    """바로 찾은 것과, 화면처럼 번호를 먼저 모아 찾은 것이 늘 같아야 한다. 그래프와 건수도 같은 줄을 센다."""
    f = {"q": q, "range": "24h", "masked_only": "1", **f}
    one_by_one = {r["id"] for r in store.search(c, f, 500)[0]}
    with store.matched(c, f) as g:
        together = {r["id"] for r in store.search(c, g, 500)[0]}
        drawn = sum(b["alert"] + b["event"] for b in store.histogram(c, g)["buckets"])
    assert together == one_by_one and drawn == len(together), (q, together ^ one_by_one, drawn)
    return together


def slow_way(ev, q):
    return {r[0] for r in ev.execute("SELECT e.id, e.message, e.rule_desc FROM events e WHERE id IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)", (store.fts_query(q),))
            if store.visible(r[1], r[2], store.fts_query(q))}


def test_ingest_marks_only_lines_that_hide_something(dbs):
    ev, c, tmp = dbs
    p = tmp / "archives.json"
    p.write_text("".join(line(i) + "\n" for i in range(60)))
    Tail(ev, str(p), "event", {"batch_lines": 7, "max_read_bytes": 1 << 20}).poll()
    assert dirty(ev) == really_dirty(ev) and len(dirty(ev)) == 40
    calls = []
    c.create_function("hn_visible", 3, lambda *a: calls.append(1) or store.visible(*a))
    for q in ("sshd", "password", "hunter3", "S3cretPw1", "alice4", "deploy", "h* OR masked", "mail", "corp", '"for user"'):
        del calls[:]
        assert found(c, q) == slow_way(ev, q), q
        assert len(calls) <= 40                                # 가릴 것이 없는 줄은 Python까지 가지 않는다
    assert found(c, "deploy") and not found(c, "hunter3") and not found(c, "S3cretPw1")


def test_unknown_rows_and_changed_rules_fall_back_to_the_slow_way(dbs):
    ev, c, tmp = dbs
    insert(ev, [line(i) for i in range(30)])                   # 이 표를 모르는 예전 판이 반입한 줄: 트리거가 '확인 필요'로 남긴다
    assert len(dirty(ev)) == 30 and maskcheck.pending(ev)
    assert found(c, "sshd") == slow_way(ev, "sshd") and not found(c, "hunter3")
    while maskcheck.pending(ev):
        maskcheck.new_rows(ev, 7)
    assert dirty(ev) == really_dirty(ev)
    # 마스킹 규칙을 고친 판: 지문이 다르면 표를 믿지 않는다. 옛 규칙이 '깨끗하다'고 한 줄에도 이제 가릴 것이 있을 수 있다
    ev.execute("UPDATE meta SET value='old' WHERE key='mask_rules'")
    ev.execute("DELETE FROM mask_check")
    assert not found(c, "hunter3") and found(c, "sshd") == slow_way(ev, "sshd")
    ev.execute("UPDATE meta SET value='1' WHERE key='mask_from'")
    maskcheck.init(ev)                                          # 새 판의 반입기가 뜨면 처음부터 다시 확인한다
    assert ev.execute("SELECT value FROM meta WHERE key='mask_from'").fetchone()[0] == "31"
    assert not found(c, "hunter3")
    insert(ev, [line(i) for i in range(30, 40)], 30)
    steps = 0
    while maskcheck.backfill(ev, 7):
        steps += 1
        assert not found(c, "hunter3") and found(c, "sshd") == slow_way(ev, "sshd")          # 도중 어느 때에도 새지 않는다
    maskcheck.new_rows(ev)
    assert steps >= 5 and dirty(ev) == really_dirty(ev)


def test_database_of_an_older_version_still_searches(dbs):
    ev, c, _ = dbs
    insert(ev, [line(i) for i in range(12)])
    for sql in ("DROP TRIGGER events_mi", "DROP TRIGGER events_md", "DROP TABLE mask_check"):
        ev.execute(sql)
    ev.execute("DELETE FROM meta WHERE key LIKE 'mask_%'")
    assert found(c, "sshd") == slow_way(ev, "sshd") and not found(c, "hunter3")
    maskcheck.init(ev)
    while maskcheck.backfill(ev, 5):
        pass
    assert dirty(ev) == really_dirty(ev)


def test_reused_row_numbers_are_checked_again(dbs):
    """로그를 모두 지우면 SQLite가 번호를 1부터 다시 쓴다. 지운 줄의 '깨끗함'이 새 줄로 넘어가면 안 된다."""
    ev, c, _ = dbs
    insert(ev, [line(i, "nothing to hide sshd") for i in range(20)])
    maskcheck.new_rows(ev)
    assert not dirty(ev)
    ev.execute("DELETE FROM events")
    insert(ev, [line(i, f"password=hunter{i} sshd") for i in range(100, 110)], 100)
    assert len(dirty(ev)) == 10 and not found(c, "hunter105")   # 확인하기 전에도, 뒤에도
    maskcheck.after_retention(ev)
    maskcheck.new_rows(ev)
    assert dirty(ev) == really_dirty(ev) and len(dirty(ev)) == 10


def test_a_line_that_breaks_masking_does_not_stop_ingest(dbs, monkeypatch):
    ev, _, tmp = dbs
    monkeypatch.setattr(maskcheck, "mask", lambda t: 1 / 0)
    p = tmp / "archives.json"
    p.write_text(line(1) + "\n" + line(2) + "\n")
    assert Tail(ev, str(p), "event", {"batch_lines": 10, "max_read_bytes": 1 << 20}).poll() == 2
    assert len(dirty(ev)) == 2


# ---- 가려진 값 맞혀 보기 -----------------------------------------------------------
def test_long_lines_wait_and_slow_lines_do_not_hold_ingest(dbs, monkeypatch):
    """아주 긴 줄은 확인하지 않고 '확인 필요'로 둔다. 확인이 오래 걸리면 거기까지만 하고 나머지는 다음에 한다. 둘 다 새지 않는 쪽이다."""
    ev, c, _ = dbs
    asked = []
    real = maskcheck.mask
    monkeypatch.setattr(maskcheck, "mask", lambda t: asked.append(len(t)) or real(t))
    insert(ev, [line(1, log="sshd " + "x" * 9000), line(2)])
    maskcheck.new_rows(ev)
    assert max(asked) < maskcheck.LONG and dirty(ev) == {1} and found(c, "sshd") == slow_way(ev, "sshd")
    monkeypatch.setattr(maskcheck, "SECONDS", 0)
    insert(ev, [line(i) for i in range(10, 15)], 10)
    assert maskcheck.new_rows(ev) == 1 and maskcheck.pending(ev) and found(c, "sshd") == slow_way(ev, "sshd")
    ev.execute("UPDATE meta SET value=8 WHERE key='mask_from'")
    n = 0
    while maskcheck.backfill(ev) or maskcheck.new_rows(ev):      # 한 번에 한 줄뿐이어도 언젠가 끝난다
        n += 1
        assert n < 50 and found(c, "sshd") == slow_way(ev, "sshd")
    assert dirty(ev) == {1} | really_dirty(ev)


def test_viewer_cannot_confirm_a_hidden_value_with_a_filter(dbs):
    ev, c, _ = dbs
    insert(ev, [line(i) for i in range(12)])
    viewer = {"range": "24h", "masked_only": "1"}
    assert store.search(c, {"range": "24h", "user": "alice4@corp.example"})[0]             # 분석가는 찾는다
    messages = set()
    for guess in ("alice4@corp.example", "nobody@corp.example"):                             # 맞힌 값과 틀린 값의 답이 같다
        for key in ("user", "ip", "location", "agent_name"):
            for call in (lambda f: store.search(c, f), lambda f: store.histogram(c, f), lambda f: store.facets(c, f, ("user",)), lambda f: store.alerts(c, f),
                         lambda f: store.alert_groups(c, f), lambda f: store.live(c, 0, f), lambda f: store.count(c, f)):
                with pytest.raises(store.QueryError) as e:
                    call({**viewer, key: guess})
                messages.add(str(e.value))
    assert len(messages) == 1 and "@" not in messages.pop()
    assert len(store.search(c, {**viewer, "user": "deploy"})[0]) == 10                       # 가려지지 않는 값은 그대로 거른다
    assert store.search(c, {**viewer, "ip": "203.0.113.7", "agent": "001", "rule": "5710", "location": "/var/log/auth.log"})[0]


# ---- 몰리는 검색 ---------------------------------------------------------------------
def test_heavy_viewer_searches_are_bounded(dbs, monkeypatch):
    ev, c, tmp = dbs
    insert(ev, [line(i, f"password=hunter{i} sshd") for i in range(3000)])
    monkeypatch.setattr(store, "VIEWER_SECONDS", .05)
    with pytest.raises(store.QueryError, match="오래 걸려"):
        c.create_function("hn_visible", 3, lambda *a: time.sleep(.001) or 1)
        store.histogram(c, {"q": "sshd", "range": "24h", "masked_only": "1"})
    assert store.histogram(c, {"q": "sshd", "range": "24h"})["buckets"]                      # 멈춘 뒤에도 같은 연결을 계속 쓴다. 분석가의 검색에는 제한이 없다
    monkeypatch.setattr(store, "VIEWER_SECONDS", 20)
    most, now, lock, out = [0], [0], threading.Lock(), []

    def slow(*a):
        with lock:
            now[0] += 1; most[0] = max(most[0], now[0])
        time.sleep(.0002)
        with lock:
            now[0] -= 1
        return 1

    def one():
        x = db.open_soc(str(tmp / "soc.db"), str(tmp / "events.db"))
        x.create_function("hn_visible", 3, slow)
        try:
            out.append(len(store.search(x, {"q": "sshd", "range": "24h", "masked_only": "1"}, 50)[0]))
        except store.QueryError as e:
            out.append(str(e))
        x.close()
    ts = [threading.Thread(target=one) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert most[0] <= store.VIEWER_AT_ONCE and len(out) == 8
    assert any("몰려" in str(x) for x in out) and any(x == 50 for x in out)                  # 넘친 것은 기다리지 않고 바로 안내한다
    assert len(store.search(c, {"q": "sshd", "range": "24h", "masked_only": "1"}, 5)[0]) == 5   # 자리는 모두 돌아왔다


def test_viewer_search_agrees_with_the_slow_way_on_random_logs(dbs):
    ev, c, _ = dbs
    rnd = random.Random(7)
    words = ["sshd", "password=abc123", "token:zz9zz9", "deploy", "alice@corp.example", "-pS3cret", "mysql", "[MASKED:secret]", "root", "비밀번호", "PASSWORD", "x"]
    insert(ev, [line(i, " ".join(rnd.choice(words) for _ in range(rnd.randint(1, 7))), rnd.choice(["sshd: a", "token=qwerty1 seen", ""])) for i in range(300)])
    maskcheck.new_rows(ev)
    assert dirty(ev) == really_dirty(ev)
    for q in ("sshd", "abc123", "abc*", "zz9zz9", "secret", "masked", "deploy root", "alice OR root", "mysql", "qwerty1", '"mysql root"', "비밀번호", "S3cret"):
        assert found(c, q) == slow_way(ev, q), q


def test_schema_is_only_added_to(tmp_path):
    """예전 판으로 되돌려도 반입이 돈다: 새 표와 트리거는 예전 판의 INSERT·DELETE를 막지 않는다."""
    p = str(tmp_path / "events.db")
    db.init_events(p).close()
    db.init_events(p).close()                                                                  # 두 번 떠도 그대로다
    old = sqlite3.connect(p)
    old.executemany(INSERT_SQL, [normalize(line(1), "event", "f", 1, db.now_ms(), False)] * 2)
    assert old.execute("SELECT count(*) FROM events").fetchone()[0] == old.execute("SELECT count(*) FROM mask_check").fetchone()[0] == 1
    old.execute("DELETE FROM events")
    assert old.execute("SELECT count(*) FROM mask_check").fetchone()[0] == 0


# ---- v1.4.0: 가린 사본의 색인 ------------------------------------------------------
def test_hidden_text_is_never_read_again_when_searching(dbs):
    """가려진 줄을 검색할 때마다 원문을 다시 마스킹하면, 맞힌 추측이 틀린 추측보다 오래 걸린다. 사본이 있으면 원문을 보지 않는다."""
    ev, c, _ = dbs
    insert(ev, [line(i, f"password=hunter{i} sshd shown{i}") for i in range(200)])
    maskcheck.new_rows(ev)
    c.create_function("hn_visible", 3, lambda *a: 1 / 0)
    for q, n in (("hunter7", 0), ("hunt*", 0), ("nothere", 0), ("shown7", 1), ("sshd", 200), ("password shown9", 1), ('"password shown9"', 0)):
        with store.matched(c, {"q": q, "range": "24h", "masked_only": "1"}) as f:
            assert len(store.search(c, f, 500)[0]) == n, q


def test_copies_follow_the_rows_and_the_rules(dbs):
    """로그가 지워지면 사본도 지워지고, 사본이 없던 DB는 한가할 때 채우고, 만드는 법이 바뀌면 처음부터 다시 만든다. 어느 때든 결과는 같다."""
    ev, c, _ = dbs
    copies = lambda: {r[0] for r in ev.execute("SELECT id FROM mask_shown")}
    insert(ev, [line(i) for i in range(60)])
    maskcheck.new_rows(ev)
    assert copies() == dirty(ev)
    ev.execute("DELETE FROM events WHERE id<=30")
    assert copies() == dirty(ev) and min(copies()) > 30
    ev.execute("INSERT INTO mask_fts(mask_fts) VALUES ('integrity-check')")
    for sql in ("DROP TRIGGER events_ms", "DROP TABLE mask_fts", "DROP TABLE mask_shown"):       # v1.3.1이 만든 DB
        ev.execute(sql)
    ev.execute("DELETE FROM meta WHERE key LIKE 'shown_%'")
    assert found(c, "sshd") == slow_way(ev, "sshd")
    maskcheck.init(ev)
    n = 0
    while maskcheck.fill_shown(ev, 7):
        n += 1
        assert found(c, "sshd") == slow_way(ev, "sshd") and not found(c, "hunter33")
    assert n >= 3 and copies() == dirty(ev) == really_dirty(ev)
    ev.execute("UPDATE meta SET value='old' WHERE key='shown_rules'")
    ev.execute("UPDATE mask_shown SET message=message")
    assert found(c, "sshd") == slow_way(ev, "sshd")            # 옛 방법으로 만든 사본은 믿지 않는다
    maskcheck.init(ev)
    assert not copies()


def test_reused_number_does_not_keep_the_old_copy(dbs):
    ev, c, _ = dbs
    insert(ev, [line(1, "password=hunter1 alpha")])
    maskcheck.new_rows(ev)
    ev.execute("DELETE FROM events")
    maskcheck.after_retention(ev)
    insert(ev, [line(2, "password=hunter2 beta")], 5)
    maskcheck.new_rows(ev)
    assert found(c, "beta") and not found(c, "alpha") and not found(c, "hunter2")


def test_a_long_word_before_a_masked_place_costs_its_length():
    """긴 단어 하나와 비밀번호가 든 줄에서 사본을 만드는 데 길이의 제곱이 들었다: 수집이 한 줄에 2초씩 멈췄다(검토에서 찾음)."""
    text = "GET /?q=" + "A" * 200_000 + "&" + "B" * 200_000 + "[MASKED:secret]" + "C" * 200_000 + " end"
    t0 = time.monotonic()
    assert maskcheck.shown(text) == "GET /?q=" + "A" * 200_000 + "&" + maskcheck.GAP + " end" and time.monotonic() - t0 < 1


def test_lines_taken_in_by_the_old_version_get_their_copy(dbs):
    """새 판 → 예전 판 → 새 판. 예전 판은 '확인함'이라고만 적고 사본을 남기지 않는다."""
    ev = dbs[0]
    insert(ev, [line(1, "password=firstone done"), line(2, "password=secondone done")])
    maskcheck.new_rows(ev)
    ev.execute("DELETE FROM mask_shown WHERE id=(SELECT max(id) FROM events)")
    ev.execute("UPDATE meta SET value=value-1 WHERE key='shown_seen'")      # 예전 판은 mask_seen만 옮긴다
    maskcheck.init(ev)
    while maskcheck.fill_shown(ev):
        pass
    assert ev.execute("SELECT count(*) FROM mask_shown").fetchone()[0] == ev.execute("SELECT count(*) FROM mask_check").fetchone()[0] == 2
