"""반입 복구 시험: 여러 날 중단, 회전 중 오류, 손상된 압축 파일, 반입기를 멈추게 하는 줄. Fixture는 코드 검증용이다."""
import gzip
import json
import os
import sqlite3

import pytest

from soc import db, ingest
from soc.ingest import Tail

from .test_ingest import ICFG, alert, count, env  # noqa: F401


def uids(c):
    return [r[0] for r in c.execute("SELECT uid FROM events ORDER BY ts, id")]


def drain(t, n=60):
    for _ in range(n):
        t.poll()


def rotate(path, day, gz=False, month="Dec", year="2026"):
    """Wazuh의 일일 회전: 날짜 폴더의 파일로 옮기고(실제로는 하드링크) 하루 지난 것은 gzip으로 압축한다."""
    d = os.path.join(os.path.dirname(path), year, month)
    os.makedirs(d, exist_ok=True)
    dst = os.path.join(d, f"ossec-alerts-{day}.json")
    os.rename(path, dst)
    if gz:
        with open(dst, "rb") as s, gzip.open(dst + ".gz", "wb") as g:
            g.write(s.read())
        os.remove(dst)
    return dst + (".gz" if gz else "")


def write(path, *ids):
    with open(path, "a") as f:
        f.write("".join(alert(i) for i in ids))


def test_outage_over_several_days_reads_every_rotated_file(env):
    """반입기가 며칠 멈춰 있었다: 체크포인트가 가리키는 날뿐 아니라 그 뒤로 통째로 지나간 날도 읽는다."""
    c, path, _ = env
    write(path, 1, 2)
    drain(Tail(c, path, "alert", ICFG), 3)
    write(path, 3)
    rotate(path, "30", gz=True, month="Nov")
    write(path, 4, 5)
    rotate(path, "01", gz=True)
    write(path, 6)
    rotate(path, "02")
    write(path, 7)
    drain(Tail(c, path, "alert", ICFG))
    assert uids(c) == [f"a:1765346828.{i}" for i in range(1, 8)]
    assert c.execute("SELECT count(*) FROM ingest_errors").fetchone()[0] == 0


def test_live_file_hardlinked_into_the_date_folder_is_not_read_twice(env):
    """Wazuh는 오늘 파일을 날짜 폴더에도 하드링크로 둔다. archives 방식 uid(위치 포함)에서도 중복이 없어야 한다."""
    c, path, _ = env
    write(path, 1)
    drain(Tail(c, path, "event", ICFG), 3)
    rotate(path, "10")
    write(path, 2, 3)
    os.link(path, os.path.join(os.path.dirname(path), "2026", "Dec", "ossec-alerts-11.json"))
    drain(Tail(c, path, "event", ICFG))
    assert count(c) == 3


def test_drain_interrupted_by_a_locked_database_is_retried(env, monkeypatch):
    """회전된 파일을 읽는 도중 DB 잠금 오류가 나면 다음 주기에 이어서 읽는다(나머지를 버리고 새 파일로 넘어가지 않는다)."""
    c, path, _ = env
    write(path, 1)
    drain(Tail(c, path, "alert", ICFG), 3)
    write(path, *range(2, 12))
    rotate(path, "10")
    write(path, 12)
    t = Tail(c, path, "alert", ICFG)
    calls = []

    class Flaky:
        def __getattr__(self, k):
            return getattr(c, k)

        def executemany(self, sql, rows):
            calls.append(1)
            if len(calls) == 2:
                raise sqlite3.OperationalError("database is locked")
            return c.executemany(sql, rows)
    t.c = Flaky()
    for _ in range(30):
        try:
            t.poll()
        except sqlite3.OperationalError:
            pass
    assert len(calls) > 2 and count(c) == 12


@pytest.mark.parametrize("damage", ["truncated", "garbage"])
def test_damaged_archive_is_recorded_and_ingest_goes_on(env, damage):
    c, path, _ = env
    write(path, 1)
    drain(Tail(c, path, "alert", ICFG), 3)
    write(path, *range(2, 40))
    gz = rotate(path, "10", gz=True)
    blob = open(gz, "rb").read()
    with open(gz, "wb") as f:
        f.write(blob[:len(blob) // 2] if damage == "truncated" else blob[:-40] + b"\xff" * 40)
    write(path, 50)
    drain(Tail(c, path, "alert", ICFG))
    assert "a:1765346828.50" in uids(c)                                        # 새 파일은 계속 읽는다
    err = c.execute("SELECT error FROM ingest_errors").fetchall()
    assert len(err) == 1 and "ossec-alerts-10.json.gz" in err[0][0]            # 무엇을 못 읽었는지 남는다


def test_half_written_gz_next_to_the_plain_file_is_ignored(env):
    """wazuh-monitord가 압축하는 동안에는 .json과 쓰다 만 .json.gz가 함께 있다. 온전한 쪽을 읽는다."""
    c, path, _ = env
    write(path, 1)
    drain(Tail(c, path, "alert", ICFG), 3)
    write(path, 2, 3)
    plain = rotate(path, "10")
    with gzip.open(plain + ".gz", "wb") as g:
        g.write(open(plain, "rb").read())
    blob = open(plain + ".gz", "rb").read()
    open(plain + ".gz", "wb").write(blob[:len(blob) // 2])
    write(path, 4)
    drain(Tail(c, path, "alert", ICFG))
    assert count(c) == 4 and c.execute("SELECT count(*) FROM ingest_errors").fetchone()[0] == 0


def test_missing_checkpoint_file_is_reported_but_later_days_are_still_read(env):
    c, path, _ = env
    write(path, 1)
    drain(Tail(c, path, "alert", ICFG), 3)
    c.execute("UPDATE checkpoints SET updated=updated-3600000")
    os.remove(rotate(path, "09"))                                              # 체크포인트가 가리키던 날의 파일이 없어짐
    write(path, 2)
    rotate(path, "10")
    write(path, 3)
    drain(Tail(c, path, "alert", ICFG))
    assert uids(c) == [f"a:1765346828.{i}" for i in (1, 2, 3)]
    assert "not found" in c.execute("SELECT error FROM ingest_errors").fetchone()[0]


POISON = {
    "surrogate": alert(1, location="x\ud800"),
    "object_location": alert(1, location={"a": 1}),
    "object_description": alert(1, rule={"id": "1", "level": 3, "description": {"a": [1]}}),
    "huge_level": alert(1, rule={"id": "1", "level": 10 ** 30, "description": "d"}),
    "deep_nesting": alert(1)[:-2] + ',"deep":' + '{"a":' * 5000 + "1" + "}" * 5000 + "}\n",
    "mixed_groups": alert(1, rule={"id": "1", "level": 3, "description": "d", "groups": ["a", 1]}),
}


@pytest.mark.parametrize("name", POISON)
def test_one_odd_line_does_not_stop_ingestion(env, name):
    """로그 내용은 바깥에서 정한다. 어떤 한 줄도 반입을 멈추게 하면 안 된다: 저장하거나, 오류로 남기고 다음 줄로 간다."""
    c, path, _ = env
    with open(path, "w") as f:
        f.write(POISON[name] + alert(2))
    drain(Tail(c, path, "alert", ICFG), 4)
    assert "a:1765346828.2" in uids(c)
    assert count(c) + c.execute("SELECT count(*) FROM ingest_errors").fetchone()[0] == 2


def test_restart_keeps_last_ingest_and_event_time(env):
    """재시작 직후 상태 화면의 마지막 반입·마지막 이벤트 시각이 비지 않는다."""
    c, path, _ = env
    write(path, 1)
    drain(Tail(c, path, "alert", ICFG), 3)
    q = "SELECT last_ingest_at, last_event_ts FROM ingest_status"
    before = c.execute(q).fetchone()[:]
    t = Tail(c, path, "alert", ICFG)
    t.poll()
    t._commit_status()
    assert before[0] and c.execute(q).fetchone()[:] == before


def test_rotation_of_a_file_read_to_the_end_is_not_reported_as_loss(env):
    """실행 중 회전에서 이전 파일을 끝까지 읽었으면, 그 파일이 바로 치워져도 '유실 가능' 오류를 남기지 않는다."""
    c, path, _ = env
    write(path, 1, 2)
    t = Tail(c, path, "alert", ICFG)
    drain(t, 3)
    os.remove(rotate(path, "10"))
    write(path, 3)
    drain(t, 6)
    assert count(c) == 3 and c.execute("SELECT count(*) FROM ingest_errors").fetchone()[0] == 0


def test_days_that_passed_while_the_process_was_stalled_are_read(env):
    """프로세스는 살아 있었지만 DB 잠금 등으로 하루 넘게 진전이 없었다: 다시 움직이면 중간 날짜도 읽는다."""
    c, path, _ = env
    write(path, 1)
    t = Tail(c, path, "alert", ICFG)
    drain(t, 3)
    write(path, 2)
    rotate(path, "10")
    write(path, 3, 4)
    rotate(path, "11", gz=True)
    write(path, 5)
    drain(t)
    assert uids(c) == [f"a:1765346828.{i}" for i in range(1, 6)]


def test_restart_in_the_middle_of_catching_up_continues_without_duplicates(env):
    c, path, _ = env
    write(path, 0)
    drain(Tail(c, path, "event", ICFG), 3)
    write(path, *range(1, 40))
    rotate(path, "10", gz=True)
    write(path, *range(40, 80))
    rotate(path, "11", gz=True)
    write(path, 80)
    small = {"batch_lines": 3, "max_read_bytes": 700}
    for _ in range(80):                      # 두 주기마다 프로세스가 죽었다 다시 뜬다
        drain(Tail(c, path, "event", small), 2)
    assert count(c) == 81 and c.execute("SELECT count(*) FROM ingest_errors").fetchone()[0] == 0


def test_retention_survives_a_broken_setting(tmp_path):
    ev = db.init_events(str(tmp_path / "events.db"))
    s = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    for bad in ("not json", '{"event_days": "x"}', "[]"):
        s.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('retention', ?)", (bad,))
        assert ingest.retention(ev, str(tmp_path / "soc.db"), {"retention": {"event_days": 7, "alert_days": 30}}) == 0


def test_lag_includes_rotated_files_still_waiting(env):
    """따라잡는 동안 '밀린 양 0'으로 보이면 안 된다."""
    c, path, _ = env
    write(path, 0)
    drain(Tail(c, path, "alert", ICFG), 3)
    write(path, *range(1, 60))
    size = os.path.getsize(rotate(path, "10"))
    write(path, 60)
    t = Tail(c, path, "alert", {"batch_lines": 3, "max_read_bytes": 700})
    t.poll()
    t.poll()
    t._commit_status()
    lag = c.execute("SELECT lag_bytes FROM ingest_status").fetchone()[0]
    assert size * 0.5 < lag <= size + os.path.getsize(path)
    drain(t, 100)
    t._commit_status()
    assert c.execute("SELECT lag_bytes FROM ingest_status").fetchone()[0] == 0


def test_status_is_written_less_often_when_nothing_arrives():
    """조용할 때는 상태를 뜸하게 쓴다. 다만 화면이 '지연'으로 보는 15초보다는 넉넉히 자주 쓴다."""
    assert ingest.status_due(2.1, idle=False) and not ingest.status_due(2.1, idle=True)
    assert ingest.status_due(6.1, idle=True) and ingest.IDLE_STATUS_SECONDS * 2 < 15


# ---- 독립 검토가 찾은 것 -------------------------------------------------------
def compress(p):
    with open(p, "rb") as s, gzip.open(p + ".gz", "wb") as g:
        g.write(s.read())
    os.remove(p)


@pytest.mark.parametrize("day", [0, 1])
def test_file_compressed_while_catching_up_is_still_read(env, day):
    """밀린 날을 읽는 사이 Wazuh가 다음 차례의 파일을 압축해 .json이 사라진다. 그 하루를 통째로 잃으면 안 된다."""
    c, path, _ = env
    write(path, 0)
    drain(Tail(c, path, "alert", ICFG), 3)
    write(path, 1, 2, 3)
    days = [rotate(path, "10")]
    write(path, 4, 5, 6)
    days.append(rotate(path, "11"))
    write(path, 7)
    t = Tail(c, path, "alert", ICFG)
    t._open()                                  # 읽을 목록은 이미 정해졌다
    compress(days[day])
    drain(t)
    assert uids(c) == [f"a:1765346828.{i}" for i in range(8)]
    assert c.execute("SELECT count(*) FROM ingest_errors").fetchone()[0] == 0


@pytest.mark.parametrize("running", [True, False])
def test_day_that_passes_after_an_empty_new_file_is_not_lost(env, running):
    """회전 직후 새 파일이 아직 빈 채로 반입기가 꺼지고, 그대로 하루가 지나갔다."""
    c, path, _ = env
    write(path, 0)
    t = Tail(c, path, "alert", ICFG)
    drain(t, 3)
    write(path, 1)
    rotate(path, "10")
    open(path, "w").close()
    drain(t if running else Tail(c, path, "alert", ICFG), 6)
    write(path, 2, 3)
    rotate(path, "11")
    write(path, 4)
    drain(Tail(c, path, "alert", ICFG), 20)
    assert uids(c) == [f"a:1765346828.{i}" for i in range(5)]
    assert c.execute("SELECT count(*) FROM ingest_errors").fetchone()[0] == 0


def test_number_too_big_for_the_database_does_not_stop_ingestion(env):
    c, path, _ = env
    with open(path, "a") as f:
        f.write(alert(1, location=10 ** 30) + alert(2))
    drain(Tail(c, path, "alert", ICFG), 3)
    assert count(c) == 2


# ---- v1.4.0: 조용히 잃던 것 -----------------------------------------------------
def losses(c):
    return [r[0] for r in c.execute("SELECT error FROM ingest_errors WHERE line='' ORDER BY id")]


@pytest.mark.parametrize("after", [1, 3, 30])
def test_file_cut_and_refilled_past_the_old_place_is_noticed(env, after):
    """파일이 잘린 뒤 다음에 볼 때까지 전보다 길게 자랐다. v1.3.1까지는 크기만 봐서, 앞부분을 건너뛰고도 아무 말이 없었다."""
    c, path, _ = env
    write(path, 1, 2)
    t = Tail(c, path, "alert", ICFG)
    drain(t, 3)
    with open(path, "r+b") as f:                       # copytruncate: 같은 inode를 0으로 자르고 이어 쓴다
        f.truncate(0)
    write(path, *range(100, 100 + after))
    drain(t)
    assert uids(c) == [f"a:1765346828.{i}" for i in [1, 2, *range(100, 100 + after)]]
    assert len(losses(c)) == 1 and "truncated" in losses(c)[0]       # 잘리기 전에 다 읽었는지는 알 수 없다. 빠졌을 수 있다고 적는다
    write(path, 200)
    drain(t, 3)
    assert count(c) == 3 + after and len(losses(c)) == 1


def test_two_alerts_with_the_same_wazuh_id_are_both_kept(env):
    """Wazuh의 경보 번호는 alerts.log의 위치라서 그 파일을 끄거나 돌리면 겹칠 수 있다. 내용이 다르면 다른 경보다."""
    c, path, _ = env
    with open(path, "a") as f:
        f.write(alert(1) + alert(1, full_log="other") + alert(1) + alert(1, full_log="third"))
    drain(Tail(c, path, "alert", ICFG), 3)
    assert sorted(r[0] for r in c.execute("SELECT message FROM events"))[1:] == ["other", "third"] and count(c) == 3
    c.execute("DELETE FROM checkpoints")               # 처음부터 다시 읽어도 늘지 않는다
    drain(Tail(c, path, "alert", ICFG), 3)
    assert count(c) == 3


def test_a_line_that_never_ends_is_skipped_and_reported(env, monkeypatch):
    """전원이 나간 디스크는 파일에 0으로 찬 구간을 남긴다. 줄 끝을 찾아 메모리를 끝없이 늘리지 않는다."""
    c, path, _ = env
    monkeypatch.setattr(ingest, "MAX_LINE", 1 << 20)
    write(path, 1)
    with open(path, "ab") as f:
        f.write(b"\0" * (5 << 20) + b"\n")
    write(path, 2)
    t = Tail(c, path, "alert", {**ICFG, "max_read_bytes": 4096})
    drain(t)
    assert uids(c) == ["a:1765346828.1", "a:1765346828.2"]
    assert any("longer than" in e for e in losses(c)) and count(c) == 2


def test_disk_full_keeps_the_place_and_says_the_real_reason(env):
    """작은 DB로 흉내 낸 가득 찬 디스크. 자리가 생기면 빠짐없이, 겹치지 않게 이어진다."""
    c, path, _ = env
    write(path, 1)
    t = Tail(c, path, "alert", ICFG)
    drain(t, 3)
    c.execute(f"PRAGMA max_page_count={c.execute('PRAGMA page_count').fetchone()[0]}")
    write(path, *range(2, 400))
    with pytest.raises(sqlite3.OperationalError, match="full"):
        for _ in range(200):
            t.poll()
    c.execute("PRAGMA max_page_count=1000000")
    drain(t)
    assert uids(c) == sorted(uids(c), key=lambda u: int(u.split(".")[1])) and count(c) == 399 == t.total


def test_first_lines_written_and_rotated_before_the_first_read(env):
    """경보가 하나도 없던 새 설치본: 반입기가 빈 파일만 본 채 멈췄고, 그사이 첫 경보들이 쓰이고 날이 두 번 바뀌었다."""
    c, path, _ = env
    open(path, "w").close()
    drain(Tail(c, path, "alert", ICFG), 2)
    write(path, 1, 2)
    rotate(path, "02", gz=True)
    write(path, 3)
    rotate(path, "03")
    write(path, 4)
    drain(Tail(c, path, "alert", ICFG))
    assert uids(c) == [f"a:1765346828.{i}" for i in (1, 2, 3, 4)] and not losses(c)


def test_cut_file_is_not_read_through_an_old_buffer(env):
    """잘리기 전에 읽어 둔 버퍼로 견주면 잘린 것을 모르고, 옛 내용을 새 줄에 이어 붙였다(모델 시험이 찾음)."""
    c, path, _ = env
    t = Tail(c, path, "event", ICFG)
    for n in range(1, 5):
        if os.path.exists(path):
            os.truncate(path, 0)
        with open(path, "a") as f:
            f.write("".join(json.dumps({"timestamp": "2026-12-10T15:07:08.123+0900", "k": n * 100 + i, "full_log": "y" * 50, "agent": {"id": "000"}}) + "\n" for i in range(n * 3)))
        drain(t, 8)
    drain(Tail(c, path, "event", ICFG), 5)
    got = [json.loads(r[0])["k"] for r in c.execute("SELECT raw FROM events ORDER BY id")]
    assert got == [n * 100 + i for n in range(1, 5) for i in range(n * 3)]


def test_file_cut_and_rotated_while_the_ingestor_was_down(env):
    """멈춘 사이에 파일이 잘리고 날이 바뀌었다. 잘린 파일의 남은 자리는 없으므로 처음부터 읽고, 빠졌을 수 있다고 적는다(모델 시험이 찾음)."""
    c, path, _ = env
    write(path, 1, 2)
    drain(Tail(c, path, "alert", ICFG), 3)
    os.truncate(path, 0)
    rotate(path, "02")
    write(path, 3)
    drain(Tail(c, path, "alert", ICFG))
    assert uids(c) == [f"a:1765346828.{i}" for i in (1, 2, 3)] and len(losses(c)) == 1


def test_file_read_again_in_the_same_second_keeps_each_broken_line_once(env):
    """체크포인트가 가리키던 파일이 사라져, 같은 1초에 끝난 파일을 모두 다시 읽는다. 로그는 번호로 걸러지지만 깨진 줄에는 번호가 없다.
    이미 적은 깨진 줄은 또 적지 않고, 아직 읽지 않은 파일의 깨진 줄은 빠뜨리지 않는다."""
    c, path, _ = env
    write(path, 1)
    with open(path, "a") as f:
        f.write("{broken one\n")
    drain(Tail(c, path, "alert", ICFG), 3)
    read = rotate(path, "01", gz=True)
    write(path, 2)
    t = Tail(c, path, "alert", ICFG)
    drain(t, 5)
    os.remove(path)                      # 체크포인트가 가리키는 파일은 이제 어디에도 없다
    write(path, 3)
    with open(path, "a") as f:
        f.write("{broken two\n")
    unread = rotate(path, "02")
    write(path, 4)
    second = c.execute("SELECT updated FROM checkpoints").fetchone()[0] // 1000
    for p in (read, unread):
        os.utime(p, (second, second))
    drain(Tail(c, path, "alert", ICFG), 8)
    assert uids(c) == [f"a:1765346828.{i}" for i in range(1, 5)]
    assert [r[0] for r in c.execute("SELECT line FROM ingest_errors WHERE line!='' ORDER BY id")] == ["{broken one", "{broken two"]


@pytest.mark.parametrize("gz", [False, True])
@pytest.mark.parametrize("running", [False, True])
def test_two_days_that_start_with_the_same_long_line_are_two_files(env, gz, running):
    """바깥 프로그램이 로그를 잘라 앞이 NUL로 채워지면 이틀 치 파일의 첫머리가 똑같다. 첫 줄만 보고 같은 파일로 알면 새 파일의 앞부분을 말없이 건너뛴다."""
    c, path, _ = env
    def day(*ids):
        with open(path, "a") as f:
            f.write("\0" * 200_000 + "\n")
        write(path, *ids)
    day(1, 2)
    t = Tail(c, path, "alert", ICFG)
    drain(t, 4)
    assert uids(c) == [f"a:1765346828.{i}" for i in (1, 2)]
    write(path, 3)
    rotate(path, "01", gz=gz)
    day(4, 5, 6, 7)
    drain(t if running and not gz else Tail(c, path, "alert", ICFG), 12)
    assert uids(c) == [f"a:1765346828.{i}" for i in range(1, 8)]


def test_checkpoint_written_by_an_older_version_is_still_understood(env):
    """예전 판은 읽은 자리의 내용을 적지 않는다. 올린 뒤에도, 되돌렸다가 다시 올린 뒤에도 하던 자리에서 이어 읽는다."""
    c, path, _ = env
    write(path, 1, 2)
    drain(Tail(c, path, "alert", ICFG), 3)
    for old in ("DELETE FROM meta WHERE key LIKE 'tail:%'", "UPDATE meta SET value='7|x|3:0123456789abcdef' WHERE key LIKE 'tail:%'"):
        c.execute(old)
        write(path, 3)
        rotate(path, "01" if old.startswith("DELETE") else "02", gz=True)
        write(path, 4)
        drain(Tail(c, path, "alert", ICFG), 6)
        assert uids(c) == [f"a:1765346828.{i}" for i in range(1, 5)]
        assert c.execute("SELECT count(*) FROM ingest_errors").fetchone()[0] == 0


@pytest.mark.parametrize("gz", [False, True])
@pytest.mark.parametrize("stalled", [False, True])
def test_nothing_but_the_same_long_line_was_read_before_the_next_days(env, gz, stalled):
    """읽은 것이 똑같은 덩어리뿐이면 어느 날의 파일을 읽던 것인지 알 수 없다. 짐작해서 건너뛰지 않고 다 읽는다."""
    c, path, _ = env
    def nul():
        with open(path, "a") as f:
            f.write("\0" * 200_000 + "\n")
    nul()
    t = Tail(c, path, "alert", ICFG)
    drain(t, 4)
    if stalled:                      # 첫날은 그것뿐이었고, 이튿날을 통째로 보지 못했다
        rotate(path, "01", gz=gz)
        nul()
    write(path, 1, 2)
    rotate(path, "02", gz=gz)
    nul()
    write(path, 3)
    drain(t if stalled and not gz else Tail(c, path, "alert", ICFG), 12)
    assert uids(c) == [f"a:1765346828.{i}" for i in (1, 2, 3)]
    assert c.execute("SELECT count(*) FROM ingest_errors WHERE line=''").fetchone()[0] == 0      # 빠진 것이 없으니 빠졌다고 하지 않는다
    drain(Tail(c, path, "alert", ICFG), 5)
    assert c.execute("SELECT count(*) FROM events").fetchone()[0] == 3


def test_a_plain_day_between_two_that_start_alike_is_read(env):
    """똑같은 덩어리로 시작하는 두 날 사이의 평범한 하루도 빠뜨리지 않는다."""
    c, path, _ = env
    def nul():
        with open(path, "a") as f:
            f.write("\0" * 200_000 + "\n")
    nul()
    drain(Tail(c, path, "alert", ICFG), 4)
    rotate(path, "01")
    write(path, 1, 2)
    rotate(path, "02")
    nul()
    write(path, 3)
    rotate(path, "03")
    nul()
    drain(Tail(c, path, "alert", ICFG), 12)
    assert uids(c) == [f"a:1765346828.{i}" for i in (1, 2, 3)]


@pytest.mark.parametrize("at", ["mask", "status"])
def test_failed_batch_restores_reader_snapshot(env, monkeypatch, at):
    c, path, _ = env
    write(path, 1)
    t = Tail(c, path, "alert", ICFG)
    drain(t, 2)

    def snapshot():
        return t.total, t.errors, t.offset, t.last_event_ts, t.last_ingest_at

    before = snapshot()
    with open(path, "a") as f:
        f.write(alert(2, "2025-12-10T15:07:08.123+0900") + "{broken\n")

    def fail(*args, **kwargs):
        raise sqlite3.OperationalError("database or disk is full")

    with monkeypatch.context() as patch:
        if at == "mask":
            patch.setattr(ingest.maskcheck, "new_rows", fail)
        else:
            patch.setattr(t, "_status_row", fail)
        with pytest.raises(sqlite3.OperationalError):
            t.poll()
    assert snapshot() == before
    assert count(c) == 1
    drain(t, 2)
    assert (t.total, t.errors, count(c)) == (2, 1, 2)


def test_process_exit_after_checkpoint_before_commit(env):
    import subprocess
    import sys

    c, path, tmp = env
    write(path, 1, 2, 3, 4)
    result = subprocess.run([sys.executable, "-c", """
import sys, os
from soc import db, ingest
c = db.init_events(sys.argv[1])
t = ingest.Tail(c, sys.argv[2], 'alert', {'batch_lines': 3, 'max_read_bytes': 1 << 20})
t._status_row = lambda **kwargs: os._exit(71)
t.poll()
""", str(tmp / "events.db"), path], timeout=20)
    assert result.returncode == 71
    assert count(c) == 0
    for _ in range(2):
        t = Tail(c, path, "alert", ICFG)
        drain(t, 3)
        assert (count(c), t.total, t.offset) == (4, 4, os.stat(path).st_size)


def test_replay_cannot_refresh_last_new_row(env, monkeypatch):
    c, path, _ = env
    write(path, 1)
    t = Tail(c, path, "alert", ICFG)
    drain(t, 2)
    received = t.last_ingest_at
    monkeypatch.setattr(db, "now_ms", lambda: received + 7200000)
    write(path, 1)
    drain(t, 2)
    assert t.last_ingest_at == received and t.total == 1
    with open(path, "a") as f:
        f.write(alert(2, "2026-12-10T14:00:00+0900") + alert(1))
    drain(t, 2)
    assert t.total == 2 and t.last_ingest_at > received
    assert t.last_event_ts == c.execute("SELECT ts FROM events ORDER BY id DESC LIMIT 1").fetchone()[0]
