"""진짜 sshd와 Wazuh가 낸 순서로 본 SSH 인증 규칙. tests/data/sshd_alerts.json은 실제로 받아 적은 것이다(만든 방법은 같은 폴더의 sshd-order.sh).
한 번 틀린 비밀번호가 경보 두세 건이 되므로, 경보를 그대로 세면 천천히 오는 공격이 '빽빽한 재시도'로 보인다."""
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from soc import correlate, db, detection
from soc.normalize import INSERT_SQL, normalize

REAL = json.loads((Path(__file__).parent / "data/sshd_alerts.json").read_text())["cases"]
START = datetime(2026, 12, 20, tzinfo=timezone.utc)


@pytest.fixture
def feed(tmp_path):
    ev = db.init_events(str(tmp_path / "events.db"))
    c = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    correlate.run_once(c)
    n = [0]

    def rows(kind, minute, ip, user, agent="012"):
        """받아 적은 한 연결의 경보를 시각, 주소, 이름만 바꿔 만든다."""
        case = REAL[kind]
        out = []
        for a in case["alerts"]:
            n[0] += 1
            text = json.dumps(dict(data=a["data"], full_log=a["log"])).replace(case["ip"], ip)
            if case["user"]:
                text = text.replace(f"user {case['user']} ", f"user {user} ").replace(f"for {case['user']} ", f"for {user} ") \
                           .replace(f"user={case['user']}", f"user={user}").replace(f'user": "{case["user"]}"', f'user": "{user}"')
            at = START + timedelta(minutes=minute, milliseconds=a["ms"])
            out.append((at, dict(json.loads(text), id=f"real.{n[0]}", timestamp=at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03}+0000",
                                 agent=dict(id=agent, name="node-" + agent), rule=dict(id=a["rule"], level=a["level"], groups=a["groups"]),
                                 decoder=dict(name=a["decoder"]), predecoder=dict(program_name="sshd"), location="/var/log/auth.log")))
        return out

    def play(*tries, each=False, order=None):
        lines = sorted((x for t in tries for x in rows(*t)), key=lambda x: x[0])
        if order:
            lines = order(lines)
        for i, (_, j) in enumerate(lines):
            ev.execute(INSERT_SQL, normalize(json.dumps(j), "alert", "real", n[0] * 1000 + i, db.now_ms()))
            if each:
                correlate.run_once(c)
        correlate.run_once(c)
        return sorted(r[0] for r in c.execute("SELECT corr_rule FROM incidents"))
    play.c = c
    yield play
    c.close()
    ev.close()


def slow(seed, n, lo, hi):
    """불규칙한 간격으로 n번."""
    r, t, out = random.Random(seed), 0, []
    for _ in range(n):
        out.append(t)
        t += r.uniform(lo, hi)
    return out


@pytest.mark.parametrize("each", [False, True])
@pytest.mark.parametrize("kind,user", [("known_one", "root"), ("unknown_one", "admin"), ("known_three", "root")])
def test_slow_attempts_from_many_sources_on_one_account(feed, kind, user, each):
    got = feed(*[(kind, t, f"198.51.100.{i + 1}", user) for i, t in enumerate(slow(1, 16, 5, 20))], each=each)
    assert got == ["auth_distributed"]


@pytest.mark.parametrize("each", [False, True])
def test_one_source_tries_unknown_accounts_now_and_then(feed, each):
    got = feed(*[("unknown_one", t, "198.51.100.7", f"name{i}") for i, t in enumerate(slow(2, 6, 15, 90))], each=each)
    assert got == ["auth_sparse"]


@pytest.mark.parametrize("seed", range(30))
def test_thirty_attacks_of_each_kind_in_the_real_order(tmp_path, feed, seed):
    """v1.5.0은 같은 시험에서 두 규칙 모두 30번 중 0번이었다."""
    r = random.Random(seed)
    spread = [(r.choice(("known_one", "known_one", "known_three")), t, f"198.51.100.{i + 1}", "root") for i, t in enumerate(slow(seed, 14, 4, 25))]
    sparse = [("unknown_one", t, "203.0.113.9", f"name{i}", "013") for i, t in enumerate(slow(seed + 100, 7, 12, 120))]
    assert feed(*spread, *sparse) == ["auth_distributed", "auth_sparse"]


def test_the_account_name_may_differ_in_case(feed):
    names = ["root", "Root", "ROOT"]
    got = feed(*[("known_one" if names[i % 3] == "root" else "upper_one", t, f"198.51.100.{i + 1}", names[i % 3]) for i, t in enumerate(slow(3, 15, 5, 20))])
    assert got == ["auth_distributed"]


def test_three_spellings_of_one_name_are_one_unknown_account(feed):
    assert feed(*[("unknown_one", t, "198.51.100.7", u) for t, u in zip(slow(4, 5, 15, 90), ("kim", "Kim", "KIM", "kim", "Kim"))]) == []


def test_an_empty_name_does_not_hide_the_others(feed):
    times = slow(5, 7, 15, 90)
    got = feed(*[("empty_one" if i == 2 else "unknown_one", t, "198.51.100.7", "" if i == 2 else f"name{i}") for i, t in enumerate(times)])
    assert got == ["auth_sparse"]


def test_ordinary_days_stay_quiet(feed):
    office = "192.0.2.50"      # 공유기 하나 뒤의 여러 사람: 이름이나 비밀번호를 가끔 틀리고, 곧 들어간다
    tries = [("success", 0, "192.0.2.10", "student")]
    for i, t in enumerate(slow(6, 8, 20, 70)):
        tries += [("known_one" if i % 2 else "unknown_one", t, office, "student" if i % 2 else f"typo{i}"), ("success", t + 1, office, "student")]
    tries += [("known_one", 400, "192.0.2.77", "student"), ("known_three", 402, "192.0.2.78", "student"), ("success", 403, "192.0.2.77", "student")]
    assert not {"auth_distributed", "auth_sparse"} & set(feed(*tries))


def test_a_scheduled_job_and_repeating_sources_stay_quiet(feed):
    job = [("unknown_one", 60 * i, "192.0.2.9", f"name{i}") for i in range(6)]                       # 같은 간격
    again = [("known_one", t, f"198.51.100.{i % 7 + 1}", "root", "013") for i, t in enumerate(slow(7, 16, 5, 20))]   # 출발지 7곳이 두세 번씩
    assert feed(*job, *again) == []


def unseen(c):
    return c.execute("SELECT count(*) FROM ev.events e WHERE rule_groups LIKE '%authentication_failed%' AND NOT EXISTS (SELECT 1 FROM evidence v WHERE v.event_uid=e.uid)").fetchone()[0]


def test_slow_probing_after_a_burst_is_not_dropped(feed):
    """몰아서 두드린 출발지가 나중에 드문드문 다른 이름으로 온다. 뒤의 것이 어느 사건에도 없으면 아무도 보지 못한다."""
    burst = [("known_one", i / 4, "198.51.100.7", "root") for i in range(4)]
    sparse = [("unknown_one", 60 + t, "198.51.100.7", f"name{i}") for i, t in enumerate((0, 20, 80, 110))]
    assert feed(*burst, *sparse, each=True) == ["auth_bruteforce", "auth_sparse"] and unseen(feed.c) == 0


@pytest.mark.parametrize("status", ["closed", "contained"])
def test_a_case_a_person_settled_is_not_counted_again(feed, status):
    """여덟 시도의 경보 24건을 사람이 판단했다. 다음 한 번이 그 24건을 끌어와 새 사건이 되면 닫아도 닫히지 않는다."""
    times = [0, 20, 80, 110, 170, 190, 260, 300]
    assert feed(*[("unknown_one", t, "198.51.100.7", f"name{i}") for i, t in enumerate(times)], each=True) == ["auth_sparse"]
    feed.c.execute("UPDATE incidents SET status=?, closed_at=CASE ?1 WHEN 'closed' THEN ? END", (status, int(START.timestamp() * 1000) + 301 * 60000))
    assert feed(("unknown_one", 330, "198.51.100.7", "name9"), each=True) == ["auth_sparse"]


def test_an_open_case_of_the_last_version_keeps_growing(feed):
    """v1.5.0은 묶음 이름에 계정의 대소문자를 그대로 적었다."""
    times = slow(1, 20, 5, 20)
    first = [("upper_one", t, f"198.51.100.{i + 1}", "Root") for i, t in enumerate(times)]
    assert feed(*first[:16]) == ["auth_distributed"]
    feed.c.execute("UPDATE incidents SET corr_key=replace(corr_key, '/root', '/Root')")
    assert feed(*first[16:]) == ["auth_distributed"]
    assert feed.c.execute("SELECT count(DISTINCT e.src_ip) FROM evidence v JOIN ev.events e ON e.uid=v.event_uid").fetchone()[0] == 20


def test_thousands_of_names_from_one_source_do_not_slow_the_judgement():
    import time
    rows = [alert("5710", i / 10000, f"n{i}") for i in range(20000)]
    start = time.perf_counter()
    assert len(detection.attempts(rows)) == 20000
    assert time.perf_counter() - start < 2      # 이름 수의 제곱이면 몇 분이 걸린다


def test_one_spraying_source_does_not_hold_up_the_rest(feed, monkeypatch):
    """한 출발지가 이름을 수천 개 바꿔 보낸 뒤에 온 경보마다 그 수천 건을 다시 읽으면 탐지 전체가 밀린다."""
    spray = [("unknown_one", 200 + i / 500, "198.51.100.1", f"n{i}") for i in range(600)]
    feed(*[("known_one", t, f"198.51.100.{i + 1}", "root") for i, t in enumerate(slow(1, 14, 5, 12))], *spray)
    sizes, real = [], detection.attempts
    monkeypatch.setattr(detection, "attempts", lambda rows: sizes.append(len(rows)) or real(rows))
    feed(*[("known_one", 210 + i * 6, f"198.51.100.{i + 50}", "root") for i in range(3)], each=True)
    assert sizes and max(sizes) <= correlate.MEMBERS


def test_the_slow_rule_still_counts_what_the_sparse_rule_collected(feed):
    """드문 시도가 먼저 가져간 경보를 빼고 세면, 전에는 한 사건이던 느린 반복이 둘로 갈라지고 경보 일부는 어디에도 남지 않았다."""
    tries = [("unknown_one", t, "198.51.100.7", f"name{i}") for i, t in enumerate((0, 27, 118, 140, 191, 247, 272, 277, 295, 316, 417, 422))]
    assert feed(*tries, each=True) == ["auth_bruteforce"]
    assert feed.c.execute("SELECT count(*) FROM evidence").fetchone()[0] == 36


def test_many_sources_still_counts_a_source_the_sparse_rule_collected(feed):
    sparse = [("unknown_one", t, "198.51.100.1", f"name{i}") for i, t in enumerate((0, 20, 80))] + [("known_one", 200, "198.51.100.1", "root")]
    burst = [("known_one", 200.5 + i / 2, f"198.51.100.{i + 2}", "root") for i in range(9)]
    assert "auth_many_sources" in feed(*sparse, *burst, each=True)


def test_late_alerts_give_the_same_answer(feed):
    tries = [("unknown_one", t, "198.51.100.7", f"name{i}") for i, t in enumerate(slow(8, 6, 15, 90))]
    assert feed(*tries, each=True, order=lambda x: x[::-1]) == ["auth_sparse"]


def test_the_timeline_counts_attempts_not_alerts(feed):
    feed(*[("unknown_one", t, "198.51.100.7", f"name{i}") for i, t in enumerate((0, 20, 80))])
    text = [r[0] for r in feed.c.execute("SELECT body FROM timeline WHERE body LIKE '%기준 3%'")]
    assert len(text) == 1 and "관측 3건" in text[0] and "시도" in text[0]


def alert(rule, minute, user, src="192.0.2.1", program="sshd"):
    return dict(rule_id=rule, ts=int(minute * 60000), user=user, src_ip=src, program=program)


def test_what_one_attempt_is():
    a = detection.attempts
    one = [alert("5710", 0, "x"), alert("5503", 0.01, None), alert("5710", 0.03, "x"), alert("2502", 0.2, None)]
    assert [(t["user"], len(t["rows"])) for t in a(one)] == [("x", 4)]
    assert [t["user"] for t in a([alert("5503", 0, "root"), alert("5760", 0.03, "root")])] == ["root"]
    assert len(a([alert("5710", 0, "x"), alert("5710", 0.5, "y")])) == 2                 # 이름이 다르면 다른 시도다
    assert len(a([alert("5710", 0, "x"), alert("5710", 1.9, "x"), alert("5710", 2.1, "x")])) == 2      # 첫 경보부터 2분. 이어 붙여 늘이지 않는다
    assert len(a([alert("5710", 0, "x"), alert("5710", 0, "x", src="192.0.2.2")])) == 2
    assert a([alert("5503", 0, None)])[0]["user"] == ""                                  # 이름 없이 온 sshd 시도
    mixed = a([alert("5710", 0, "x"), alert("11402", 0.1, "x", program="vsftpd"), alert("11402", 0.2, "x", program="vsftpd")])
    assert [t["ssh"] for t in mixed] == [True, False, False]                             # sshd의 것이 아니면 묶지 않고 한 건씩 센다
    assert not detection.sparse([alert("5710", m, u) for m, u in ((0, "x"), (20, "y"), (80, "z"))] + [alert("11402", 120, "w", program="vsftpd")])
