"""상관분석·억제·AI 응답 검증 테스트 (Fixture)."""
import json

import pytest

from soc import ai, auth, correlate, db
from soc.normalize import INSERT_SQL, normalize


@pytest.fixture
def env(tmp_path):
    ev = db.init_events(str(tmp_path / "events.db"))
    c = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    correlate.run_once(c)  # 커서를 '지금'으로
    state = {"n": 0}

    def alert(groups, level=5, rule="5710", ip="203.0.113.7", agent="001", sec=0, test_ok=False, kind="alert", wid=None, **data):
        state["n"] += 1
        line = json.dumps({"timestamp": f"2026-12-10T{10 + sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}.000+0000", "id": wid or f"t.{state['n']}",
                           "agent": {"id": agent, "name": f"node-{agent}"}, "rule": {"id": rule, "level": level,
                           "description": "d", "groups": groups}, "data": {"srcip": ip, **data},
                           "full_log": "HNSOC-LOADTEST x" if test_ok else "x"})
        ev.execute(INSERT_SQL, normalize(line, kind, 1, state["n"], db.now_ms(), test_ok))
    return c, alert


def incidents_of(c):
    return [(r["corr_rule"], r["corr_key"]) for r in c.execute("SELECT corr_rule, corr_key FROM incidents ORDER BY id")]


def test_bruteforce_needs_threshold_and_groups_by_source(env):
    c, alert = env
    for i in range(4):
        alert(["authentication_failed"], sec=i)
    alert(["authentication_failed"], ip="198.51.100.9", sec=5)
    correlate.run_once(c)
    assert incidents_of(c) == []                      # 4건 + 다른 출발지 1건: 기준(5) 미달
    alert(["authentication_failed"], sec=6)
    correlate.run_once(c)
    assert incidents_of(c) == [("auth_bruteforce", "ip:203.0.113.7")]
    alert(["authentication_failed"], sec=7)           # 같은 묶음의 다음 경보는 새 사건을 만들지 않고 증거만 더한다
    correlate.run_once(c)
    assert len(incidents_of(c)) == 1
    assert c.execute("SELECT count(*) FROM evidence").fetchone()[0] == 6


def test_fail_then_success_and_high_severity(env):
    c, alert = env
    for i in range(3):
        alert(["authentication_failed"], sec=i)
    alert(["authentication_success"], rule="5715", level=3, sec=10)
    alert(["attack"], rule="40111", level=12, sec=20)
    correlate.run_once(c)
    assert sorted(r for r, _ in incidents_of(c)) == ["auth_fail_then_success", "high_severity"]
    tl = [r["body"] for r in c.execute("SELECT body FROM timeline WHERE type='analysis'")]
    assert any("인증 실패 뒤 성공" in b and "기준 3" in b for b in tl)  # 어떤 기준이 충족됐는지 기록


def test_closed_incident_is_not_reopened_by_alerts_already_judged(env):
    """실데이터(STEP 04): 사건을 닫은 뒤에도 창에 남은 옛 실패 3건 때문에 다음 성공 한 번으로 같은 사건이 다시 생겼다."""
    c, alert = env
    for i in range(3):
        alert(["authentication_failed"], sec=i)
    alert(["authentication_success"], rule="5715", level=3, sec=10)
    correlate.run_once(c)
    at = c.execute("SELECT max(ts) FROM ev.events").fetchone()[0] + 5000        # 15초 시점에 닫음
    c.execute("UPDATE incidents SET status='closed', closed_at=?", (at,))
    alert(["authentication_success"], rule="5715", level=3, sec=20)             # 닫은 뒤의 성공 한 번: 옛 실패를 다시 세지 않는다
    correlate.run_once(c)
    assert incidents_of(c) == [("auth_fail_then_success", "ip:203.0.113.7")]
    for i in range(3):
        alert(["authentication_failed"], sec=30 + i)                            # 닫은 뒤 다시 기준을 채우면 새 사건
    alert(["authentication_success"], rule="5715", level=3, sec=40)
    correlate.run_once(c)
    # 실패가 창 안에 6건이 됐으니 '반복 인증 실패'도 함께 생긴다(그 규칙의 사건은 닫은 적이 없다)
    assert [r for r, _ in incidents_of(c)].count("auth_fail_then_success") == 2


def test_multi_signal_ignores_configuration_checks(env):
    c, alert = env
    for i, rule in enumerate(("19007", "19004", "19008", "19009")):   # SCA만으로는 사건이 되지 않는다
        alert(["sca"], level=7, rule=rule, ip=None, sec=i)
    alert(["syslog", "adduser"], level=8, rule="5902", ip=None, sec=5)
    alert(["syslog", "adduser"], level=8, rule="5901", ip=None, sec=6)
    correlate.run_once(c)
    assert incidents_of(c) == []
    alert(["syslog", "sshd", "authentication_failures"], level=10, rule="5712", ip=None, sec=7)
    correlate.run_once(c)
    assert incidents_of(c) == [("host_multi_signal", "agent:001")]
    assert c.execute("SELECT count(*) FROM evidence").fetchone()[0] == 3   # SCA 경보는 증거로 딸려 오지 않는다


def test_multi_signal_is_found_behind_a_noisy_rule(env):
    """한 규칙이 수백 건 쏟아져도 그 앞에 있던 다른 규칙을 잊지 않는다."""
    c, alert = env
    alert(["a"], level=8, rule="900001", ip=None, sec=0)
    for i in range(249):
        alert(["c"], level=8, rule="900003", ip=None, sec=1 + i)
    correlate.run_once(c)
    assert incidents_of(c) == []
    alert(["b"], level=8, rule="900002", ip=None, sec=300)
    correlate.run_once(c)
    assert incidents_of(c) == [("host_multi_signal", "agent:001")]
    got = {r[0] for r in c.execute("SELECT DISTINCT json_extract(snapshot,'$.rule.id') FROM evidence")}
    assert got == {"900001", "900002", "900003"}


@pytest.mark.parametrize("twins, suppressed", [(2, False), (1, True)])
def test_multi_signal_behind_noise_with_a_twin_or_a_suppressed_alert(env, twins, suppressed):
    """세 번째 규칙이 같은 순간에 두 건 오거나, 같은 규칙의 억제된 경보가 먼저 있어도 놓치지 않는다."""
    c, alert = env
    if suppressed:
        c.execute("INSERT INTO suppressions(name,reason,src_ip,created_by,created,expires,enabled,approved_by) VALUES ('s','r','203.0.113.1','a',1,?,1,'b')", (db.now_ms() + 10 ** 9,))
    alert(["a"], level=8, rule="900001", ip=None, sec=0)
    for i in range(250):
        alert(["c"], level=8, rule="900003", ip=None, sec=1 + i)
    if suppressed:
        alert(["b"], level=8, rule="900002", ip="203.0.113.1", sec=299)
    for _ in range(twins):
        alert(["b"], level=8, rule="900002", ip="198.51.100.7", sec=300)
    correlate.run_once(c)
    assert ("host_multi_signal", "agent:001") in incidents_of(c)


def test_noise_does_not_make_every_alert_read_the_whole_window(env):
    """창 전체를 읽는 것은 최근 200건에 없던 규칙이 처음 왔고 아직 기준에 못 미칠 때뿐이다."""
    c, alert = env
    for i in range(600):                       # 열 건 중 하나는 21종이 돌아가며 온다: 저마다 최근 200건 안에 한 번뿐이다
        alert(["c"], level=8, rule=f"9001{i // 10 % 21 if i % 10 == 0 else 99:02d}", ip=None, sec=i)
    seen = []
    c.set_trace_callback(lambda q: seen.append(q) if "GROUP BY rule_id" in q else None)
    correlate.run_once(c)
    c.set_trace_callback(None)
    assert len(seen) <= 2 and len(incidents_of(c)) == 1


def test_suppressed_alerts_are_kept_but_not_used(env):
    c, alert = env
    c.execute("INSERT INTO suppressions(name,rule_id,reason,created_by,approved_by,created,expires) VALUES (?,?,?,?,?,?,?)",
              ("backup noise", "5710", "known", "a", "admin", 1, db.now_ms() + 3600_000))
    for i in range(8):
        alert(["authentication_failed"], sec=i)
    correlate.run_once(c)
    assert incidents_of(c) == []
    assert c.execute("SELECT count(*) FROM ev.events").fetchone()[0] == 8                               # 경보는 그대로 저장
    assert c.execute("SELECT count(*) FROM alert_state WHERE suppressed_by IS NOT NULL").fetchone()[0] == 8
    assert c.execute("SELECT hits FROM suppressions").fetchone()[0] == 8
    c.execute("UPDATE suppressions SET approved_by=NULL")  # 승인되지 않은 억제는 적용되지 않는다
    for i in range(5):
        alert(["authentication_failed"], ip="198.51.100.9", sec=20 + i)
    correlate.run_once(c)
    assert incidents_of(c) == [("auth_bruteforce", "ip:198.51.100.9")]


def test_load_test_events_and_malformed_alerts_do_not_break_the_loop(env):
    c, alert = env
    for i in range(6):
        alert(["authentication_failed"], sec=i, test_ok=True)        # 부하 시험 모드에서 들어온 표식 이벤트
    alert(["authentication_failed"], sec=7, srcuser={"nested": ["x"]})  # 비정상 필드
    correlate.run_once(c)
    assert incidents_of(c) == []
    assert auth.setting(c, "corr_cursor") == 7                         # 커서는 끝까지 전진


def test_ai_answer_validation():
    ok = {"verdict": ai.VERDICTS[0], "confidence": 3, "summary": "s", "evidence_ids": ["E1", "E9"],
          "findings": [{"statement": "x", "evidence_ids": ["E2", "E404"]}], "missing_info": [], "suggested_actions": []}
    data, bad = ai.validate(dict(ok), ["E1", "E2"])
    assert bad == ["E9", "E404"] and data["confidence"] == 1.0         # 보낸 범위 밖의 인용은 근거 불일치로 표시
    for broken in ({}, {**ok, "verdict": "definitely-malicious"}, {**ok, "confidence": "high"}, {**ok, "findings": "none"}):
        with pytest.raises(ai.AIError):
            ai.validate(dict(broken), ["E1"])


def test_enrichment_search_skips_the_archive_copy_of_an_alert(env):
    from soc import store
    c, alert = env
    alert(["sshd"], wid="100.5", sec=1)                         # 경보
    alert(["sshd"], wid="99.7", sec=1, kind="event")            # 같은 로그의 archives 사본. 실제 Wazuh는 id를 다르게 적기도 한다
    alert(["sshd"], wid="100.5", sec=1, kind="event", rule=None, level=None)  # 같은 초의 다른 로그(규칙 없음)는 남는다
    f = {"from": 0, "to": 2 ** 42, "ip": "203.0.113.7"}
    assert len(store.search(c, f)[0]) == 3
    rows = store.search(c, {**f, "no_twins": "1"})[0]
    assert sorted((r["kind"], r["rule_id"] or "") for r in rows) == [("alert", "5710"), ("event", "")]


# ---- v1.4.0: 정답을 먼저 적은 이야기(stories.py)가 찾아낸 것 ------------------------------
FAIL, GOOD = ["sshd", "authentication_failed"], ["sshd", "authentication_success"]


def evidence_of(c, iid=1):
    return c.execute("SELECT count(*) FROM evidence WHERE incident_id=?", (iid,)).fetchone()[0]


@pytest.mark.parametrize("order", [(4, 0, 1, 2, 3), (0, 4, 3, 2, 1), (0, 1, 3, 4, 2)])
def test_the_order_of_arrival_does_not_change_what_is_found(env, order):
    """v1.3.1까지: 나중 시각의 경보가 먼저 오면 그 앞의 것이 늦게 와도 다시 세지 않아 놓쳤다."""
    c, alert = env
    for i in order:
        alert(FAIL, sec=i * 150)
        correlate.run_once(c)                     # 한 건씩 처리한다: 늦은 것이 온 때에는 앞의 것이 이미 지나갔다
    assert incidents_of(c) == [("auth_bruteforce", "ip:203.0.113.7")] and evidence_of(c) == 5


def test_a_success_that_arrives_before_its_failures(env):
    c, alert = env
    alert(GOOD, rule="5715", level=3, sec=100)
    correlate.run_once(c)
    for i in range(3):
        alert(FAIL, sec=i)
        correlate.run_once(c)
    assert incidents_of(c) == [("auth_fail_then_success", "ip:203.0.113.7")] and evidence_of(c) == 4


def test_late_alerts_do_not_count_what_is_outside_the_window(env):
    c, alert = env
    for sec in (900, 901, 299, 298, 297):         # 어느 10분에도 다섯 건이 들지 않는다
        alert(FAIL, sec=sec)
        correlate.run_once(c)
    assert incidents_of(c) == []


def test_a_flood_of_suppressed_alerts_does_not_hide_the_attack(env):
    """v1.3.1까지: 최근 200건을 고른 다음 억제된 것을 빼서, 억제된 경보가 쏟아지면 진짜 근거가 200건 밖으로 밀렸다."""
    c, alert = env
    c.execute("INSERT INTO suppressions(name,rule_id,reason,created_by,approved_by,created,expires) VALUES ('s','5503','r','a','b',1,?)", (db.now_ms() + 10 ** 9,))
    for i in range(4):
        alert(FAIL, sec=i)
    for i in range(300):
        alert(FAIL, rule="5503", sec=10 + i)
    alert(FAIL, sec=400)
    correlate.run_once(c)
    assert incidents_of(c) == [("auth_bruteforce", "ip:203.0.113.7")] and evidence_of(c) == 5


@pytest.mark.parametrize("ip", ["172.17.0.1", "fe80::1", "169.254.3.4"])
def test_an_address_every_node_has_is_not_one_source(env, ip):
    c, alert = env
    for i in range(3):
        alert(FAIL, ip=ip, agent="001", sec=i)
        alert(FAIL, ip=ip, agent="002", sec=i)
    correlate.run_once(c)
    assert incidents_of(c) == []
    for i in range(2):
        alert(FAIL, ip=ip, agent="002", sec=10 + i)       # 한 노드 안에서 기준을 채우면 그 노드의 사건이다
    correlate.run_once(c)
    assert incidents_of(c) == [("auth_bruteforce", f"local:002/{ip}")] and evidence_of(c) == 5


def test_one_attack_is_one_incident_and_getting_in_is_announced_again(env):
    """v1.3.1까지: 무차별 대입 하나가 '반복 실패', '고위험 경보', '다중 신호'의 세 사건이 됐다."""
    c, alert = env
    told = []
    for i in range(7):
        alert(FAIL, sec=i)
    alert(["sshd", "authentication_failures"], rule="5712", level=10, sec=8)
    alert(["sshd", "authentication_failures"], rule="5763", level=10, sec=9)
    correlate.run_once(c, on_incident=lambda c, i: told.append(i))
    assert told == [1]
    alert(["syslog", "attacks"], rule="40112", level=12, sec=20)      # Wazuh는 여러 번 실패한 뒤의 성공을 5715 대신 이 규칙으로 알린다
    correlate.run_once(c, on_incident=lambda c, i: told.append(i))
    assert incidents_of(c) == [("auth_fail_then_success", "ip:203.0.113.7")] and evidence_of(c) == 10
    assert told == [1, 1]                         # 들어온 것은 새 사건만큼 중요하다: 자동 플레이북과 알림이 다시 돈다
    assert "실패 뒤 성공" in c.execute("SELECT title FROM incidents").fetchone()[0]


def test_getting_in_after_containment_is_a_new_incident(env):
    """사람이 '격리됨'으로 둔 사건에 조용히 얹지 않는다."""
    c, alert = env
    for i in range(5):
        alert(FAIL, sec=i)
    correlate.run_once(c)
    c.execute("UPDATE incidents SET status='contained'")
    alert(GOOD, rule="5715", level=3, sec=20)
    correlate.run_once(c)
    assert [r["status"] for r in c.execute("SELECT status FROM incidents ORDER BY id")] == ["contained", "new"]


@pytest.mark.parametrize("fails, good, found", [(24, 0, False), (25, 0, True), (25, 7, False), (28, 7, True)])
def test_slow_guessing_over_a_day(env, fails, good, found):
    """10분에 5건을 넘지 않게 두드려도 하루 25건이면 알린다. 들어오는 사람이 많은 주소(회사 공유기)는 아니다."""
    c, alert = env
    for i in range(good):
        alert(GOOD, rule="5715", level=3, sec=i)
    for i in range(fails):
        alert(FAIL, sec=700 + i * 200)
        correlate.run_once(c)
    assert incidents_of(c) == ([("auth_slow", "ip:203.0.113.7")] if found else [])
    if found:
        assert evidence_of(c) == fails


@pytest.mark.parametrize("sources, found", [(9, False), (10, True)])
def test_one_account_from_many_sources(env, sources, found):
    c, alert = env
    for i in range(sources):
        alert(FAIL, ip=f"198.51.100.{i + 1}", sec=i * 10, dstuser="admin")
        alert(FAIL, ip=f"198.51.100.{i + 1}", sec=i * 10, dstuser="admin", agent="002") if i < 3 else None
    correlate.run_once(c)
    assert incidents_of(c) == ([("auth_many_sources", "user:001/admin")] if found else [])
    if found:
        assert evidence_of(c) == sources          # 다른 노드의 같은 이름은 섞이지 않는다


def test_an_ordinary_package_update_is_not_an_incident(env):
    c, alert = env
    for i, (rule, group) in enumerate((("2902", "dpkg"), ("2904", "dpkg"), ("550", "syscheck"), ("553", "syscheck"))):
        alert([group], level=7, rule=rule, ip=None, sec=i)
    correlate.run_once(c)
    assert incidents_of(c) == []
    alert(["syslog", "adduser"], level=8, rule="5902", ip=None, sec=10)      # 다른 신호가 하나라도 있으면 예전처럼 알린다
    correlate.run_once(c)
    assert incidents_of(c) == [("host_multi_signal", "agent:001")]


def test_a_log_from_the_future_does_not_stop_detection_after_a_reset(env):
    """시계가 앞선 로그 하나 뒤에 이벤트 DB를 새로 만들면, 그 시각이 될 때까지 탐지가 멈췄다."""
    c, alert = env
    auth.set_setting(c, "corr_cursor", 10 ** 6)
    auth.set_setting(c, "corr_seen_ts", db.now_ms() + 10 ** 11)
    now = db.now_ms()
    for i in range(5):
        alert(FAIL, sec=i)
    c2 = c.execute("SELECT count(*) FROM ev.events").fetchone()[0]
    assert c2 == 5
    import sqlite3
    ev = sqlite3.connect(next(r[2] for r in c.execute("PRAGMA database_list") if r[1] == "ev").replace("file:", "").split("?")[0])
    ev.execute("UPDATE events SET ts=? + id", (now + 60_000,))
    ev.commit()
    correlate.run_once(c)
    correlate.run_once(c)
    assert [r for r, _ in incidents_of(c)] == ["auth_bruteforce"]


def test_the_correlation_cursor_keeps_up_when_only_events_arrive(tmp_path):
    """경보가 없는 날에도 '밀린 경보가 있는가'를 싸게 물을 수 있게 커서가 따라간다."""
    from soc import auth, correlate, store
    from soc.normalize import INSERT_SQL, normalize
    ev = db.init_events(str(tmp_path / "events.db"))
    c = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    correlate.run_once(c)
    line = json.dumps({"timestamp": "2026-12-10T10:00:00.000+0000", "agent": {"id": "001"}, "full_log": "x"})
    ev.executemany(INSERT_SQL, [normalize(line, "event", 1, i, db.now_ms()) for i in range(6000)])
    correlate.run_once(c)
    assert auth.setting(c, "corr_cursor") == 6000
    assert store.waiting_for_correlation(c, 6000) is None


def test_closing_the_knocking_does_not_hide_the_entry(env):
    """두드리기만 하던 사건을 오탐으로 닫은 직후 같은 출발지가 들어왔다. 닫은 사람은 그것을 보지 못했다(검토에서 찾음)."""
    c, alert = env
    for i in range(20):
        alert(["authentication_failed"], sec=i)
    correlate.run_once(c)
    (iid,), = c.execute("SELECT id FROM incidents").fetchall()
    last = c.execute("SELECT max(ts) FROM ev.events").fetchone()[0]
    c.execute("UPDATE incidents SET status='closed', closed_at=? WHERE id=?", (last + 5000, iid))
    alert(["authentication_success"], rule="5715", level=3, sec=30)
    correlate.run_once(c)
    assert [r[0] for r in c.execute("SELECT corr_rule FROM incidents WHERE id>?", (iid,))] == ["auth_fail_then_success"]
