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
        line = json.dumps({"timestamp": f"2026-12-10T10:{sec // 60:02d}:{sec % 60:02d}.000+0000", "id": wid or f"t.{state['n']}",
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
