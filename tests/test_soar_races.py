"""대응 실행의 경합과 비정상 종료: 동시에 누른 승인, 승인과 중지의 엇갈림, 사람이 닫은 사건, 실행기 오류."""
import threading
import time

import sys
import types

import pytest

from soc import incidents, soar

from .test_soar import IP, env, nosleep, run_row, steps  # noqa: F401


class CountingPool:
    def __init__(self):
        self.jobs = []

    def submit(self, fn, *a, **k):
        self.jobs.append(a)


def waiting(c, cfg, iid):
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "waiting_approval"
    return rid


def interleave(monkeypatch, action):
    """approve가 상태를 읽은 뒤 바꾸기 전에 다른 요청이 끼어든 상황을 정해진 순서로 만든다(_hash는 그 사이에 불린다)."""
    real, done = soar._hash, []

    def hooked(*a):
        if not done:
            done.append(1)
            action()
        return real(*a)
    monkeypatch.setattr(soar, "_hash", hooked)


def test_two_approvals_at_the_same_time_start_the_run_once(env, monkeypatch):
    c, cfg, w, iid = env
    rid = waiting(c, cfg, iid)
    pool = CountingPool()
    monkeypatch.setattr(soar, "_pool", pool)
    h = run_row(c, rid)["params_hash"]
    interleave(monkeypatch, lambda: soar.approve(c, rid, "responder2", h))
    with pytest.raises(soar.ActionError):
        soar.approve(c, rid, "responder1", h)
    assert len(pool.jobs) == 1 and run_row(c, rid)["approved_by"] == "responder2"


def test_cancel_that_slips_in_before_an_approval_wins(env, monkeypatch):
    c, cfg, w, iid = env
    rid = waiting(c, cfg, iid)
    pool = CountingPool()
    monkeypatch.setattr(soar, "_pool", pool)
    h = run_row(c, rid)["params_hash"]
    interleave(monkeypatch, lambda: soar.cancel(c, rid, "analyst1"))
    with pytest.raises(soar.ActionError):
        soar.approve(c, rid, "admin", h)
    assert run_row(c, rid)["status"] == "cancelled" and not pool.jobs and not w.calls


def test_reject_after_someone_else_approved_is_refused(env, monkeypatch):
    c, cfg, w, iid = env
    rid = waiting(c, cfg, iid)
    monkeypatch.setattr(soar, "_pool", CountingPool())
    h = run_row(c, rid)["params_hash"]
    interleave(monkeypatch, lambda: soar.approve(c, rid, "admin", h))
    with pytest.raises(soar.ActionError):
        soar.approve(c, rid, "responder1", h, approve_it=False, reason="late")
    assert run_row(c, rid)["status"] == "running" and steps(c, rid)["approval"] == "succeeded"


def test_playbook_does_not_reopen_an_incident_a_person_closed(env):
    c, cfg, w, iid = env
    rid = waiting(c, cfg, iid)
    incidents.set_status(c, iid, "closed", "analyst1", "false_positive", "정상 점검")
    closed_at = c.execute("SELECT closed_at FROM incidents WHERE id=?", (iid,)).fetchone()[0]
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    soar.execute(c, cfg, rid, sleep=nosleep)
    inc = c.execute("SELECT status, classification, closed_at FROM incidents WHERE id=?", (iid,)).fetchone()
    assert tuple(inc) == ("closed", "false_positive", closed_at)
    assert run_row(c, rid)["status"] == "succeeded"          # 차단 자체는 승인대로 실행되고 끝까지 확인된다


def test_executor_crash_leaves_no_step_marked_as_running(env, monkeypatch):
    c, cfg, w, iid = env
    rid = waiting(c, cfg, iid)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    monkeypatch.setitem(soar.ACTIONS["wazuh.ar.firewall_drop"], "verify", lambda *a: 1 / 0)
    # 진짜 soc.webcore를 불러오면 설정이 그 자리에서 굳어 뒤에 도는 test_web이 다른 DB를 본다
    monkeypatch.setitem(sys.modules, "soc.webcore", types.SimpleNamespace(get_db=lambda: c))
    soar._safe_execute(rid)
    assert run_row(c, rid)["status"] == "failed"
    assert not {"running", "verifying", "pending"} & set(steps(c, rid).values()), steps(c, rid)


def test_request_that_timed_out_says_the_block_may_be_in_place(env, monkeypatch):
    """요청을 보낸 뒤 응답을 못 받으면 대상에서 실행됐는지 알 수 없다. '실패'로만 끝내면 차단이 남은 것을 모른다."""
    from soc.wazuh import WazuhError
    c, cfg, w, iid = env
    rid = waiting(c, cfg, iid)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])

    def lost(*a, **k):
        e = WazuhError("Wazuh API 연결 실패: ReadTimeout: timed out")
        e.unknown = True
        raise e
    monkeypatch.setattr(w, "active_response", lost)
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "failed"
    last = c.execute("SELECT body FROM timeline WHERE ref=? ORDER BY id DESC LIMIT 1", (f"run:{rid}",)).fetchone()[0]
    assert "남아 있을 수 있음" in last


def test_long_waits_do_not_hold_up_another_approved_block():
    """해제 확인은 몇 분 걸린다. 그동안 승인된 다른 차단이 차례를 기다리면 안 된다."""
    go, started = threading.Event(), []
    real = soar.new_pool()
    try:
        for i in range(5):
            real.submit(lambda n=i: (started.append(n), go.wait(5)))
        for _ in range(100):
            if len(started) == 5:
                break
            time.sleep(0.02)
        assert len(started) == 5
    finally:
        go.set()
        real.shutdown()


def test_wazuh_client_tells_lost_answers_from_refused_connections():
    import httpx

    from soc.wazuh import Wazuh, WazuhError
    w = Wazuh.__new__(Wazuh)
    w._token = lambda kind: "t"
    for exc, unknown in ((httpx.ReadTimeout("x"), True), (httpx.RemoteProtocolError("x"), True), (httpx.ConnectError("x"), False)):
        def boom(*a, _e=exc, **k):
            raise _e
        w._client = lambda b=boom: type("C", (), {"request": staticmethod(b)})()
        with pytest.raises(WazuhError) as e:
            w.active_response("001", "firewall-drop180")
        assert e.value.unknown is unknown

    def no_token(kind):
        raise httpx.ReadTimeout("x")
    w._token = no_token                       # 로그인 단계에서 끊겼다: 차단 요청은 보내지도 않았다
    with pytest.raises(WazuhError) as e:
        w.active_response("001", "firewall-drop180")
    assert e.value.unknown is False


def test_restart_during_a_block_request_says_the_block_may_be_in_place(env):
    """응답을 기다리던 중에 서비스가 꺼지면 요청이 나갔는지 알 수 없다. 응답이 없다는 이유로 이 경고를 빼면 안 된다."""
    c, cfg, w, iid = env
    rid = waiting(c, cfg, iid)
    c.execute("UPDATE playbook_runs SET status='running' WHERE id=?", (rid,))
    c.execute("UPDATE run_steps SET status='running' WHERE run_id=? AND action='wazuh.ar.firewall_drop'", (rid,))
    assert soar.mark_interrupted(c) == 1
    last = c.execute("SELECT body FROM timeline WHERE incident_id=? ORDER BY id DESC LIMIT 1", (iid,)).fetchone()[0]
    assert run_row(c, rid)["status"] == "interrupted" and "남아 있을 수 있음" in last


def last_note(c, rid):
    return c.execute("SELECT body FROM timeline WHERE ref=? ORDER BY id DESC LIMIT 1", (f"run:{rid}",)).fetchone()[0]


def test_cancel_while_a_block_is_being_checked_says_it_may_be_in_place(env, monkeypatch):
    c, cfg, w, iid = env
    rid = waiting(c, cfg, iid)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    monkeypatch.setitem(soar.ACTIONS["wazuh.ar.firewall_drop"], "verify", lambda *a: (False, "아직"))
    soar.execute(c, cfg, rid, sleep=lambda s: soar.cancel(c, rid, "analyst1"))
    assert run_row(c, rid)["status"] == "cancelled" and "남아 있을 수 있음" in last_note(c, rid)


def test_crash_right_after_a_block_was_sent_says_it_may_be_in_place(env, monkeypatch):
    """차단은 보냈는데 응답을 기록하지 못했다(디스크 가득 참, DB 잠김, 저장할 수 없는 응답)."""
    loop = {}
    loop["self"] = loop
    c, cfg, w, iid = env
    rid = waiting(c, cfg, iid)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    monkeypatch.setattr(w, "active_response", lambda *a, **k: loop)
    monkeypatch.setitem(sys.modules, "soc.webcore", types.SimpleNamespace(get_db=lambda: c))
    soar._safe_execute(rid)
    assert run_row(c, rid)["status"] == "failed" and "남아 있을 수 있음" in last_note(c, rid)


@pytest.mark.parametrize("status, body, unknown", [
    (500, b'{"title":"Wazuh Internal Error","detail":"Timeout executing API request"}', True), (504, b"<html>gateway</html>", True),
    (200, b"not json", True), (400, b'{"title":"Bad Request","detail":"no such command"}', False), (403, b"<html>no</html>", False)])
def test_answers_that_do_not_say_what_happened_are_unknown(status, body, unknown):
    """요청이 도착한 뒤의 5xx나 읽을 수 없는 답은 차단이 나갔는지 말해 주지 않는다. 4xx는 받아들이지 않았다는 답이다."""
    import httpx

    from soc.wazuh import Wazuh, WazuhError
    w = Wazuh.__new__(Wazuh)
    w._token = lambda kind: "t"
    client = httpx.Client(base_url="https://manager.test", transport=httpx.MockTransport(lambda r: httpx.Response(status, content=body)))
    w._client = lambda: client
    with pytest.raises(WazuhError) as e:
        w.active_response("001", "firewall-drop180")
    assert bool(getattr(e.value, "unknown", False)) is unknown


def test_no_second_attempt_after_a_person_cancelled(env, monkeypatch):
    c, cfg, w, iid = env
    real = soar.load_playbooks
    def with_retries(cfg):
        pbs = real(cfg)
        for s in pbs["pb-block-ip"]["steps"]:
            if s.get("action") == "wazuh.ar.firewall_drop":
                s["retries"] = 2
        return pbs
    monkeypatch.setattr(soar, "load_playbooks", with_retries)
    rid, calls = waiting(c, cfg, iid), []
    def refuse(*a, **k):
        calls.append(a)
        soar.cancel(c, rid, "analyst1")          # 첫 시도가 실패하는 사이 사람이 중지했다
        raise RuntimeError("refused")
    monkeypatch.setattr(w, "active_response", refuse)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert len(calls) == 1 and run_row(c, rid)["status"] == "cancelled"
    assert "refused" in c.execute("SELECT error FROM run_steps WHERE run_id=? AND action='wazuh.ar.firewall_drop'", (rid,)).fetchone()[0]


def test_cancel_just_before_the_approval_wait_is_not_lost(env, monkeypatch):
    c, cfg, w, iid = env
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    c.execute("CREATE TEMP TRIGGER slip AFTER UPDATE OF status ON run_steps WHEN new.status='waiting_approval' BEGIN"
              " UPDATE playbook_runs SET cancel_requested=1 WHERE id=new.run_id; END")
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "cancelled" and steps(c, rid)["approval"] == "cancelled" and not w.calls
