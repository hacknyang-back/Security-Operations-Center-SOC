"""SOAR 실행기 테스트. Wazuh는 스텁이다(실제 차단·해제 실증은 Scenario 01B에서 실제 에이전트로 한다).
스텁이 확인해 주는 것은 실행기의 논리다: 승인 전 미실행, 해시 무결성, 독립 관측이 없으면 실패, 중복 실행 잠금."""
import json

import pytest

from soc import config, db, incidents, soar
from soc.normalize import INSERT_SQL, normalize

IP = "203.0.113.7"


class StubWazuh:
    agents = [{"id": "000", "name": "soc", "status": "active", "ip": "127.0.0.1"},
              {"id": "001", "name": "web-01", "status": "active", "ip": "192.168.111.161"},
              {"id": "002", "name": "win-01", "status": "active", "ip": "192.168.111.162", "os": {"platform": "windows"}}]

    def __init__(self, ev, observe=True):
        self.ev, self.observe, self.calls = ev, observe, []

    def agent(self, agent_id):
        return next((a for a in self.agents if a["id"] == agent_id), None)

    def active_response(self, agent_id, command, arguments=None, alert=None):
        self.calls.append((agent_id, command, alert))
        if self.observe:  # 에이전트의 active-responses.log가 경보로 돌아온 상황(적용 651, 만료 652, Windows netsh는 둘 다 657)
            for n, (rule, cmd) in enumerate((("651", "add"), ("652", "delete"))):
                rule = "657" if command.startswith("netsh") else rule
                line = json.dumps({"timestamp": "2099-01-01T00:00:0%d.000+0000" % n, "id": f"ar.{rule}.{cmd}.{len(self.calls)}",
                                   "agent": {"id": agent_id, "name": "web-01"}, "rule": {"id": rule, "level": 3,
                                   "description": "Host Blocked/Unblocked by firewall-drop Active Response"},
                                   "data": {"command": cmd, "parameters": {
                                       "alert": {"data": {"srcip": alert["data"]["srcip"]}},
                                       "program": "active-response/bin/" + ("netsh.exe" if rule == "657" else "firewall-drop")}},
                                   "full_log": f"active-response/bin/firewall-drop {alert['data']['srcip']}"},
                                  separators=(",", ":"))  # Wazuh의 JSON 출력처럼 공백 없이
                self.ev.execute(INSERT_SQL, normalize(line, "alert", 1, n, db.now_ms()))
        return {"affected_items": [agent_id]}


class NoPool:
    def submit(self, *a, **k):
        pass


@pytest.fixture
def env(tmp_path, monkeypatch):
    ev = db.init_events(str(tmp_path / "events.db"))
    c = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    cfg = config.load(str(tmp_path / "none.yaml"))
    cfg = {**cfg, "data_dir": str(tmp_path)}
    w = StubWazuh(ev)
    monkeypatch.setattr(soar, "_pool", NoPool())
    monkeypatch.setattr(soar, "_state", {"cfg": cfg, "wazuh": w})
    iid = incidents.create(c, "반복 인증 실패 — " + IP, "correlation", "correlation", "automation")
    return c, cfg, w, iid


def run_row(c, rid):
    return c.execute("SELECT * FROM playbook_runs WHERE id=?", (rid,)).fetchone()


def steps(c, rid):
    return {s["step_id"]: s["status"] for s in c.execute("SELECT * FROM run_steps WHERE run_id=? ORDER BY idx", (rid,))}


def nosleep(_):
    pass


def test_block_playbook_full_path(env):
    c, cfg, w, iid = env
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "waiting_approval" and not w.calls  # 승인 전에는 엔진을 건드리지 않는다
    with pytest.raises(soar.ActionError):
        soar.approve(c, rid, "admin", "0" * 64)                              # 다른 내용을 본 승인은 거부
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"], reason="lab")
    soar.execute(c, cfg, rid, sleep=nosleep)
    r = run_row(c, rid)
    assert r["status"] == "succeeded" and r["approved_by"] == "admin", (r["error"], steps(c, rid))
    assert set(steps(c, rid).values()) == {"succeeded"}
    assert w.calls == [("001", "firewall-drop180", {"data": {"srcip": IP}, "rule": {"id": "100900", "description": f"HNSOC SOAR run {rid}"}})]
    assert c.execute("SELECT status FROM incidents WHERE id=?", (iid,)).fetchone()[0] == "contained"
    notes = [e["note"] for e in c.execute("SELECT note FROM evidence WHERE incident_id=?", (iid,))]
    assert "차단 명령을 받은 기록 관측" in notes and "차단 해제 명령을 받은 기록 관측" in notes  # 관측 경보가 증거로 남는다
    said = " ".join(s[0] or "" for s in c.execute("SELECT verification FROM run_steps WHERE run_id=?", (rid,)))
    assert "방화벽 규칙과 접속" in said and "차단 적용" not in said      # 651은 명령을 받은 기록이지 막힌 증거가 아니다
    from soc import i18n
    for text in [s[0] for s in c.execute("SELECT verification FROM run_steps WHERE run_id=? AND action LIKE 'wazuh.%'", (rid,))]:
        assert "firewall rule" in i18n.to_en(text) or "connection works" in i18n.to_en(text), text      # 영어 화면에도 같은 말이 나온다


def test_api_success_without_observation_is_failure(env, monkeypatch):
    c, cfg, w, iid = env
    w.observe = False
    monkeypatch.setitem(soar.ACTIONS["wazuh.ar.firewall_drop"], "verify_timeout", 0)
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    soar.execute(c, cfg, rid, sleep=nosleep)
    r = run_row(c, rid)
    assert len(w.calls) == 1 and r["status"] == "failed" and "검증 실패" in r["error"]
    assert steps(c, rid)["block"] == "failed" and steps(c, rid)["contained"] == "skipped"
    assert c.execute("SELECT status FROM incidents WHERE id=?", (iid,)).fetchone()[0] != "contained"


def test_tampering_after_approval_is_refused(env):
    c, cfg, w, iid = env
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    c.execute("UPDATE playbook_runs SET params=? WHERE id=?", (json.dumps({"agent_id": "001", "src_ip": "198.51.100.1"}), rid))
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "failed" and "무결성" in run_row(c, rid)["error"] and not w.calls


def test_protected_targets_and_duplicate_lock(env):
    c, cfg, w, iid = env
    for target in ({"agent_id": "000", "src_ip": IP}, {"agent_id": "001", "src_ip": "127.0.0.1"},
                   {"agent_id": "001", "src_ip": "192.168.111.161"}, {"agent_id": "001", "src_ip": "not-an-ip"}):
        with pytest.raises(soar.ActionError):
            soar.request_run(c, cfg, "pb-block-ip", iid, target, "analyst1")
    soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    with pytest.raises(soar.ActionError, match="이미 진행 중"):
        soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst2")


@pytest.mark.parametrize("target", [
    {"agent_id": "0", "src_ip": IP}, {"agent_id": "00", "src_ip": IP}, {"agent_id": "0000", "src_ip": IP},   # Manager(000)의 다른 표기
    {"agent_id": "all", "src_ip": IP}, {"agent_id": "001,000", "src_ip": IP}, {"agent_id": " 001", "src_ip": IP},
    {"agent_id": "999", "src_ip": IP}, {"agent_id": 1, "src_ip": IP},   # 등록되지 않은 에이전트, 글자가 아닌 값
    {"src_ip": IP}, {"agent_id": "001"},               # 대상 누락
    {"agent_id": "001", "src_ip": "::ffff:127.0.0.1"}, {"agent_id": "001", "src_ip": "::ffff:192.168.111.161"},  # 보호 주소의 IPv6 표기
    {"agent_id": "001", "src_ip": "::ffff:c0a8:6fa1"}, {"agent_id": "001", "src_ip": "203.0.113.0/24"},
])
def test_block_request_refuses_disguised_and_unknown_targets(env, target):
    """실데이터(STEP 05): 이 값들이 요청 검사를 지나 승인 대기까지 갔다. 보호 대상 검사는 표기를 바꿔도 같아야 한다."""
    c, cfg, w, iid = env
    with pytest.raises(soar.ActionError):
        soar.request_run(c, cfg, "pb-block-ip", iid, target, "analyst1")
    assert c.execute("SELECT count(*) FROM playbook_runs").fetchone()[0] == 0


def test_restart_marks_running_as_interrupted_not_rerun(env):
    c, cfg, w, iid = env
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, "analyst1")
    c.execute("UPDATE playbook_runs SET status='verifying' WHERE id=?", (rid,))
    assert soar.mark_interrupted(c) == 1 and run_row(c, rid)["status"] == "interrupted"
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "interrupted" and not w.calls


def test_playbook_validation_rejects_unsafe_definitions():
    ok = {"id": "pb-x1", "steps": [{"id": "a", "type": "approval"}, {"id": "b", "action": "wazuh.ar.firewall_drop"}]}
    assert soar.validate(ok) == []
    assert soar.validate({"id": "pb-x2", "steps": [{"id": "b", "action": "wazuh.ar.firewall_drop"}]})      # 승인 없는 차단
    assert soar.validate({"id": "pb-x3", "steps": [{"id": "b", "action": "shell.exec", "params": {"cmd": "id"}}]})  # 미등록 Action
    assert soar.validate({"id": "pb-x4", "steps": [{"id": "b", "action": "notify.note", "params": {"message": "m", "extra": 1}}]})


def test_block_verification_needs_the_exact_ip(env):
    """10.0.0.10의 차단 관측이 10.0.0.1 요청의 검증 근거가 되면 안 된다."""
    c, cfg, w, iid = env
    w.active_response("001", "firewall-drop180", alert={"data": {"srcip": "198.51.100.10"}})
    ctx = {"db": c}
    hit = soar._ar_alert(ctx, {"agent_id": "001", "src_ip": "198.51.100.10"}, {"requested_at": 0}, "add")
    miss = soar._ar_alert(ctx, {"agent_id": "001", "src_ip": "198.51.100.1"}, {"requested_at": 0}, "add")
    assert hit and miss is None


def test_malformed_playbook_file_does_not_break_the_list(env, tmp_path):
    c, cfg, w, iid = env
    d = tmp_path / "playbooks"
    d.mkdir()
    (d / "empty.yaml").write_text("")
    (d / "list.yaml").write_text("- a\n- b\n")
    (d / "noid.yaml").write_text("steps: []\n")
    (d / "badtrigger.yaml").write_text("id: pb-bad\ntrigger: manual\nsteps: [{id: n, action: notify.note, params: {message: m}}]\n")
    pbs = soar.load_playbooks(cfg)
    assert "pb-block-ip" in pbs and not pbs["pb-block-ip"]["_errors"]
    for name in ("empty.yaml", "list.yaml", "noid.yaml"):
        assert pbs[name]["_errors"]
    assert pbs["pb-bad"]["_errors"]
    with pytest.raises(soar.ActionError):
        soar.request_run(c, cfg, "pb-bad", iid, {}, "analyst1")


def test_windows_agent_uses_netsh_and_is_verified_by_rule_657(env):
    c, cfg, w, iid = env
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "002", "src_ip": IP}, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"], reason="lab")
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert [call[1] for call in w.calls] == ["netsh180"]
    assert run_row(c, rid)["status"] == "succeeded" and steps(c, rid)["await-unblock"] == "succeeded"


def test_verification_accepts_only_the_requested_program(env):
    """netsh의 657 경보가 firewall-drop 요청의 근거가 되면 안 되고, 방화벽이 꺼졌다는 경고가 있으면 netsh는 실패다."""
    c, cfg, w, iid = env
    w.active_response("002", "netsh180", alert={"data": {"srcip": IP}})
    ctx, p = {"db": c}, {"agent_id": "002", "src_ip": IP}
    assert soar._ar_alert(ctx, p, {"requested_at": 0, "program": "netsh"}, "add")
    assert soar._ar_alert(ctx, p, {"requested_at": 0, "program": "firewall-drop"}, "add") is None
    assert soar._ar_alert(ctx, p, {"requested_at": 0}, "delete") is None      # program이 없던 옛 기록은 firewall-drop
    assert not soar._netsh_no_effect(ctx, p, {"requested_at": 0, "program": "netsh"})
    line = json.dumps({"timestamp": "2099-01-01T00:00:00.000+0000", "agent": {"id": "002"},
                       "full_log": 'netsh.exe: {"message":"Active response may not have an effect"}'})
    w.ev.execute(INSERT_SQL, normalize(line, "event", 1, 99, db.now_ms()))
    assert soar._netsh_no_effect(ctx, p, {"requested_at": 0, "program": "netsh"})
    assert soar._fw_verify(ctx, p, {"requested_at": 0, "program": "netsh"}) == (False, soar.NO_EFFECT)


def test_wazuh_partial_response_is_error_with_data():
    """Wazuh API의 '일부만 성공'(error 2)은 오류로 남되 받은 항목을 들고 온다. 전부 실패(error 1)는 들고 오지 않는다."""
    from soc.wazuh import Wazuh, WazuhError
    data = {"affected_items": [{"id": 5501}], "failed_items": [{"id": [99999]}]}
    w = Wazuh.__new__(Wazuh)
    w._token = lambda kind: "t"
    for code, want in ((2, data), (1, None)):
        resp = type("R", (), {"status_code": 200, "json": lambda self, c=code: {"error": c, "message": "x", "data": data}})()
        w._client = lambda r=resp: type("C", (), {"request": lambda self, *a, **k: r})()
        with pytest.raises(WazuhError) as e:
            w.get("/rules")
        assert e.value.partial == want


# ---- v1.4.0: 같은 조치는 한 번, 풀기로 한 차단은 풀렸는지 끝까지 본다 ---------------------
T = {"agent_id": "001", "src_ip": IP}


def approved(c, cfg, iid, target=T):
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, target, "analyst1")
    soar.execute(c, cfg, rid, sleep=nosleep)
    soar.approve(c, rid, "admin", run_row(c, rid)["params_hash"])
    return rid


def observe(w, cmd, at, ip=IP, n=[0]):
    n[0] += 1
    rule = {"add": "651", "delete": "652"}[cmd]
    line = json.dumps({"timestamp": db_time(at), "id": f"obs.{n[0]}", "agent": {"id": "001", "name": "web-01"}, "rule": {"id": rule, "level": 3, "description": "x"},
                       "data": {"command": cmd, "parameters": {"alert": {"data": {"srcip": ip}}, "program": "active-response/bin/firewall-drop"}}}, separators=(",", ":"))
    w.ev.execute(INSERT_SQL, normalize(line, "alert", 9, n[0], at))


def db_time(ms):
    import datetime
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03d+0000" % (ms % 1000)


def said(c, iid):
    return [r[0] for r in c.execute("SELECT body FROM timeline WHERE incident_id=? ORDER BY id", (iid,))]


def test_two_incidents_do_not_block_the_same_address_twice(env, monkeypatch):
    """두 사건에서 같은 노드의 같은 주소를 거의 함께 차단했다. v1.3.1까지는 명령이 두 번 나가고, 둘째 실행이 첫째의 적용 경보를 자기 것으로 셌다."""
    c, cfg, w, iid = env
    w.observe = False
    monkeypatch.setitem(soar.ACTIONS["wazuh.ar.firewall_drop"], "verify_timeout", 0)
    other = incidents.create(c, "다른 사건", "manual", "analyst1", "human")
    a, b = approved(c, cfg, iid), approved(c, cfg, other)
    soar.execute(c, cfg, a, sleep=nosleep)
    observe(w, "add", db.now_ms())
    soar.execute(c, cfg, b, sleep=nosleep)
    assert len(w.calls) == 1
    assert run_row(c, b)["status"] == "failed" and f"#{a}" in run_row(c, b)["error"] and "이미" in run_row(c, b)["error"]
    assert steps(c, b)["contained"] == "skipped"
    # 다른 주소나 다른 노드는 막지 않는다
    d = approved(c, cfg, other, {"agent_id": "001", "src_ip": "203.0.113.8"})
    soar.execute(c, cfg, d, sleep=nosleep)
    assert len(w.calls) == 2


def test_block_again_after_the_first_was_released(env, monkeypatch):
    """풀린 것이 확인되면 다시 차단할 수 있다. 앞 차단의 해제 경보를 새 차단의 해제로 세지 않는다."""
    c, cfg, w, iid = env
    w.observe = False
    monkeypatch.setitem(soar.ACTIONS["wazuh.ar.firewall_drop"], "verify_timeout", 0)
    monkeypatch.setitem(soar.ACTIONS["wazuh.ar.await_unblock"], "verify_timeout", 0)
    a = approved(c, cfg, iid)
    soar.execute(c, cfg, a, sleep=nosleep)
    now = db.now_ms()      # 첫 차단은 181초 전에 보냈고 방금 풀렸다
    c.execute("UPDATE run_steps SET response=json_set(response,'$.requested_at',?) WHERE run_id=? AND step_id='block'", (now - 181_000, a))
    observe(w, "add", now - 180_000), observe(w, "delete", now - 1)
    b = approved(c, cfg, iid)
    real = w.active_response

    def answer(*x, **k):
        observe(w, "add", db.now_ms() + 5)
        return real(*x, **k)
    w.active_response = answer
    soar.execute(c, cfg, b, sleep=nosleep)
    assert len(w.calls) == 2 and steps(c, b)["block"] == "succeeded"
    assert steps(c, b)["await-unblock"] == "failed", "앞 차단의 해제를 이번 차단의 해제로 셌다"


@pytest.mark.parametrize("end", ["중지", "재시작", "결과를 모름"])
@pytest.mark.parametrize("released", [True, False])
def test_someone_always_reports_how_the_block_ended(env, monkeypatch, end, released):
    """차단을 보낸 뒤 실행이 끝나 버렸다. v1.3.1까지는 그 뒤로 아무도 풀렸는지 보지 않았다."""
    from soc.wazuh import WazuhError
    c, cfg, w, iid = env
    w.observe = False
    rid = approved(c, cfg, iid)
    t0 = db.now_ms()
    if end == "중지":
        def stop(_):
            c.execute("UPDATE playbook_runs SET cancel_requested=1 WHERE id=?", (rid,))
        soar.execute(c, cfg, rid, sleep=stop)
    elif end == "재시작":
        def dies(*a, **k):
            raise KeyboardInterrupt
        w.active_response = dies
        with pytest.raises(KeyboardInterrupt):
            soar.execute(c, cfg, rid, sleep=nosleep)
        soar.mark_interrupted(c)
    else:
        def late(*a, **k):
            e = WazuhError("답이 없음")
            e.unknown = True
            raise e
        w.active_response = late
        soar.execute(c, cfg, rid, sleep=nosleep)
    status = run_row(c, rid)["status"]
    assert status in ("cancelled", "interrupted", "failed")
    observe(w, "add", t0 + 1000)
    soar.watch_unblocks(c, t0 + 60_000)
    assert not any("해제" in s for s in said(c, iid)[-1:])                   # 아직 풀릴 때가 아니다
    if released:
        observe(w, "delete", t0 + 181_000)
    for _ in range(3):                                                      # 여러 번 봐도 한 번만 말한다
        soar.watch_unblocks(c, t0 + 3600_000)
    got = [s for s in said(c, iid) if ("해제를 확인" in s or "해제 기록을 확인" in s)]
    assert len(got) == 1 and ("확인하지 못했습니다" in got[0]) != released, got
    assert run_row(c, rid)["status"] == status                              # 지난 결과를 성공으로 고쳐 쓰지 않는다
    assert soar.unreleased(c, t0 + 3600_000) == ([] if released else [rid])
    if not released:                                                        # 늦게라도 해제 경보가 오면 다시 알린다
        observe(w, "delete", t0 + 181_000)
        soar.watch_unblocks(c, t0 + 3700_000)
        assert "해제 기록을 확인했습니다" in said(c, iid)[-1] and soar.unreleased(c, t0 + 3700_000) == []


def test_a_refused_request_is_not_an_open_block(env):
    """Manager가 받아들이지 않은(4xx) 요청은 차단이 아니다. 풀리기를 기다리지도, 다음 차단을 막지도 않는다."""
    from soc.wazuh import WazuhError
    c, cfg, w, iid = env
    real = w.active_response

    def no(*a, **k):
        raise WazuhError("HTTP 403")
    w.active_response = no
    rid = approved(c, cfg, iid)
    soar.execute(c, cfg, rid, sleep=nosleep)
    assert run_row(c, rid)["status"] == "failed" and soar.unreleased(c, db.now_ms() + 3600_000) == []
    w.active_response = real
    again = approved(c, cfg, iid)
    soar.execute(c, cfg, again, sleep=nosleep)
    assert run_row(c, again)["status"] == "succeeded"


def test_request_is_all_or_nothing(env, monkeypatch):
    """요청을 적다가 DB가 막히면 단계 없는 실행이 '대기'로 남아 같은 대상을 영영 잠갔다."""
    import sqlite3
    c, cfg, w, iid = env

    def boom(*a, **k):
        raise sqlite3.OperationalError("database is locked")
    with monkeypatch.context() as m:
        m.setattr(soar.incidents, "tl", boom)
        with pytest.raises(sqlite3.OperationalError):
            soar.request_run(c, cfg, "pb-block-ip", iid, T, "analyst1")
    assert c.execute("SELECT (SELECT count(*) FROM playbook_runs)+(SELECT count(*) FROM run_steps)").fetchone()[0] == 0
    soar.request_run(c, cfg, "pb-block-ip", iid, T, "analyst1")


def test_a_run_nobody_is_working_on_is_closed(env):
    """실행기가 DB 잠김으로 끝맺지 못하고 죽으면 '실행 중'이 재시작 때까지 남았다."""
    c, cfg, w, iid = env
    rid = approved(c, cfg, iid)
    soar._live.clear()
    c.execute("UPDATE run_steps SET status='running' WHERE run_id=? AND step_id='block'", (rid,))
    waiting = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": "203.0.113.9"}, "analyst1")
    soar.execute(c, cfg, waiting, sleep=nosleep)
    soar.close_orphans(c)
    assert run_row(c, rid)["status"] == "interrupted" and run_row(c, waiting)["status"] == "waiting_approval"
    assert not w.calls
