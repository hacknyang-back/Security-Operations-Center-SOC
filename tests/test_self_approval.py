"""요청한 사람과 승인한 사람은 달라야 한다. 다만 승인자가 한 명뿐인 설치에서는 지금까지처럼 쓸 수 있어야 한다."""
import json
import os
import subprocess
import sys

import pytest

from soc import auth, soar
from .test_soar import IP, env, run_row  # noqa: F401 (env는 fixture)

PW = "Correct-horse-9!"


def user(c, name, role="analyst", responder=1, disabled=0, must_change=0):
    c.execute("INSERT INTO users(username,pw_hash,role,responder,disabled,must_change,created) VALUES (?,'x',?,?,?,?,0)", (name, role, responder, disabled, must_change))


def waiting(c, cfg, iid, who, actor_type="human"):
    rid = soar.request_run(c, cfg, "pb-block-ip", iid, {"agent_id": "001", "src_ip": IP}, who, actor_type)
    soar.execute(c, cfg, rid, sleep=lambda s: None)
    assert run_row(c, rid)["status"] == "waiting_approval"
    return rid, run_row(c, rid)["params_hash"]


def approved(c, rid):
    return json.loads(c.execute("SELECT response FROM run_steps WHERE run_id=? AND action='approval'", (rid,)).fetchone()[0])


def test_requester_cannot_approve_when_someone_else_can(env):
    c, cfg, w, iid = env
    user(c, "admin", "admin"); user(c, "kim")
    rid, h = waiting(c, cfg, iid, "kim")
    with pytest.raises(soar.ActionError, match="본인이 승인할 수 없습니다"):
        soar.approve(c, rid, "kim", h)
    assert run_row(c, rid)["status"] == "waiting_approval" and run_row(c, rid)["approved_by"] is None and not w.calls
    assert not c.execute("SELECT 1 FROM audit WHERE action='soar.approve'").fetchone()
    soar.approve(c, rid, "admin", h)                                        # 다른 사람은 된다
    assert run_row(c, rid)["approved_by"] == "admin" and "self" not in approved(c, rid)


def test_only_approver_may_approve_and_it_is_written_down(env):
    c, cfg, w, iid = env
    user(c, "admin", "admin"); user(c, "lee", responder=0); user(c, "gone", disabled=1); user(c, "v", "viewer"); user(c, "new", must_change=1)      # 승인할 수 없는 사람들은 세지 않는다
    rid, h = waiting(c, cfg, iid, "admin")
    soar.approve(c, rid, "admin", h)
    assert approved(c, rid)["self"] == "only"
    assert json.loads(c.execute("SELECT detail FROM audit WHERE action='soar.approve'").fetchone()[0])["self"] == "only"
    assert any("요청자 본인" in str(tuple(r)) for r in c.execute("SELECT * FROM timeline"))
    soar.execute(c, cfg, rid, sleep=lambda s: None)
    assert run_row(c, rid)["status"] == "succeeded" and len(w.calls) == 1


def test_rejecting_and_cancelling_your_own_request_is_fine(env):
    c, cfg, w, iid = env
    user(c, "admin", "admin"); user(c, "kim")
    rid, h = waiting(c, cfg, iid, "kim")
    soar.approve(c, rid, "kim", h, approve_it=False, reason="mistake")
    rid, h = waiting(c, cfg, iid, "kim")
    soar.cancel(c, rid, "kim")
    assert [r[0] for r in c.execute("SELECT status FROM playbook_runs ORDER BY id")] == ["cancelled"] * 2 and not w.calls


def test_admin_setting_is_the_way_out_in_an_emergency(env):
    c, cfg, w, iid = env
    user(c, "admin", "admin"); user(c, "kim")
    auth.set_setting(c, "self_approval", True)
    rid, h = waiting(c, cfg, iid, "kim")
    soar.approve(c, rid, "kim", h)
    assert approved(c, rid)["self"] == "setting"
    for odd in ("yes", 1, {"a": 1}, None, False):                            # 손댄 값은 허용으로 읽지 않는다
        auth.set_setting(c, "self_approval", odd)
        assert auth.self_approval(c, "kim") is None


def test_automation_with_the_same_name_is_not_a_person(env):
    c, cfg, w, iid = env
    user(c, "admin", "admin"); user(c, "automation")
    rid, h = waiting(c, cfg, iid, "automation", "automation")
    soar.approve(c, rid, "automation", h)
    assert "self" not in approved(c, rid)


def test_the_answer_is_taken_inside_the_transaction(env, monkeypatch):
    """승인을 확인하는 사이에 다른 승인자가 생겨도 옛 답으로 승인되지 않는다."""
    c, cfg, w, iid = env
    user(c, "kim")
    rid, h = waiting(c, cfg, iid, "kim")
    seen = []
    real = auth.self_approval
    monkeypatch.setattr(auth, "self_approval", lambda *a, **k: seen.append(c.in_transaction) or real(*a, **k))
    soar.approve(c, rid, "kim", h)
    assert seen == [True]


# ---- 화면 -----------------------------------------------------------------------
SITE = r'''
import json, os, re, sys
sys.path.insert(0, os.getcwd())
from fastapi.testclient import TestClient
from soc import auth, incidents, soar, web
from soc.webcore import get_db
PW = "Correct-horse-9!"
class NoPool:
    def submit(self, *a, **k): pass
out = {}
with TestClient(web.app, base_url="https://testserver") as _:
    c = get_db(); soar._pool = NoPool()
    auth.set_password(c, 1, PW)
    iid = incidents.create(c, "t", "manual", "admin")
    def client(u):
        x = TestClient(web.app, base_url="https://testserver", follow_redirects=False)
        assert x.post("/login", data={"username": u, "password": PW}).status_code == 303
        x.csrf = c.execute("SELECT csrf FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()[0]
        return x
    def post(x, url, **d): return x.post(url, data={"_csrf": x.csrf, **d})
    def ask(who):
        c.execute("INSERT INTO playbook_runs(playbook,incident_id,target,status,params,params_hash,definition,requested_by,actor_type,created) VALUES"
                  " ('p',?,?,'waiting_approval','{}',?,?,?,'human',0)", (iid, os.urandom(4).hex(), "", '{"steps":[]}', who))
        rid = c.execute("SELECT max(id) FROM playbook_runs").fetchone()[0]
        r = c.execute("SELECT * FROM playbook_runs WHERE id=?", (rid,)).fetchone()
        h = soar._hash({"steps": []}, {}, r["target"]); c.execute("UPDATE playbook_runs SET params_hash=? WHERE id=?", (h, rid))
        return rid, h
    sup = dict(name="n", rule_id="5710", reason="r")
    last = lambda: tuple(c.execute("SELECT created_by, approved_by FROM suppressions ORDER BY id DESC LIMIT 1").fetchone())
    admin = client("admin")
    rid, h = ask("admin"); page = admin.get(f"/runs/{rid}").text
    out["alone"] = [f"/runs/{rid}/approve" in page, "요청자 본인이 승인했다고" in page, post(admin, f"/runs/{rid}/approve", hash=h).status_code]
    post(admin, "/suppressions", **sup); out["alone_sup"] = last()
    auth.create_user(c, "kim", PW, "analyst", responder=1); kim = client("kim")
    rid, h = ask("kim"); page = kim.get(f"/runs/{rid}").text
    out["two"] = [f"/runs/{rid}/approve" in page, f"/runs/{rid}/reject" in page, "다른 사람의 승인을 기다리고" in page, post(kim, f"/runs/{rid}/approve", hash=h).status_code,
                  f"/runs/{rid}/approve" in admin.get(f"/runs/{rid}").text, post(admin, f"/runs/{rid}/approve", hash=h).status_code]
    post(kim, "/suppressions", **sup); out["two_sup"] = last(); sid = c.execute("SELECT max(id) FROM suppressions").fetchone()[0]
    out["sup_button"] = [f"/suppressions/{sid}/approve" in x.get("/suppressions").text for x in (kim, admin)]
    out["sup_op"] = [post(kim, f"/suppressions/{sid}/approve").status_code, last()[1], post(admin, f"/suppressions/{sid}/approve").status_code, last()[1]]
    out["setting"] = [post(kim, "/settings/approval", self_approval="1").status_code, post(admin, "/settings/approval", self_approval="1").status_code]
    rid, h = ask("kim"); out["allowed"] = post(kim, f"/runs/{rid}/approve", hash=h).status_code
    out["checked"] = 'name="self_approval" value="1" checked' in admin.get("/settings").text
    post(admin, "/settings/approval"); rid, h = ask("kim"); out["off_again"] = post(kim, f"/runs/{rid}/approve", hash=h).status_code
    post(kim, "/suppressions", **sup); sid = c.execute("SELECT max(id) FROM suppressions").fetchone()[0]
    c.execute("UPDATE users SET responder=0, role='viewer' WHERE username='admin'"); post(kim, f"/suppressions/{sid}/approve")      # 만든 뒤에 혼자 남았다
    out["late"] = [last()[1], json.loads(c.execute("SELECT detail FROM audit WHERE action='suppression.approve' ORDER BY id DESC LIMIT 1").fetchone()[0])]
    c.execute("UPDATE users SET responder=1, role='admin' WHERE username='admin'")
    out["refused"] = [r[0] for r in c.execute("SELECT target FROM audit WHERE detail LIKE '%another approver%'")]
    out["zero"] = [post(admin, "/settings/approval", self_approval="0").status_code, auth.setting(c, "self_approval")]
    out["audit"] = [json.loads(r[0]) for r in c.execute("SELECT detail FROM audit WHERE action='settings.self_approval' ORDER BY id")]
print("RESULT" + json.dumps(out))
'''


def test_screens_follow_the_rule(tmp_path):
    (tmp_path / "soc.yaml").write_text(f"data_dir: {tmp_path}\nwazuh: {{logs_dir: {tmp_path}/logs, api_url: 'https://127.0.0.1:1'}}\n")
    r = subprocess.run([sys.executable, "-W", "ignore", "-c", SITE], capture_output=True, text=True, timeout=60, env={**os.environ, "HNSOC_CONFIG": str(tmp_path / "soc.yaml")},
                       cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    assert "RESULT" in r.stdout, r.stderr[-2000:]
    o = json.loads(r.stdout.split("RESULT")[1])
    assert o["alone"] == [True, True, 303] and o["alone_sup"] == ["admin", "admin"]                 # 한 명뿐이면 예전과 같다
    assert o["two"] == [False, True, True, 400, True, 303]
    assert o["two_sup"] == ["kim", None] and o["sup_button"] == [False, True] and o["sup_op"] == [403, None, 303, "admin"]
    assert o["setting"] == [403, 303] and o["allowed"] == 303 and o["checked"] and o["off_again"] == 400
    assert o["late"] == ["kim", {"self": "only"}] and o["zero"] == [303, False]
    assert any(t.startswith("run:") for t in o["refused"]) and any(t.startswith("suppression:") for t in o["refused"])      # 막은 시도도 기록에 남는다
    assert o["audit"] == [{"allowed": True}, {"allowed": False}, {"allowed": False}]
