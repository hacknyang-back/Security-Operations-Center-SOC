"""Ingestor 단위 테스트 — Fixture는 코드 검증용이며 실연동 증거가 아니다."""
import gzip
import json
import os
import shutil

import pytest

from soc import db
from soc.ingest import Tail, retention

ICFG = {"batch_lines": 3, "max_read_bytes": 1 << 20}


def alert(i, ts="2026-12-10T15:07:08.123+0900", **extra):
    d = {"timestamp": ts, "id": f"1765346828.{i}", "rule": {"id": "5710", "level": 5, "description": "sshd: invalid user",
         "groups": ["syslog", "sshd", "authentication_failed"]}, "agent": {"id": "000", "name": "soc"},
         "data": {"srcip": "10.0.0.9", "srcuser": "bob"}, "full_log": f"Failed password for invalid user bob from 10.0.0.9 port {i} ssh2",
         "location": "/var/log/auth.log", "decoder": {"name": "sshd"}}
    d.update(extra)
    return json.dumps(d) + "\n"


@pytest.fixture
def env(tmp_path):
    d = tmp_path / "alerts"
    d.mkdir()
    c = db.init_events(str(tmp_path / "events.db"))
    path = str(d / "alerts.json")
    return c, path, tmp_path


def count(c):
    return c.execute("SELECT count(*) FROM events").fetchone()[0]


def test_basic_partial_and_restart(env):
    c, path, _ = env
    with open(path, "w") as f:
        f.write(alert(1) + alert(2) + alert(3)[:20])  # 마지막 줄은 부분 기록
    t = Tail(c, path, "alert", ICFG)
    while t.poll():
        pass
    assert count(c) == 2
    with open(path, "a") as f:
        f.write(alert(3)[20:] + alert(4))
    t2 = Tail(c, path, "alert", ICFG)  # 재시작(체크포인트에서 재개)
    while t2.poll():
        pass
    assert count(c) == 4
    r = c.execute("SELECT * FROM events ORDER BY id").fetchone()
    assert (r["src_ip"], r["user"], r["rule_id"], r["agent_id"], r["kind"]) == ("10.0.0.9", "bob", "5710", "000", "alert")
    assert r["ts"] == 1796882828123 and json.loads(r["raw"])["id"] == "1765346828.1"
    assert c.execute("SELECT count(*) FROM events_fts WHERE events_fts MATCH '\"invalid user\"'").fetchone()[0] == 4


def test_reingest_same_file_no_duplicates(env):
    c, path, _ = env
    with open(path, "w") as f:
        f.write("".join(alert(i) for i in range(10)))
    t = Tail(c, path, "alert", ICFG)
    while t.poll():
        pass
    c.execute("DELETE FROM checkpoints")  # 체크포인트 유실 → 같은 파일 재반입
    t = Tail(c, path, "event", ICFG)       # archives 방식 uid도 확인
    while t.poll():
        pass
    n = count(c)
    c.execute("DELETE FROM checkpoints")
    t = Tail(c, path, "event", ICFG)
    while t.poll():
        pass
    assert n == 20 and count(c) == 20


def test_corrupt_line_recorded_and_continues(env):
    c, path, _ = env
    with open(path, "w") as f:
        f.write(alert(1) + "{broken json\n" + '{"no":"timestamp"}\n' + alert(2))
    t = Tail(c, path, "alert", ICFG)
    while t.poll():
        pass
    assert count(c) == 2
    errs = c.execute("SELECT line FROM ingest_errors ORDER BY id").fetchall()
    assert [e["line"] for e in errs] == ["{broken json", '{"no":"timestamp"}']
    assert c.execute("SELECT errors,total FROM ingest_status").fetchone()[:] == (2, 2)


def test_rotation_while_running(env):
    c, path, tmp = env
    with open(path, "w") as f:
        f.write(alert(1))
    t = Tail(c, path, "alert", ICFG)
    while t.poll():
        pass
    with open(path, "a") as f:
        f.write(alert(2))  # 회전 직전에 기록된 줄
    os.rename(path, str(tmp / "alerts" / "old.json"))
    with open(path, "w") as f:
        f.write(alert(3) + alert(4))
    for _ in range(6):
        t.poll()
    assert count(c) == 4


def test_rotation_with_unterminated_last_line(env):
    """이전 파일이 개행 없는 줄로 끝난 채 회전돼도 그 줄을 반입하고 새 파일로 넘어간다(멈추지 않는다)."""
    c, path, tmp = env
    with open(path, "w") as f:
        f.write(alert(1) + alert(2).rstrip("\n"))
    t = Tail(c, path, "alert", ICFG)
    for _ in range(3):
        t.poll()
    assert count(c) == 1                      # 개행 전의 줄은 아직 쓰는 중일 수 있으므로 기다린다
    os.rename(path, str(tmp / "alerts" / "old.json"))
    with open(path, "w") as f:
        f.write(alert(3))
    for _ in range(6):
        t.poll()
    assert count(c) == 3


@pytest.mark.parametrize("gz", [False, True])
def test_rotation_while_down(env, gz):
    c, path, tmp = env
    with open(path, "w") as f:
        f.write(alert(1) + alert(2))
    t = Tail(c, path, "alert", ICFG)
    while t.poll():
        pass
    del t
    with open(path, "a") as f:
        f.write("".join(alert(i) for i in range(3, 12)))  # 중단 중 기록 + 회전(+압축)
    rot = tmp / "alerts" / "2026" / "Dec"
    rot.mkdir(parents=True)
    dst = str(rot / "ossec-alerts-10.json")
    os.rename(path, dst)
    if gz:
        with open(dst, "rb") as s, gzip.open(dst + ".gz", "wb") as g:
            shutil.copyfileobj(s, g)
        os.remove(dst)
    with open(path, "w") as f:
        f.write(alert(12))
    t = Tail(c, path, "alert", {"batch_lines": 3, "max_read_bytes": 300})  # 청크 경계에 줄이 걸리게
    for _ in range(30):  # 회전된 파일도 주기마다 max_read_bytes만큼만 읽는다
        t.poll()
    assert count(c) == 12
    assert c.execute("SELECT count(*) FROM ingest_errors").fetchone()[0] == 0


def test_retention_keeps_fts_in_sync(env):
    c, path, tmp = env
    with open(path, "w") as f:
        f.write(alert(1, ts="2020-01-01T00:00:00.000+0000") + alert(2, ts=__import__("time").strftime("%Y-%m-%dT%H:%M:%S.000+0000", __import__("time").gmtime())))
    t = Tail(c, path, "alert", ICFG)
    while t.poll():
        pass
    assert retention(c, str(tmp / "nope.db"), {"retention": {"event_days": 7, "alert_days": 30}}) == 1
    assert count(c) == 1
    assert c.execute("SELECT count(*) FROM events_fts WHERE events_fts MATCH 'invalid'").fetchone()[0] == 1
    c.execute("INSERT INTO events_fts(events_fts) VALUES('integrity-check')")


def test_ingest_delay_query_uses_an_index(tmp_path):
    """대시보드·상태 폴링마다 도는 질의다. 인덱스가 없으면 events 전체를 훑는다(실측: 22만 건에서 측정 주기가 밀림)."""
    from soc import db
    c = db.init_events(str(tmp_path / "events.db"), "unicode61")
    plan = " ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN SELECT ingested_at-ts d FROM events WHERE ingested_at>=? ORDER BY d", (0,)))
    assert "ev_ingested" in plan and "SCAN events" not in plan.replace("USING", "")


def test_measure_cpu_pcts():
    """측정기의 군별 CPU %: 두 표본에 모두 있는 pid의 틱 차이만 센다(새로 뜬·사라진 프로세스는 제외)."""
    import importlib.machinery
    import importlib.util
    import pathlib
    path = str(pathlib.Path(__file__).parent.parent / "scripts" / "measure")
    spec = importlib.util.spec_from_loader("measure", importlib.machinery.SourceFileLoader("measure", path))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    prev = {"1": ("wazuh", 100), "2": ("hnsoc_web", 50), "9": ("wazuh", 999)}
    cur = {"1": ("wazuh", 100 + m.TICK), "2": ("hnsoc_web", 50 + m.TICK // 2), "3": ("wazuh", 5000)}
    out = m.cpu_pcts(prev, cur, 2.0)
    assert out["wazuh"] == 50.0 and out["hnsoc_web"] == 25.0 and out["hnsoc_ingest"] == 0.0


def test_syslog_device_is_named_as_the_asset_and_windows_sentences():
    """STEP 03 실데이터에서 가져온 모양: Manager가 Syslog로 받은 줄은 보낸 주소가 자산 이름이 되고 agent_id는 000 그대로다.
    헤더의 호스트 이름(여기서는 등록된 에이전트와 같은 db-02)은 자산 이름으로 쓰지 않는다."""
    from soc import humanize
    from soc.normalize import INSERT_SQL, normalize
    cols = INSERT_SQL.split("(", 1)[1].split(")", 1)[0].split(",")
    base = {"timestamp": "2026-12-14T09:56:19.000+0900", "rule": {"id": "5710", "level": 5, "description": "sshd: x"},
            "data": {"srcip": "203.0.113.77", "srcuser": "admin1"}, "predecoder": {"hostname": "db-02", "program_name": "sshd"}}
    dev = dict(zip(cols, normalize(json.dumps({**base, "agent": {"id": "000", "name": "dev-linux-01"}, "location": "192.168.111.30"}), "alert", 1, 0, 0)))
    assert (dev["agent_id"], dev["agent_name"], dev["agent_ip"]) == ("000", "192.168.111.30", "192.168.111.30")
    assert humanize.say(dev) == "203.0.113.77에서 192.168.111.30에 없는 계정(admin1)으로 SSH 로그인을 시도했습니다"
    own = dict(zip(cols, normalize(json.dumps({**base, "agent": {"id": "000", "name": "dev-linux-01"}, "location": "journald"}), "alert", 1, 1, 0)))
    agent = dict(zip(cols, normalize(json.dumps({**base, "agent": {"id": "001", "name": "web", "ip": "10.0.0.5"}, "location": "10.0.0.9"}), "alert", 1, 2, 0)))
    assert own["agent_name"] == "dev-linux-01" and agent["agent_name"] == "web" and agent["agent_ip"] == "10.0.0.5"
    grp = {"rule_id": "60154", "rule_desc": "Administrators Group Changed", "agent_name": "PC1"}
    assert humanize.say({**grp, "message": "구성원을 보안된 로컬 그룹에 추가했습니다.\n\n주체:"}) == "PC1의 Administrators 그룹에 구성원이 추가됐습니다"
    assert humanize.say({**grp, "message": "A member was removed from a security-enabled local group."}) == "PC1의 Administrators 그룹에서 구성원이 제거됐습니다"
    assert humanize.say({**grp, "message": "Un membre..."}) == humanize.say({**grp, "message": "x 추가"}, group=True) == "PC1의 Administrators 그룹의 구성원이 바뀌었습니다"
    ar = {"rule_id": "657", "rule_desc": "Active response: active-response/bin/netsh.exe - add", "agent_name": "PC1", "src_ip": "10.0.0.9"}
    assert humanize.say(ar) == "PC1의 에이전트가 출발지 10.0.0.9 차단 명령을 받았습니다 (Active Response)"


def test_windows_evidence_yields_entities_from_the_shared_mapping(tmp_path):
    """Windows 4625 증거에서도 출발지 IP·사용자·메시지가 나와야 한다(STEP 03: 증거 상세와 엔터티가 비어 있었다)."""
    from soc import incidents
    from soc.normalize import INSERT_SQL, fields, normalize
    raw = {"timestamp": "2026-12-14T10:06:25.000+0900", "id": "1.2", "agent": {"id": "002", "name": "PC1"},
           "rule": {"id": "60122", "level": 5, "description": "Logon Failure", "groups": ["authentication_failed"]},
           "data": {"win": {"system": {"eventID": "4625", "message": "계정을 로그온하지 못했습니다."},
                            "eventdata": {"targetUserName": "nouser", "ipAddress": "192.168.111.156"}}}, "location": "EventChannel"}
    f = fields(raw)
    assert (f["src_ip"], f["user"], f["message"]) == ("192.168.111.156", "nouser", "계정을 로그온하지 못했습니다.")
    ev = db.init_events(str(tmp_path / "events.db"))
    ev.execute(INSERT_SQL, normalize(json.dumps(raw), "alert", 1, 0, 0))
    ev.commit()
    c = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    iid = incidents.create(c, "t", "manual", "tester", "user")
    incidents.add_evidence(c, iid, ["a:1.2"], "tester", "user")
    ents = {(t, v) for t, v, _ in incidents.entities(c, iid)}
    assert {("ip", "192.168.111.156"), ("user", "nouser"), ("host", "PC1")} <= ents


def test_failed_su_gets_its_target_account():
    """실데이터: su 실패 줄은 Wazuh가 필드를 주지 않는다. 대상 계정을 본문에서 얻어야 '실패 뒤 성공'이 같은 계정으로 묶인다."""
    from soc.normalize import fields
    f = fields({"agent": {"id": "000", "name": "soc"}, "decoder": {"name": "su"},
                "full_log": "Dec 14 02:06:48 dev-linux-01 su[152484]: FAILED SU (to root) guru on pts/2"})
    assert f["user"] == "root"
    assert fields({"full_log": "sshd[1]: Failed password for bob from 10.0.0.9"})["user"] is None
    # su가 쓴 줄이 아니면(다른 프로그램의 본문에 같은 글자) 계정으로 삼지 않는다
    assert fields({"decoder": {"name": "web-accesslog"}, "full_log": "nginx: GET /?q=FAILED SU (to root) x on pts/1"})["user"] is None
    assert fields({"decoder": {"name": "su"}, "full_log": "Dec 14 02:06:48 h app[1]: FAILED SU (to root) x on pts/1"})["user"] is None
