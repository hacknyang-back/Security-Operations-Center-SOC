"""화면에 보이는 것과 실제 근거가 같은가: 자산 구분, 묶음, MITRE 배치, 집계 표본, 상관 커서, 지표."""
import json

import pytest

from soc import auth, correlate, db, incidents, store
from soc.normalize import INSERT_SQL, fields, normalize


@pytest.fixture
def env(tmp_path):
    ev = db.init_events(str(tmp_path / "events.db"))
    c = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    correlate.run_once(c)
    n = [0]

    def add(rule="5710", level=5, groups=("authentication_failed",), ip="203.0.113.7", agent="001", name=None, kind="alert",
            ago=0, log="x", location="/var/log/auth.log", test=False, mitre=None, **data):
        n[0] += 1
        ts = db.now_ms() - ago
        stamp = __import__("datetime").datetime.fromtimestamp(ts / 1000, __import__("datetime").timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"
        r = {"id": rule, "level": level, "description": f"rule {rule}", "groups": list(groups)}
        if mitre:
            r["mitre"] = mitre
        line = json.dumps({"timestamp": stamp, "id": f"t.{n[0]}", "agent": {"id": agent, "name": name or f"node-{agent}"}, "rule": r,
                           "data": {"srcip": ip, **data} if ip else data, "location": location,
                           "full_log": ("HNSOC-LOADTEST " if test else "") + log})
        ev.execute(INSERT_SQL, normalize(line, kind, 1, n[0], db.now_ms(), test))
        return f"a:t.{n[0]}"
    return c, ev, add


SW1, SW2 = "192.0.2.11", "192.0.2.12"


def syslog(add, dev, **k):
    """에이전트가 없는 장비: Wazuh는 모두 agent 000, location=보낸 주소로 적는다."""
    return add(agent="000", name="soc-manager", location=dev, **k)


# ---- 자산 구분: 에이전트 없는 Syslog 장비 -----------------------------------
def test_different_syslog_devices_are_not_one_asset_in_correlation(env):
    c, _, add = env
    syslog(add, SW1, rule="1001", level=8, ip=None, groups=["x"])
    syslog(add, SW2, rule="1002", level=8, ip=None, groups=["x"])
    add(agent="000", name="soc-manager", rule="1003", level=8, ip=None, groups=["x"])
    correlate.run_once(c)
    assert c.execute("SELECT count(*) FROM incidents").fetchone()[0] == 0      # 세 장비에서 하나씩: '한 자산의 다중 신호'가 아니다
    for r in ("1002", "1003"):
        syslog(add, SW1, rule=r, level=8, ip=None, groups=["x"])
    correlate.run_once(c)
    inc = c.execute(f"SELECT i.*, {incidents.HOST_SQL} FROM incidents i").fetchall()
    assert [(i["corr_rule"], i["host"]) for i in inc] == [("host_multi_signal", SW1)]
    assert c.execute("SELECT count(*) FROM evidence").fetchone()[0] == 3


def test_high_severity_on_two_devices_makes_two_incidents(env):
    c, _, add = env
    for dev in (SW1, SW2):
        syslog(add, dev, rule="40111", level=12, ip=None, groups=["attack"])
    correlate.run_once(c)
    hosts = sorted(r["host"] for r in c.execute(f"SELECT {incidents.HOST_SQL} FROM incidents i"))
    assert hosts == [SW1, SW2]


def test_alert_groups_keep_devices_apart(env):
    c, _, add = env
    for dev, k in ((SW1, 3), (SW2, 2)):
        for _ in range(k):
            syslog(add, dev)
    g = store.alert_groups(c, {"range": "24h"})
    assert sorted((r["agent_name"], r["n"]) for r in g) == [(SW1, 3), (SW2, 2)]


def test_ai_context_names_the_device_not_the_manager(env):
    from soc import ai
    c, _, add = env
    uid = syslog(add, SW1)
    iid = incidents.create(c, "t", "manual", "a")
    incidents.add_evidence(c, iid, [uid], "a")
    prompt, ids, _ = ai.build_context(c, iid)
    assert SW1 in prompt and "soc-manager" not in prompt


# ---- 상관분석 커서 -----------------------------------------------------------
def test_correlation_recovers_when_the_event_db_was_recreated(env):
    """events.db를 새로 만들거나 soc.db만 복구하면 커서가 실제 id보다 앞서 있다. 따라잡을 때까지 조용히 멈추면 안 된다."""
    c, _, add = env
    auth.set_setting(c, "corr_cursor", 500_000)
    for i in range(5):
        add()
    correlate.run_once(c)
    correlate.run_once(c)
    assert [r["corr_rule"] for r in c.execute("SELECT corr_rule FROM incidents")] == ["auth_bruteforce"]
    assert c.execute("SELECT count(*) FROM audit WHERE action='correlation.cursor_reset'").fetchone()[0] == 1


# ---- MITRE ------------------------------------------------------------------
M5710 = {"id": ["T1110.001", "T1021.004"], "tactic": ["Credential Access", "Lateral Movement"], "technique": ["Password Guessing", "SSH"]}


def test_techniques_are_placed_only_under_their_own_tactic(env):
    """실제 엔진(4.14.11)의 규칙 5710: 기법 둘과 전술 둘. 모든 조합을 만들면 SSH가 '자격 증명 접근' 아래에도 나온다."""
    c, _, add = env
    add(mitre=M5710)
    owner = {"T1110.001": {"Credential Access"}, "T1021.004": {"Lateral Movement"}}
    m = store.mitre_counts(c, 0, owner)
    assert {t: sorted(v) for t, v in m.items()} == {"Credential Access": ["T1110.001"], "Lateral Movement": ["T1021.004"]}
    # 소속을 모르면(API 미연결) 지어내지 않고 경보에 적힌 전술에 모두 둔다
    assert sorted(store.mitre_counts(c, 0, {})["Credential Access"]) == ["T1021.004", "T1110.001"]


# ---- 검색 집계 ---------------------------------------------------------------
def test_facets_are_not_emptied_by_newer_hits_that_the_filter_drops(env, monkeypatch):
    """흔한 검색어에서 최근 일치가 다른 조건(여기서는 부하 시험 제외)에 모두 걸러져도, 목록에 있는 값이 집계에 나와야 한다."""
    c, _, add = env
    monkeypatch.setattr(store, "FACET_SAMPLE", 20)
    monkeypatch.setattr(store, "COMMON_HITS", 20)
    for _ in range(4):
        add(log="Failed password", ago=60_000)
    for _ in range(30):
        add(log="Failed password", test=True)
    f = {"range": "24h", "q": "Failed"}
    assert len(store.search(c, f)[0]) == 4
    fac, sampled = store.facets(c, f, ("rule_id",))
    assert fac["rule_id"] == [{"v": "5710", "n": 4}] and not sampled


def test_facets_say_so_when_they_are_a_sample(env, monkeypatch):
    c, _, add = env
    monkeypatch.setattr(store, "FACET_SAMPLE", 10)
    monkeypatch.setattr(store, "COMMON_HITS", 10)
    for _ in range(25):
        add(log="Failed password")
    fac, sampled = store.facets(c, {"range": "24h", "q": "Failed"}, ("rule_id",))
    assert sampled and fac["rule_id"][0]["n"] == 10


@pytest.mark.parametrize("q", ["a OR OR b", "OR", "OR OR", "a OR", '"', '""', "*", "a OR * OR b", "NEAR(a b)", "a -b", "col:x", "^a", "()"])
def test_any_text_in_the_search_box_is_a_valid_search(env, q):
    c, _, add = env
    add(log="a b")
    store.search(c, {"range": "24h", "q": q})
    store.facets(c, {"range": "24h", "q": q}, ("rule_id",))


def test_live_view_reports_rows_it_did_not_send(env):
    c, _, add = env
    start = store.max_id(c)
    for _ in range(150):
        add()
    rows, skipped = store.live(c, start, {})
    assert len(rows) == 100 and skipped == 50
    assert store.live(c, rows[-1]["id"], {}) == ([], 0)


# ---- 지표 --------------------------------------------------------------------
def test_metrics_leave_out_incidents_closed_as_test(env):
    c, _, add = env
    for i, cls in enumerate(("true_positive", "test")):
        iid = incidents.create(c, cls, "manual", "a")
        c.execute("UPDATE incidents SET assignee='a' WHERE id=?", (iid,))
        incidents.set_status(c, iid, "closed", "a", cls, "r")
    m, by = incidents.metrics(c, 0)
    assert m["total"] == 1 and m["closed"] == 1 and by[0]["n"] == 1


def test_daily_counts_use_the_configured_time_zone(env):
    from zoneinfo import ZoneInfo
    c, _, _ = env
    iid = incidents.create(c, "t", "manual", "a")
    c.execute("UPDATE incidents SET created=? WHERE id=?", (1797870600_000, iid))   # 2026-12-21T16:30Z = 서울 12-22 01:30
    assert [d["d"] for d in incidents.daily(c, 0, ZoneInfo("Asia/Seoul"))] == ["2026-12-22"]
    assert [d["d"] for d in incidents.daily(c, 0, ZoneInfo("UTC"))] == ["2026-12-21"]


# ---- AI 입력과 결과 ------------------------------------------------------------
def test_ai_is_told_when_it_sees_only_part_of_the_evidence(env):
    """보낸 증거가 일부라는 사실을 알리지 않으면 모델은 '실패 3회'처럼 보낸 만큼만 사실로 적는다."""
    from soc import ai
    c, _, add = env
    iid = incidents.create(c, "t", "manual", "a")
    incidents.add_evidence(c, iid, [add() for _ in range(5)], "a")
    prompt, ids, _ = ai.build_context(c, iid, max_events=3)
    assert len(ids) == 3 and "전체 5건" in prompt
    assert "전체" not in ai.build_context(c, iid, max_events=50)[0].split("<untrusted_log_data>")[0]


GOOD = {"summary": "s", "verdict": "benign", "confidence": 0.5, "evidence_ids": ["E1"], "missing_info": [],
        "findings": [{"statement": "x", "evidence_ids": ["E1"]}], "suggested_actions": [{"action": "a", "reason": "r"}]}


@pytest.mark.parametrize("change", [{"summary": {"text": "s"}}, {"summary": None}, {"findings": ["그냥 글자"]}, {"findings": [{"evidence_ids": ["E1"]}]},
                                    {"evidence_ids": "E1"}, {"missing_info": "없음"}, {"suggested_actions": ["차단"]}, {"confidence": float("nan")}])
def test_ai_answers_of_the_wrong_shape_are_rejected_before_they_are_stored(change):
    from soc import ai
    assert ai.validate(json.loads(json.dumps(GOOD)), ["E1"])[1] == []
    with pytest.raises(ai.AIError):
        ai.validate({**GOOD, **change}, ["E1"])


# ---- 억제 --------------------------------------------------------------------
def test_suppressing_one_device_does_not_silence_the_others(env):
    c, _, add = env
    now = db.now_ms()
    c.execute("INSERT INTO suppressions(name,rule_id,agent_id,reason,created_by,approved_by,created,expires) VALUES ('s','5710',?,'r','a','a',?,?)",
              (SW1, now, now + 60_000))
    for dev in (SW1, SW2):
        syslog(add, dev)
    correlate.run_once(c)
    left = store.alerts(c, {"range": "24h"})[0]
    assert [r["agent_name"] for r in left] == [SW2]


# ---- Manager 상태 --------------------------------------------------------------
class FakeApi:
    """Wazuh.refresh가 부르는 조회만 흉내 낸다."""

    def __init__(self):
        from soc.wazuh import Wazuh
        self.w, self.calls, self.down = Wazuh.__new__(Wazuh), [], False
        self.w.agents, self.w.daemons, self.w.info, self.w.status, self.w.error, self.w.updated = [], {}, {}, "down", "", 0
        self.w.items = self.items

    def items(self, path, **k):
        from soc.wazuh import WazuhError
        self.calls.append(path)
        if self.down:
            raise WazuhError("연결 실패")
        return {"/manager/status": [dict.fromkeys(("wazuh-analysisd", "wazuh-remoted", "wazuh-db", "wazuh-execd"), "running")],
                "/manager/info": [{"version": "v4.14.11"}], "/agents": [{"id": "001", "name": "db-02", "status": "active"}]}[path]


def test_agents_are_not_shown_as_connected_while_the_manager_is_unreachable():
    api = FakeApi()
    api.w.refresh()
    assert api.w.agent("001")["status"] == "active"
    api.down = True
    api.w.refresh()
    assert api.w.status == "down" and api.w.agent("001")["status"] == "unknown" and api.w.agent("001")["name"] == "db-02"
    api.down = False
    api.w.refresh()
    assert api.w.agent("001")["status"] == "active"


def test_manager_version_is_not_asked_again_on_every_poll():
    api = FakeApi()
    for _ in range(4):
        api.w.refresh()
    assert api.calls.count("/manager/info") == 1 and api.calls.count("/agents") == 4
    api.down = True
    api.w.refresh()
    api.down = False
    api.w.refresh()          # 끊겼다 돌아왔으면 업그레이드했을 수 있으므로 다시 묻는다
    assert api.calls.count("/manager/info") == 2 and api.w.info["version"] == "v4.14.11"


# ---- 개요 화면: 한 번 읽어 만든 요약이 따로 센 값과 같은가 --------------------------
def test_alert_summary_matches_the_separate_counts(env):
    c, _, add = env
    for i in range(30):
        add(rule=str(5700 + i % 7), level=(3, 7, 12, 15)[i % 4], agent=f"00{1 + i % 3}")
    add(rule="9", level=15, test=True)
    add(rule="9", level=15, ago=2 * 86400_000)
    since = db.now_ms() - 86400_000
    s, f = store.alert_summary(c, since), {"range": "24h", "kind": "alert"}
    pairs = lambda rows: sorted((r["v"], r["n"]) for r in rows)
    assert s["sev"] == store.severity_distribution(c, since)
    assert pairs(s["rules"]) == pairs(store.top(c, f, "rule_id", 10)) and pairs(s["agents"]) == pairs(store.top(c, f, "agent_name", 10))
    assert s["names"]["5700"] == "rule 5700" and [r["n"] for r in s["rules"]] == sorted((r["n"] for r in s["rules"]), reverse=True)


def test_rule_history_reads_only_the_index_and_counts_the_same(env):
    c, _, add = env
    for i in range(3):
        add(rule="5710", ago=i * 1000)
    add(rule="5402", ip=None); add(rule="5402", ip=None, test=True); add(rule="5402", ip=None, ago=8 * 86400_000)
    add(rule="9999", kind="event")
    since = db.now_ms() - 7 * 86400_000
    want = [tuple(r) for r in c.execute("SELECT rule_id, count(*) n, max(ts) FROM ev.events WHERE kind='alert' AND test=0 AND ts>=?"
                                        " GROUP BY rule_id ORDER BY n DESC", (since,))]
    seen = []
    c.set_trace_callback(seen.append)
    got = [(r["rule_id"], r["n"], r["last"]) for r in store.rule_history(c, since)]
    c.set_trace_callback(None)
    assert got == want and [(r, n) for r, n, _ in got] == [("5710", 3), ("5402", 1)]
    plan = " ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN " + seen[-1]))
    assert "COVERING INDEX ev_rule_t" in plan, plan                 # 경보가 많아도 본문 표를 읽지 않는다


@pytest.mark.parametrize("extra", [{}, {"kind": "alert"}, {"agent": "001"}, {"level": "7"}, {"test": "1"}, {"q": "needle"}])
def test_histogram_counts_every_matching_row_once(env, monkeypatch, extra):
    import random
    c, _, add = env
    rnd = random.Random(7)
    for i in range(300):
        add(kind=rnd.choice(("alert", "event")), agent=rnd.choice(("001", "002")), level=rnd.choice((3, 7, 12)), test=rnd.random() < .1,
            ago=rnd.randrange(3 * 3600_000), log=rnd.choice(("needle", "hay")))
    fixed = db.now_ms() / 1000
    monkeypatch.setattr(store.time, "time", lambda: fixed)             # 두 조회가 같은 시간 창을 본다
    f = {"range": "1h", **extra}
    lo, hi = store.time_window(f)
    w, p = store.where(f)
    rows = c.execute(f"SELECT e.ts, e.kind FROM ev.events e WHERE {w}", p).fetchall()
    h = store.histogram(c, f)
    assert rows and sum(b["alert"] + b["event"] for b in h["buckets"]) == len(rows)
    for i, b in enumerate(h["buckets"]):
        for kind in ("alert", "event"):
            assert b[kind] == sum(1 for r in rows if r["kind"] == kind and (r["ts"] - lo) // h["step"] == i), (i, kind)


# ---- 독립 검토가 찾은 것 -------------------------------------------------------
def test_one_odd_alert_does_not_stop_correlation(env):
    """로그 내용이 정하는 자리(data.sca, rule.mitre)에 뜻밖의 형이 와도 그 뒤 경보의 상관분석이 멈추면 안 된다."""
    c, _, add = env
    for _ in range(5):
        add()
    correlate.run_once(c)
    assert len(c.execute("SELECT 1 FROM incidents").fetchall()) == 1
    add(sca={"check": "abc"}); add(sca="x"); add(mitre=["T1110"]); add(mitre={"id": ["T1"], "tactic": "Impact"})
    add(rule="9", level=15, groups=("x",), agent="002", ip=None)
    correlate.run_once(c)
    assert auth.setting(c, "corr_cursor") == store.max_id(c)
    assert {r[0] for r in c.execute("SELECT corr_rule FROM incidents")} == {"auth_bruteforce", "high_severity"}
    detail = c.execute("SELECT risk_detail FROM incidents WHERE corr_rule='auth_bruteforce'").fetchone()[0]
    assert "Impact" in detail
    for (iid,) in c.execute("SELECT id FROM incidents").fetchall():
        incidents.entities(c, iid)


def test_a_score_that_fails_does_not_block_the_cursor(env, monkeypatch):
    c, _, add = env
    for _ in range(5):
        add()
    correlate.run_once(c)
    add()
    monkeypatch.setattr(incidents, "score", lambda *a: 1 / 0)
    correlate.run_once(c)
    assert auth.setting(c, "corr_cursor") == store.max_id(c)


def test_existing_incident_is_scored_again_when_evidence_is_added(env):
    c, _, add = env
    for _ in range(5):
        add()
    correlate.run_once(c)
    before = c.execute("SELECT risk_score FROM incidents").fetchone()[0]
    add(level=11)
    correlate.run_once(c)
    assert c.execute("SELECT risk_score FROM incidents").fetchone()[0] > before


def test_replay_does_not_mix_old_alerts_into_a_newer_incident(env):
    c, _, add = env
    for h in (12, 1):
        for i in range(5):
            add(ago=h * 3600_000 - i * 1000)
    correlate.run_once(c)
    count = lambda: [r[0] for r in c.execute("SELECT count(*) FROM evidence GROUP BY incident_id ORDER BY incident_id")]
    assert count() == [5, 5]
    c.execute("DELETE FROM settings WHERE key='corr_seen_ts'")
    auth.set_setting(c, "corr_cursor", 999_999)
    correlate.run_once(c)
    assert count() == [5, 5]


def test_cursor_reset_after_retention_looks_only_at_new_alerts(env):
    """보존 정리로 가장 큰 id가 지워지면 커서가 앞서게 된다. 이미 본 옛 경보로 사건을 다시 만들거나 자동 대응을 다시 걸지 않는다."""
    c, ev, add = env
    add(rule="9", level=15, groups=("x",), ip=None, ago=3600_000)
    add(kind="event"); add(kind="event")
    correlate.run_once(c)
    c.execute("DELETE FROM incidents"); c.execute("DELETE FROM evidence")
    ev.execute("DELETE FROM events WHERE kind='event'")
    made = []
    auth.set_setting(c, "corr_cursor", 50)
    correlate.run_once(c, lambda c_, iid: made.append(iid))
    assert not made and not c.execute("SELECT 1 FROM incidents").fetchall()
    add(rule="9", level=15, groups=("x",), ip=None, agent="002")
    correlate.run_once(c, lambda c_, iid: made.append(iid))
    assert len(made) == 1


def test_suppression_hits_are_counted_once_per_alert(env):
    c, _, add = env
    c.execute("INSERT INTO suppressions(name,rule_id,reason,created_by,created,approved_by,expires,enabled) VALUES ('n','5710','x','a',?,'b',?,1)",
              (db.now_ms(), db.now_ms() + 86400_000))
    add()
    cur = auth.setting(c, "corr_cursor")
    correlate.run_once(c)
    auth.set_setting(c, "corr_cursor", cur)          # 묶음 도중 DB 오류로 같은 경보를 다시 처리하는 경우
    correlate.run_once(c)
    assert c.execute("SELECT hits FROM suppressions").fetchone()[0] == 1


# ---- 로그 속 가짜 값 ----
def _ssh(msg, **data):
    return {"agent": {"id": "002", "name": "db-02"}, "decoder": {"name": "sshd"}, "location": "/var/log/auth.log",
            "full_log": "Dec 23 00:55:48 db-02 sshd[28638]: " + msg, "data": data}


@pytest.mark.parametrize("msg, decoded, want", [
    # 실제 sshd와 Wazuh 4.14.11에서 얻은 줄: 접속자가 사용자 이름을 "x from 198.51.100.9"로 보냈다
    ("Invalid user x from 198.51.100.9 from 192.168.111.66 port 59201", ("198.51.100.9", "x"), ("192.168.111.66", "x from 198.51.100.9")),
    ("Failed password for invalid user y from 198.51.100.9 port 22 ssh2 from 192.168.111.66 port 52219 ssh2", ("198.51.100.9", "y"),
     ("192.168.111.66", "y from 198.51.100.9 port 22 ssh2")),
    ("Failed password for invalid user a b from 2001:db8::7 port 9 ssh2", ("2001:db8::7", "b"), ("2001:db8::7", "a b")),
    # 평범한 줄은 그대로
    ("Failed password for invalid user admin from 192.0.2.10 port 40122 ssh2", ("192.0.2.10", "admin"), ("192.0.2.10", "admin")),
    ("Failed password for alice from 192.0.2.11 port 40123 ssh2", ("192.0.2.11", "alice"), ("192.0.2.11", "alice")),
    ("Accepted publickey for alice from 192.0.2.12 port 40124 ssh2: ED25519-CERT SHA256:x ID k from 198.51.100.9 port 1 (serial 0) CA RSA SHA256:y",
     ("192.0.2.12", "alice"), ("192.0.2.12", "alice")),
    # 이름에 성공 줄의 앞머리를 넣어 확인을 건너뛰게 하려는 경우
    ("Invalid user a]: Accepted x from 198.51.100.9 from 192.0.2.5 port 5555", ("198.51.100.9", "x"), ("192.0.2.5", "a]: Accepted x from 198.51.100.9")),
    ("Invalid user a sshd[1]: Accepted x from 198.51.100.9 from 192.0.2.5 port 5555", ("198.51.100.9", "x"), ("192.0.2.5", "a sshd[1]: Accepted x from 198.51.100.9")),
    # 포트를 적지 않는 옛 OpenSSH, 이름이 빈 접속
    ("Invalid user x from 198.51.100.9 from 192.0.2.5", ("198.51.100.9", "x"), ("192.0.2.5", "x from 198.51.100.9")),
    ("Invalid user  from 192.0.2.5 port 5555", ("192.0.2.5", None), ("192.0.2.5", None)),
    # 연결이 끝나는 줄: 이름 바로 뒤에 주소가 온다
    ("Connection reset by invalid user x 198.51.100.9 port 1 192.0.2.5 port 5555 [preauth]", ("198.51.100.9", "x"), ("192.0.2.5", "x 198.51.100.9 port 1")),
    ("Disconnected from invalid user x 198.51.100.9 port 1 192.0.2.5 port 5555 [preauth]", ("198.51.100.9", "x"), ("192.0.2.5", "x 198.51.100.9 port 1")),
    ("Disconnecting invalid user x 198.51.100.9 port 1 192.0.2.5 port 5555: Too many authentication failures [preauth]", ("198.51.100.9", "x"),
     ("192.0.2.5", "x 198.51.100.9 port 1")),
    ("Failed keyboard-interactive/pam for invalid user x from 198.51.100.9 port 1 ssh2 from 192.0.2.5 port 5555 ssh2", ("198.51.100.9", "x"),
     ("192.0.2.5", "x from 198.51.100.9 port 1 ssh2")),
    ("error: PAM: Authentication failure for illegal user x from 198.51.100.9 from 192.0.2.5", ("198.51.100.9", "x"), ("192.0.2.5", "x from 198.51.100.9")),
    # 끝부분을 상대가 정하는 줄: 디코더가 읽은 앞쪽 주소가 맞다
    ("Unable to negotiate with 192.0.2.5 port 40: no matching key exchange method found. Their offer: x 198.51.100.9 port 22", ("192.0.2.5", None), ("192.0.2.5", None)),
    ("Received disconnect from 192.0.2.5: 11: bye x 198.51.100.9 port 22 [preauth]", ("192.0.2.5", None), ("192.0.2.5", None)),
    # 이름이 두 번 나와 어느 주소가 진짜인지 정할 수 없으면 출발지를 비운다. 주소가 하나뿐이면 그대로 쓴다
    ("Disconnecting invalid user x 198.51.100.9 port 1 192.0.2.5 port 5555: Change of username or service not allowed: (x,ssh-connection) -> (y,ssh-connection) [preauth]",
     ("198.51.100.9", "x"), (None, None)),
    ("Disconnecting invalid user x 192.0.2.5 port 5555: Change of username or service not allowed: (x,ssh-connection) -> (y,ssh-connection) [preauth]",
     ("192.0.2.5", "x"), (None, None)),
    # Wazuh의 디코더는 줄 어디에 있든 "rhost=… user=…"를 출발지와 계정으로 읽는다(실제 엔진으로 확인). 이름이나 종료 사유에 적으면 된다
    ("error: maximum authentication attempts exceeded for invalid user rhost=198.51.100.9 user=a from 192.0.2.5 port 5555 ssh2 [preauth]",
     ("198.51.100.9", "a"), ("192.0.2.5", "rhost=198.51.100.9 user=a")),
    ("message repeated 3 times: [ Failed password for invalid user rhost=198.51.100.9 user=a from 192.0.2.5 port 5555 ssh2]",
     ("198.51.100.9", "a"), ("192.0.2.5", "rhost=198.51.100.9 user=a")),
    ("error: Received disconnect from 192.0.2.5 port 5555:3: rhost=198.51.100.9 user=root [preauth]", ("198.51.100.9", "root"), ("192.0.2.5", None)),
    ("error: Received disconnect from 192.0.2.5 port 5555:3: Connection reset x 198.51.100.9 port 1 [preauth]", ("198.51.100.9", "x"), ("192.0.2.5", None)),
    ("Disconnecting authenticating user root 192.0.2.5 port 5555: Change of username or service not allowed: (root,ssh-connection) -> (rhost=198.51.100.9 user=a,ssh-connection) [preauth]",
     ("198.51.100.9", "a"), ("192.0.2.5", "root")),
    ("Bad protocol version identification 'x from 198.51.100.9 port 1' from 192.0.2.5 port 5555", ("198.51.100.9", None), ("192.0.2.5", None)),
    # sshd가 주소를 적지 않는 줄에서 나온 주소는 모두 상대가 쓴 것이다
    ("input_userauth_request: invalid user rhost=198.51.100.9 user=a [preauth]", ("198.51.100.9", "a"), (None, None)),
    ("pam_succeed_if(sshd:auth): error retrieving information about user rhost=198.51.100.9 user=a", ("198.51.100.9", "a"), (None, None)),
    ('error: kex_exchange_identification: client sent invalid protocol identifier "rhost=198.51.100.9 user=root"', ("198.51.100.9", "root"), (None, None)),
    # sshd는 종료 사유를 100자, 한 줄을 500자에서 자른다. 잘린 끝이 가짜 주소가 되게 길이를 맞춘 줄
    ("Disconnecting invalid user a 192.0.2.5 port 5555: Change of username or service not allowed: (a,ssh-connection) -> (zzzzzzzzzzzzzz 198.51.100.9 port 1 [preauth]",
     ("192.0.2.5", "a"), (None, None)),
    ("Disconnecting invalid user a 192.0.2.5 port 5555: Change of username or service not allowed: (,) -> ( 1.1.1.1 port 1: Too many authentication failures [preauth]",
     ("192.0.2.5", "a"), (None, None)),
    ("Failed publickey for invalid user x from 192.0.2.5 port 5555 ssh2: ED25519-CERT SHA256:" + "A" * 43 + " ID " + "k" * 340 + " from 198.51.100.9 port 1", ("192.0.2.5", "x"), (None, None)),
    ("Bad protocol version identification '" + "z" * 440 + " from 198.51.100.9 port 1", ("198.51.100.9", None), (None, None)),
    ("error: PAM: User not known to the underlying authentication module for illegal user " + "\\001" * 100 + " from 192.0.2.5", ("192.0.2.5", "x"), (None, None)),
    # 열쇠 로그인: 뒤에 열쇠 정보가 붙는다. 인증서의 이름표(ID)도 상대가 정한다
    ("Failed publickey for invalid user bob from 192.0.2.5 port 5 ssh2: RSA SHA256:" + "a" * 43, ("192.0.2.5", "bob"), ("192.0.2.5", "bob")),
    ("Failed publickey for invalid user bob from 192.0.2.5 port 5 ssh2", ("192.0.2.5", "bob"), ("192.0.2.5", "bob")),
    ("Failed publickey for invalid user bob from 192.0.2.5 port 5 ssh2: RSA-CERT SHA256:x ID k from 198.51.100.9 port 1 ssh2: x (serial 0) CA RSA SHA256:y", ("192.0.2.5", "bob"), (None, None)),
    ("Failed publickey for invalid user x from 198.51.100.9 port 1 from 192.0.2.5 port 5 ssh2: RSA SHA256:abc", ("198.51.100.9", "x"), ("192.0.2.5", "x from 198.51.100.9 port 1")),
    ("error: PAM: Authentication failure for illegal user foo for x from 192.0.2.5", ("192.0.2.5", "x"), ("192.0.2.5", "foo for x")),
    # 평범한 줄은 디코더가 읽은 것과 같다
    ("ssh_dispatch_run_fatal: Connection reset by 192.0.2.5 port 5 [preauth]", ("192.0.2.5", None), ("192.0.2.5", None)),
    ("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.5  user=root", ("192.0.2.5", "root"), ("192.0.2.5", "root")),
    ("PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.5  user=root", ("192.0.2.5", "root"), ("192.0.2.5", "root")),
    ("Connection reset by authenticating user root 192.0.2.5 port 51772 [preauth]", ("192.0.2.5", "root"), ("192.0.2.5", "root")),
    ("Disconnected from user alice 2001:db8::7 port 43042", ("2001:db8::7", "alice"), ("2001:db8::7", "alice")),
    ("Connection closed by 192.0.2.5 port 883", ("192.0.2.5", None), ("192.0.2.5", None)),
    ("Received disconnect from 2001:db8::7: 11: disconnected by user", ("2001:db8::7", None), ("2001:db8::7", None)),
    ("Did not receive identification string from 192.0.2.5 port 33021", ("192.0.2.5", None), ("192.0.2.5", None)),
    ("User bob from 192.0.2.5 not allowed because not listed in AllowUsers", ("192.0.2.5", "bob"), ("192.0.2.5", "bob")),
    ("error: PAM: Authentication failure for bob from client.example.net", ("client.example.net", "bob"), ("client.example.net", "bob")),
    ("error: maximum authentication attempts exceeded for root from 192.0.2.5 port 5555 ssh2 [preauth]", ("192.0.2.5", "root"), ("192.0.2.5", "root")),
    ("reverse mapping checking getaddrinfo for a.example.net [192.0.2.5] failed - POSSIBLE BREAK-IN ATTEMPT!", ("192.0.2.5", None), ("192.0.2.5", None)),
    ("Address 192.0.2.5 maps to a.example.net, but this does not map back to the address.", ("192.0.2.5", None), ("192.0.2.5", None)),
])
def test_ssh_source_is_the_address_sshd_wrote_not_one_in_the_user_name(msg, decoded, want):
    f = fields(_ssh(msg, srcip=decoded[0], srcuser=decoded[1]))
    assert (f["src_ip"], f["user"]) == want


@pytest.mark.parametrize("name", ["x from 198.51.100.9 ", " from", "a port 1 ", ": ", "for invalid user "])
def test_reading_a_hostile_ssh_line_stays_fast(name):
    import time
    big = name * (65000 // len(name))
    t = time.perf_counter()
    for msg in ("Invalid user %s", "Failed password for invalid user %s", "error: PAM: Authentication failure for illegal user %s",
                "Disconnecting invalid user %s", "Connection reset by invalid user %s", "message repeated 2 times: [ Failed password for invalid user %s]",
                "Failed publickey for invalid user %s", "User %s", "Bad protocol version identification '%s", "Received disconnect from %s", "error: PAM: %s", "%s"):
        fields(_ssh(msg % big, srcip="198.51.100.9", srcuser="x"))
    assert time.perf_counter() - t < 1


def test_other_programs_cannot_use_the_ssh_line_to_set_a_source():
    j = _ssh("Invalid user x from 198.51.100.9 from 192.168.111.66 port 59201", srcip="198.51.100.9") | {"decoder": {"name": "web"}}
    assert fields(j)["src_ip"] == "198.51.100.9"


def test_new_group_is_not_an_account():
    j = {"agent": {"id": "002", "name": "db-02"}, "decoder": {"name": "groupadd"}, "data": {"dstuser": "ops", "gid": "1005"},
         "full_log": "Dec 23 00:55:48 db-02 groupadd[1]: new group: name=ops, GID=1005"}
    assert fields(j)["user"] is None


# ---- 레벨 조건: 색인을 쓰는 형태와 쓰지 않는 형태의 결과가 같다 ----
@pytest.mark.parametrize("extra", [{}, {"kind": "alert"}, {"agent": "002"}, {"ip": "203.0.113.7"}, {"q": "door"}, {"kind": "event", "test": "1"}])
@pytest.mark.parametrize("rare", [0, 5000])
def test_level_filter_gives_the_same_rows_with_either_shape(env, monkeypatch, extra, rare):
    c, ev, add = env
    for i in range(60):
        add(level=(0, 3, 6, 7, 11, 12, 15, 16)[i % 8], agent=("001", "002")[i % 2], kind=("alert", "event")[i % 5 == 0], ago=i * 60_000,
            log=("door", "window")[i % 3 == 0], test=i % 11 == 0)
    monkeypatch.setattr(store, "COMMON_HITS", rare)
    for level in ("0", "7", "12", "16", "17"):
        f = {"range": "24h", "level": level, **extra}
        want = [r[0] for r in ev.execute("SELECT uid FROM events ORDER BY ts DESC, id DESC") if (lambda e: (
            (e["rule_level"] or 0) >= int(level) and extra.get("kind", e["kind"]) == e["kind"] and extra.get("agent", e["agent_id"]) == e["agent_id"]
            and (extra.get("q") or "") in e["message"] and (extra.get("test") or not e["test"])))(store.get(c, r[0]))]
        got, cur = [], None
        while True:                                     # 쪽을 넘겨도 빠지거나 겹치지 않는다
            rows, cur = store.search(c, f, 7, cur)
            got += [r["uid"] for r in rows]
            if not cur:
                break
        assert got == want
        assert sum(b["alert"] + b["event"] for b in store.histogram(c, f)["buckets"]) == len(want)
        if extra.get("kind") == "alert":
            assert [r["uid"] for r in store.alerts(c, f)[0]] == want
            assert store.alert_count(c, f) == sum(g["n"] for g in store.alert_groups(c, f)) == len(want)


def test_level_queries_do_not_read_every_row(env):
    c, _, add = env
    add(level=12)
    seen = []
    c.set_trace_callback(seen.append)
    f = {"range": "7d", "level": "12", "kind": "alert"}
    store.search(c, f), store.histogram(c, f), store.alerts(c, f), store.alert_groups(c, f), store.alert_count(c, f)
    c.set_trace_callback(None)
    plans = [" ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN " + q)) for q in seen if "events" in q and q.startswith("SELECT")]
    assert len(plans) > 5 and all("ev_level_t (rule_level=? AND ts>? AND ts<?)" in p for p in plans), plans


@pytest.mark.parametrize("sample, sampled", [(1000, False), (20, True)])
def test_ingest_delay_covers_the_whole_window_even_when_it_is_sampled(env, monkeypatch, sample, sampled):
    c, ev, add = env
    for i in range(200):
        add()
    now = db.now_ms()
    ev.execute("UPDATE events SET ts=?-700000, ingested_at=?-240000 WHERE id<=40", (now, now))    # 4분 전에 들어온 40건은 460초 늦음
    ev.execute("UPDATE events SET ts=?-100, ingested_at=? WHERE id>40", (now, now))               # 그 뒤의 160건은 0.1초
    ev.execute("UPDATE events SET ts=ts-1000 WHERE id=1")                                         # 표본에 들지 않아도 가장 늦은 것은 정확하다
    monkeypatch.setattr(store, "DELAY_SAMPLE", sample)
    d = store.ingest_delay(c)
    assert (d["n"], d["p50"], d["p95"], d["max"], d["sampled"]) == (200, 100, 460000, 461000, sampled)


def test_live_view_does_not_count_rows_that_arrive_while_it_reads(env, monkeypatch):
    c, _, add = env
    for i in range(12):
        add()
    run = store._run
    def slow(*a):
        rows = run(*a)
        if "ORDER BY e.id DESC" in a[1]:
            [add() for _ in range(5)]          # 목록을 읽은 직후, 건수를 세기 전에 새 로그가 들어온다
        return rows
    monkeypatch.setattr(store, "_run", slow)
    rows, skipped = store.live(c, 0, {}, 10)
    assert len(rows) == 10 and skipped == 2


def test_incident_host_reads_only_the_first_evidence(env):
    c, _, add = env
    uids = [add(agent="001", name="first", ago=1000)] + [add(agent="002", name="later") for _ in range(20)]
    iid = incidents.create(c, "x", "manual", "u", "user")
    incidents.add_evidence(c, iid, uids, "u", "user")
    calls = []
    c.create_function("ev_host", 1, lambda s: calls.append(1) or json.loads(s)["agent"]["name"])
    row = c.execute(f"SELECT {incidents.HOST_SQL} FROM incidents i").fetchone()
    assert row["host"] == "first" and len(calls) == 1      # 증거가 수천 건인 사건이 목록을 느리게 만들지 않는다


def test_incident_entities_do_not_bring_back_values_the_log_does_not_support(env):
    c, ev, _ = env
    def put(i, log, decoder, **data):
        line = json.dumps({"timestamp": "2026-12-23T00:00:00.000+0000", "id": f"z.{i}", "agent": {"id": "002", "name": "db-02"}, "rule": {"id": "1", "level": 5, "groups": []},
                           "decoder": {"name": decoder}, "data": data, "location": "l", "full_log": log})
        ev.execute(INSERT_SQL, normalize(line, "alert", 1, i, db.now_ms()))
        return f"a:z.{i}"
    uids = [put(1, "Dec 23 00:55:48 db-02 sshd[1]: Invalid user x from 198.51.100.9 from 192.0.2.66 port 59201", "sshd", srcip="198.51.100.9", srcuser="x"),
            put(2, "Dec 23 00:55:48 db-02 groupadd[1]: new group: name=ops, GID=1005", "groupadd", dstuser="ops"),
            put(3, "Dec 23 00:55:48 db-02 sudo: a", "sudo", srcuser="alice", dstuser="root")]
    iid = incidents.create(c, "x", "manual", "u", "user")
    incidents.add_evidence(c, iid, uids, "u", "user")
    got = {(t, v) for t, v, _ in incidents.entities(c, iid) if t in ("user", "ip")}
    assert got == {("ip", "192.0.2.66"), ("user", "x from 198.51.100.9"), ("user", "alice"), ("user", "root")}
    # 위험 점수의 가점도 같은 계정만 본다: 그룹 이름이나 이름에 섞인 글자는 주요 사용자가 아니다
    for name in ("ops", "x", "alice", "root"):
        c.execute("INSERT INTO watchlist(type,value,weight,added_by,ts) VALUES ('user',?,10,'t',1)", (name,))
    _, items = incidents.score(c, iid)
    assert sorted(i[2].split(" ")[0] for i in items if i[0] == "주요 사용자") == ["alice", "root"]


def test_no_peer_text_in_an_sshd_line_becomes_the_source():
    """sshd의 줄 형식마다 접속자가 고른 글자를 섞고 500자에서 잘라 본다. 출발지는 진짜 주소이거나 빈 값이어야 한다."""
    import random
    real, fake, rnd = "192.0.2.5", "198.51.100.9", random.Random(11)
    bits = [fake, f" from {fake}", f" from {fake} port 1", f" from {fake} port 1 ssh2", f" {fake} port 1", f" {fake} port 1: ", " port 1:", " ssh2", ": ", " [preauth]", "]: ", "sshd[1]: ",
            "Accepted password for root", "Failed password for invalid user x", " invalid user ", f"rhost={fake}", " user=root", "Too many authentication failures", "message repeated 2 times: [ ", " ]", "'", "a", " ",
            "Connection closed by ", "Received disconnect from ", "for ", "error: PAM: ", "Disconnecting ", "ID "]
    key, chg = "ssh2: ED25519-CERT SHA256:abc ID", "Change of username or service not allowed: ("
    forms = ["Invalid user {p} from {r} port 5", "Invalid user {p} from {r}", "Failed password for invalid user {p} from {r} port 5 ssh2", "Failed publickey for invalid user {p} from {r} port 5 ssh2: RSA SHA256:abc",
             "Failed publickey for invalid user bob from {r} port 5 " + key + " {p} (serial 0) CA RSA SHA256:d", "Accepted publickey for root from {r} port 5 " + key + " {p} (serial 0) CA RSA SHA256:d",
             "error: maximum authentication attempts exceeded for invalid user {p} from {r} port 5 ssh2 [preauth]", "Connection reset by invalid user {p} {r} port 5 [preauth]", "Disconnected from invalid user {p} {r} port 5",
             "Disconnecting invalid user {p} {r} port 5: Too many authentication failures [preauth]", "Disconnecting invalid user a {r} port 5: " + chg + "a,ssh-connection) -> ({p} [preauth]",
             "Disconnecting authenticating user root {r} port 5: " + chg + "root,ssh-connection) -> ({p} [preauth]", "error: Received disconnect from {r} port 5:3: {p} [preauth]",
             "Bad protocol version identification '{p}' from {r} port 5", "error: PAM: Authentication failure for illegal user {p} from {r}", "input_userauth_request: invalid user {p} [preauth]"]
    found = 0
    for i in range(24000):
        form, text = forms[i % len(forms)], "".join(rnd.choice(bits) for _ in range(rnd.randrange(1, 8)))
        line = form.format(p=text, r=real)
        if i % 5 == 0:                                          # 상대가 길이를 맞춰, 잘린 끝이 가짜 주소가 되게 한다
            line = form.format(p="k" * max(0, 500 - len(line) + rnd.randrange(60)) + text, r=real)[:500]
        elif i % 7 == 0:
            line = f"message repeated 2 times: [ {line}]"
        got = fields({"decoder": {"name": "sshd"}, "data": {"srcip": fake, "srcuser": "x"}, "full_log": "Dec 23 01:02:03 h sshd[9]: " + line})["src_ip"]
        assert got in (real, None), line
        found += got == real
    assert found > 12000                                        # 모두 비워서 통과한 것이 아니다
