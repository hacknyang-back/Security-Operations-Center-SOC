"""웹 계층 테스트: 전 화면 렌더링, 역할 권한(D7), CSRF, 마스킹. Fixture 데이터는 코드 검증용이다."""
import json
import os
import re
import time
from datetime import datetime, timezone

import pytest

PW = "Correct-horse-9!"


def line(i, rule="5710", level=5, groups=("sshd", "authentication_failed"), log=None, **data):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    return json.dumps({"timestamp": ts, "id": f"{time.time():.0f}.{i}", "agent": {"id": "000", "name": "soc"},
                       "rule": {"id": rule, "level": level, "description": "sshd: attempt to login using a non-existent user",
                                "groups": list(groups), "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]}},
                       "data": {"srcip": "203.0.113.7", "srcuser": "nouser", **data}, "location": "/var/log/auth.log",
                       "decoder": {"name": "sshd"}, "full_log": log or f"Failed password for invalid user nouser from 203.0.113.7 port {i} ssh2"}) + "\n"


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    d = tmp_path_factory.mktemp("site")
    logs = d / "logs" / "alerts"
    logs.mkdir(parents=True)
    (d / "soc.yaml").write_text(f"data_dir: {d}\nwazuh: {{logs_dir: {d}/logs, api_url: 'https://127.0.0.1:1'}}\n")
    os.environ["HNSOC_CONFIG"] = str(d / "soc.yaml")
    from fastapi.testclient import TestClient
    from soc import auth, correlate, db, soar, web
    from soc.ingest import Tail
    from soc import config
    from soc.webcore import cfg, get_db
    fresh = config.load()
    cfg.clear()
    cfg.update(fresh)      # 다른 시험이 먼저 웹을 불러왔어도 이 폴더를 쓴다

    ev = db.init_events(cfg["events_db"])
    with TestClient(web.app, base_url="https://testserver") as admin:  # startup: 초기 관리자 생성
        c = get_db()
        correlate.run_once(c)  # 커서를 '지금'으로
        (logs / "alerts.json").write_text("".join(line(i) for i in range(8))
                                          + line(99, log="sudo: password=hunter2 api_key=sk-ant-REDACTME0123456789abcdef"))
        Tail(ev, str(logs / "alerts.json"), "alert", {"batch_lines": 100, "max_read_bytes": 1 << 20}).poll()
        correlate.run_once(c, on_incident=soar.on_incident_created)
        auth.set_password(c, 1, PW)
        auth.create_user(c, "viewer1", PW, "viewer")
        auth.create_user(c, "analyst1", PW, "analyst")

        def client(user):
            cl = TestClient(web.app, base_url="https://testserver", follow_redirects=False)
            r = cl.post("/login", data={"username": user, "password": PW})
            assert r.status_code == 303, r.text
            cl.csrf = c.execute("SELECT csrf FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()[0]
            return cl
        yield {"admin": client("admin"), "viewer": client("viewer1"), "analyst": client("analyst1"), "db": c,
               "anon": TestClient(web.app, base_url="https://testserver", follow_redirects=False)}


def test_correlation_created_incident(site):
    inc = site["db"].execute("SELECT * FROM incidents").fetchall()
    assert len(inc) == 1 and inc[0]["corr_rule"] == "auth_bruteforce"
    assert site["db"].execute("SELECT count(*) FROM evidence WHERE incident_id=?", (inc[0]["id"],)).fetchone()[0] == 8
    got = {r[0] for r in site["db"].execute("SELECT event_uid FROM evidence WHERE incident_id=?", (inc[0]["id"],))}      # 여덟 줄 모두, 그리고 그것만
    assert got == {r[0] for r in site["db"].execute("SELECT uid FROM ev.events WHERE kind='alert' AND src_ip='203.0.113.7'")}


def test_every_page_renders(site):
    from soc.webcore import ROUTES
    uid = site["db"].execute("SELECT uid FROM ev.events LIMIT 1").fetchone()[0]
    paths = sorted(p for p in ROUTES if "{" not in p) + [
        "/incidents/1", "/incidents/1?tab=timeline", "/incidents/1?tab=evidence", "/incidents/1?tab=ai", "/incidents/1?tab=response",
        "/incidents/1/report.html", "/incidents/1/report.md", "/incidents/1/evidence.json", "/entities?incident=1",
        f"/api/events/{uid}", "/api/evidence/1", "/alerts?view=list&status=all", "/rules?view=logtest", "/rules?view=all",
        "/explorer?q=nouser&kind=alert", "/playbooks?id=pb-block-ip"]
    bad = []
    for p in paths:
        r = site["admin"].get(p)
        if r.status_code != 200:
            bad.append((p, r.status_code, r.text[-300:]))
    assert not bad, bad


def test_anonymous_is_rejected(site):
    assert site["anon"].get("/").headers["location"] == "/login"
    assert site["anon"].get("/api/search").status_code == 401


def test_viewer_cannot_change_anything(site):
    v = site["viewer"]
    h = {"x-csrf-token": v.csrf}
    denied = lambda: site["db"].execute("SELECT count(*) FROM audit WHERE action='denied' AND actor='viewer1'").fetchone()[0]
    before = denied()
    for path, data in [("/runs", {"playbook": "pb-block-ip", "incident_id": "1", "agent_id": "001", "src_ip": "203.0.113.7"}),
                       ("/alerts/bulk", {"op": "closed"}), ("/incidents", {"title": "x"}),
                       ("/incidents/1/update", {"op": "note", "body": "x"}), ("/incidents/1/analyze", {}),
                       ("/suppressions", {"name": "x", "rule_id": "5710", "reason": "x"}), ("/settings/retention", {"event_days": "1"}),
                       ("/playbooks/save", {"source": "id: x"}), ("/ai/provider", {"provider": "none"})]:
        assert v.post(path, data=data, headers=h).status_code == 403, path
    assert denied() == before + 9
    assert v.get("/settings").status_code == 403 and v.get("/audit").status_code == 403
    assert v.get("/api/events/x?original=1").status_code in (403, 404)
    assert site["db"].execute("SELECT count(*) FROM playbook_runs WHERE requested_by='viewer1'").fetchone()[0] == 0


def test_csrf_required(site):
    a = site["analyst"]
    assert a.post("/incidents", data={"title": "no token"}).status_code == 403
    assert a.post("/incidents", data={"title": "bad token", "_csrf": "x" * 43}).status_code == 403
    assert a.post("/incidents", data={"title": "ok", "_csrf": a.csrf}).status_code == 303


def test_block_needs_responder_and_protects_manager(site):
    a, c = site["analyst"], site["db"]
    h = {"x-csrf-token": a.csrf}
    # Manager 자신(agent 000)은 대상이 될 수 없다
    a.post("/runs", data={"playbook": "pb-block-ip", "incident_id": "1", "agent_id": "000", "src_ip": "203.0.113.7"}, headers=h)
    assert c.execute("SELECT count(*) FROM playbook_runs WHERE playbook='pb-block-ip'").fetchone()[0] == 0
    # 다른 에이전트: 요청은 되지만 승인 대기에서 멈추고, responder가 아닌 분석가는 승인할 수 없다
    a.post("/runs", data={"playbook": "pb-block-ip", "incident_id": "1", "agent_id": "001", "src_ip": "203.0.113.7"}, headers=h)
    run = c.execute("SELECT * FROM playbook_runs WHERE playbook='pb-block-ip'").fetchone()
    assert run is not None
    for _ in range(50):
        run = c.execute("SELECT * FROM playbook_runs WHERE id=?", (run["id"],)).fetchone()
        if run["status"] == "waiting_approval":
            break
        time.sleep(0.1)
    assert run["status"] == "waiting_approval"
    assert a.post(f"/runs/{run['id']}/approve", data={"hash": run["params_hash"]}, headers=h).status_code == 403
    # 해시가 다르면 responder(admin)도 승인되지 않는다
    ad = site["admin"]
    ad.post(f"/runs/{run['id']}/approve", data={"hash": "0" * 64}, headers={"x-csrf-token": ad.csrf})
    assert c.execute("SELECT status FROM playbook_runs WHERE id=?", (run["id"],)).fetchone()[0] == "waiting_approval"
    assert site["admin"].get(f"/runs/{run['id']}").status_code == 200
    ad.post(f"/runs/{run['id']}/reject", data={"hash": run["params_hash"], "reason": "test"}, headers={"x-csrf-token": ad.csrf})
    assert c.execute("SELECT status FROM playbook_runs WHERE id=?", (run["id"],)).fetchone()[0] == "cancelled"


def test_secrets_are_masked(site):
    c = site["db"]
    uid, i = c.execute("SELECT uid, id FROM ev.events WHERE message LIKE '%hunter2%'").fetchone()
    r = site["viewer"].get(f"/api/events/n:{i}")      # viewer는 행 번호로 연다(uid에는 원문의 해시가 있다)
    assert r.status_code == 200 and "hunter2" not in r.text and "REDACTME" not in r.text
    assert site["viewer"].get(f"/api/events/{uid}?original=1").status_code == 403
    r = site["analyst"].get(f"/api/events/{uid}?original=1")
    assert "hunter2" in r.text
    assert c.execute("SELECT count(*) FROM audit WHERE action LIKE '%original%' AND actor='analyst1'").fetchone()[0] == 1
    assert "hunter2" not in site["analyst"].get("/explorer?q=sudo").text


def test_close_requires_classification(site):
    a, c = site["analyst"], site["db"]
    a.post("/incidents/1/update", data={"op": "status", "status": "closed", "_csrf": a.csrf})
    assert c.execute("SELECT status FROM incidents WHERE id=1").fetchone()[0] != "closed"
    a.post("/incidents/1/update", data={"op": "status", "status": "closed", "classification": "true_positive", "reason": "lab", "_csrf": a.csrf})
    assert c.execute("SELECT status FROM incidents WHERE id=1").fetchone()[0] == "closed"


def test_report_escapes_log_content(site):
    """보고서(.j2)에서도 로그 내용이 HTML로 해석되지 않는다."""
    a, c = site["analyst"], site["db"]
    a.post("/incidents/1/update", data={"op": "note", "body": "<script>alert(1)</script>", "_csrf": a.csrf})
    for fmt in ("html", "md"):
        r = a.get(f"/incidents/1/report.{fmt}")
        assert r.status_code == 200 and "<script>alert(1)" not in r.text and "&lt;script&gt;" in r.text


def test_security_headers(site):
    h = site["admin"].get("/").headers
    assert "default-src 'self'" in h["content-security-policy"] and h["x-frame-options"] == "DENY"
    assert not re.search(r"<script(?![^>]*src=)", site["admin"].get("/").text)



def test_auto_playbook_ran_on_correlated_incident(site):
    """상관분석 사건 → 증거 보강 플레이북이 사람 개입 없이 끝까지 실행된다(조회·기록만 하는 Action)."""
    c = site["db"]
    for _ in range(50):
        run = c.execute("SELECT * FROM playbook_runs WHERE playbook='pb-enrich-notify'").fetchone()
        if run and run["status"] not in ("pending", "running", "verifying"):
            break
        time.sleep(0.1)
    assert run and run["status"] == "succeeded" and run["actor_type"] == "automation", dict(run) if run else None
    assert site["admin"].get(f"/runs/{run['id']}").status_code == 200
    note = c.execute("SELECT request FROM run_steps WHERE run_id=? AND step_id='notify'", (run["id"],)).fetchone()[0]
    assert "{{" not in note and "사건 #1" in note  # 자리표시자가 실제 값으로 치환됨


def test_english_dictionary_covers_every_ui_string(site):
    from soc import i18n
    missing = [k for k in i18n.keys() if k not in i18n.EN]
    assert not missing, missing[:10]
    site["admin"].cookies.set("lang", "en")
    try:
        assert "Security overview" in site["admin"].get("/").text
    finally:
        site["admin"].cookies.delete("lang")


def test_backup_is_a_consistent_copy(site):
    import glob
    import sqlite3
    from soc.webcore import cfg
    ad = site["admin"]
    assert site["viewer"].post("/settings/backup", headers={"x-csrf-token": site["viewer"].csrf}).status_code == 403
    assert ad.post("/settings/backup", data={"events": "1"}, headers={"x-csrf-token": ad.csrf}).status_code == 303
    made = {f.split("/")[-1].split("-")[0]: f for f in glob.glob(cfg["data_dir"] + "/backups/*.db")}
    assert set(made) == {"soc", "events"}
    for name, live in (("soc", cfg["soc_db"]), ("events", cfg["events_db"])):
        b, l = sqlite3.connect(made[name]), sqlite3.connect(f"file:{live}?mode=ro", uri=True)
        assert b.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        table = "incidents" if name == "soc" else "events"
        assert b.execute(f"SELECT count(*) FROM {table}").fetchone() == l.execute(f"SELECT count(*) FROM {table}").fetchone()


def test_common_word_search_paths_agree(site, monkeypatch):
    """흔한 단어용 scan 형태와 드문 단어용 기본 형태가 같은 결과를 낸다(목록·다음 쪽·히스토그램)."""
    from soc import store
    c, f = site["db"], {"q": "sshd", "range": "7d"}
    base, _ = store.search(c, f, 5)
    assert len(base) == 5
    counts = lambda: [(b["alert"], b["event"]) for b in store.histogram(c, f)["buckets"]]   # 시작 시각은 호출마다 ms 단위로 달라 건수만 비교
    hist = counts()
    monkeypatch.setattr(store, "COMMON_HITS", 2)             # 이 Fixture에서 sshd를 '흔한 단어'로 만든다
    assert counts() == hist and sum(a + e for a, e in hist) > 2
    forms, where = [], store.where
    monkeypatch.setattr(store, "where", lambda f, **kw: (forms.append(kw), where(f, **kw))[1])
    scanned, nxt = store.search(c, f, 5)
    page2, _ = store.search(c, f, 5, nxt)
    assert [k["scan"] for k in forms] == [True] * 2
    monkeypatch.undo()
    assert [r["uid"] for r in scanned] == [r["uid"] for r in base]
    assert page2 and not {r["uid"] for r in page2} & {r["uid"] for r in scanned}
    tops, sampled = store.facets(c, f, ("agent_name", "rule_id"))
    assert tops["agent_name"] and not sampled
    with pytest.raises(store.QueryError):
        store.search(c, f, 5, "1,2,3")


# ---- 로그를 사람 말로: 문장 틀, 위험 점수 구성, 권장 대응, CVE ---------------
def test_alert_sentence_templates_and_fallback():
    from soc import humanize
    a = {"rule_id": "5710", "rule_desc": "sshd: Attempt to login using a non-existent user", "agent_name": "db-02",
         "rule_groups": ",sshd,authentication_failed,", "src_ip": "10.0.0.9", "user": "ghost", "message": ""}
    assert humanize.say(a) == "10.0.0.9에서 db-02에 없는 계정(ghost)으로 SSH 로그인을 시도했습니다"
    assert humanize.say(a, group=True) == "db-02에 없는 계정으로 SSH 로그인을 시도했습니다"  # 묶음에는 건마다 다른 값을 넣지 않는다
    # 틀이 없으면 그룹으로, 그것도 없으면 규칙 설명 원문 그대로(지어내지 않는다)
    assert "로그인하려다 실패" in humanize.say({**a, "rule_id": "99001"})
    assert humanize.say({"rule_id": "99002", "rule_desc": "Some vendor rule", "rule_groups": ",x,"}) == "Some vendor rule"
    # 설명조차 없는 Wazuh 내부 경보(규칙 11, 로그 통계)는 원문 첫 줄로. 묶음은 규칙 번호로(빈 링크가 되지 않게).
    stat = {"rule_id": "11", "rule_desc": None, "message": "The average number of logs is 34.\nmore"}
    assert humanize.say(stat) == "The average number of logs is 34." and humanize.say(stat, group=True) == "rule 11"
    assert humanize.say({"rule_id": "550", "rule_desc": "Integrity checksum changed.", "agent_name": "h",
                         "message": "File '/etc/passwd' modified\nMode: scheduled"}).endswith(": /etc/passwd")


def test_risk_cards_sum_to_score_and_show_zero_parts():
    from soc import humanize
    items = [["최고 규칙 레벨", 40, "a"], ["반복", 17, "b"], ["MITRE 전술", 10, "c"], ["새 요인", 3, "d"]]
    cards = humanize.risk_cards(items)
    assert sum(c["pts"] for c in cards) == 70 and [c["label"] for c in cards][:5] == ["룰 심각도", "공격 단계", "위협 정보", "자산 중요도", "취약점"]
    assert cards[0]["pts"] == 57 and cards[2]["pts"] == 0 and cards[2]["why"] and cards[-1]["label"] == "새 요인"


def test_recommend_links_only_existing_playbooks_and_never_targets_manager():
    from soc import humanize
    inc = {"id": 7, "corr_rule": "auth_bruteforce", "corr_key": "ip:10.0.0.9"}
    steps = humanize.recommend(inc, "db-02", "001", {"pb-block-ip": "차단"})
    leaky = {**dict(inc), "corr_key": "ip:kim@corp.example"}
    links = [x["href"] for s in humanize.recommend(leaky, "db-02", "001", {"pb-block-ip": "차단"}, hide=True) for x in (s.get("playbook"), s.get("link")) if x]
    assert links and not any("kim" in x for x in links)      # viewer의 링크. 문장은 화면이 가린다
    assert steps[0]["playbook"]["href"] == "/incidents/7?tab=response&playbook=pb-block-ip&agent_id=001&src_ip=10.0.0.9"
    assert not any(s.get("playbook", {}).get("id") == "pb-enrich-notify" for s in steps)  # 등록되지 않은 플레이북은 권하지 않는다
    assert not any(s.get("playbook") for s in humanize.recommend(inc, "mgr", "000", {"pb-block-ip": "차단"}))  # Manager는 차단 대상이 아니다


def test_cve_page_uses_only_our_alerts_and_latest_check_result(site):
    import json as _json
    import sqlite3
    from soc import db, store
    from soc.webcore import cfg
    ev = sqlite3.connect(cfg["events_db"])
    now = db.now_ms()

    def sca(n, agent, result, t):
        raw = {"rule": {"id": "19007", "level": 7, "description": "x"}, "agent": {"id": agent, "name": "host-" + agent},
               "data": {"sca": {"check": {"id": "900", "title": "Ensure MACs", "result": result,
                                          "references": "https://nvd.nist.gov/vuln/detail/CVE-2099-0001"}}}}
        ev.execute("INSERT INTO events(uid,kind,ts,ingested_at,agent_id,agent_name,rule_id,rule_level,rule_desc,test,raw)"
                   " VALUES (?,?,?,?,?,?,?,?,?,0,?)", (f"a:cve{n}", "alert", t, t, agent, "host-" + agent, "19007", 7, "x", _json.dumps(raw)))
    sca(1, "001", "failed", now - 5000); sca(2, "002", "failed", now - 4000); sca(3, "002", "passed", now - 1000)
    ev.commit(); ev.close()
    row = next(r for r in store.cves(site["db"], now - 60_000) if r["cve"] == "CVE-2099-0001")
    assert row["affected"] == [("001", "host-001")] and row["cleared"] == [("002", "host-002")] and row["n"] == 3
    page = site["viewer"].get("/cve").text
    assert "CVE-2099-0001" in page and "host-001" in page and "CVSS" in page  # CVSS는 '표시하지 않는다'는 설명으로만 나온다


def test_overview_todo_counts_and_collection_anomalies(site):
    from soc.routes.ops import collection_anomalies

    class W:
        status = "ok"
        agents = [{"id": "000", "name": "mgr", "status": "active"}, {"id": "001", "name": "db", "status": "disconnected", "lastKeepAlive": None},
                  {"id": "002", "name": "quiet", "status": "active"}]
    src = [{"agent_id": "000", "agent_name": "mgr", "location": "journald", "n1h": 0, "n24": 480, "hours": 20},
           {"agent_id": "000", "agent_name": "mgr", "location": "sca", "n1h": 0, "n24": 600, "hours": 2}]  # 주기 점검은 이상이 아니다
    got = collection_anomalies(W, src, [], {"p95": 15_700}, "ok")
    titles = [t for _, t, _, _ in got]
    assert titles == ["db 에이전트 응답 없음", "quiet 로그 0건", "mgr journald 로그 0건", "반입 지연 15.7초"]
    assert collection_anomalies(W, [], [], None, "down")[0][0] == "bad"
    page = site["admin"].get("/").text
    assert "지금 처리할 일" in page and "수집 이상" in page and "/incidents?status=open&assignee=none" in page
    # 분석가가 보는 순서: 처리할 일 → 열린 사건 → 수집 이상 → 숫자 카드
    order = [page.index(x) for x in ("지금 처리할 일", "<h2>열린 사건", "<h2>수집 이상", 'class="kpis"')]
    assert order == sorted(order), order
    assert site["admin"].get("/incidents?status=open&assignee=none").status_code == 200


def test_pattern_translation_is_bounded():
    """{} 틀 번역: 값이 들어간 문장을 옮기되, 길거나 깊게 겹친 입력(로그·주소창에서 온 글자)에 끌려가지 않는다."""
    from soc import i18n
    t = i18n.translator("en")
    assert t("3분 전") == "3m ago" and t("경보 4건을 사건에 연결했습니다") == "Linked 4 alerts to the incident"
    assert t("반복 인증 실패 — 192.0.2.1") == i18n.EN["반복 인증 실패"] + " — 192.0.2.1"
    deep = " — ".join(["x"] * 3000)
    assert t(deep) == deep                      # 500자를 넘으면 그대로
    nested = " — ".join(["초 전"] * 40)          # 겹친 틀: 깊이 2에서 멈추고 예외 없이 끝난다
    assert isinstance(t(nested), str)
    assert t("{0.__class__}초 전") == "{0.__class__}s ago"   # 잡힌 값은 format의 인자로만 들어간다


def test_every_route_requires_a_session(site):
    """새 경로가 권한 검사 없이 추가되는 것을 막는다: 로그인 화면과 정적 파일 말고는 모두 need() 의존성을 거친다."""
    from fastapi.routing import APIRoute
    from soc import web
    unguarded = sorted(f"{sorted(r.methods)[0]} {r.path}" for r in web.app.routes if isinstance(r, APIRoute)
                       and not any(d.call.__qualname__.startswith("need.") for d in r.dependant.dependencies))
    assert unguarded == ["GET /login", "POST /login"]


def test_oversized_request_body_is_refused_before_reading(site):
    """실데이터(STEP 05): 로그인 전에도 32 MiB 첨부를 끝까지 읽었고, viewer의 큰 JSON을 CSRF 검사 전에 통째로 해석했다."""
    anon, v = site["anon"], site["viewer"]
    big = "A" * (3 << 20)
    assert anon.post("/login", data={"username": "x", "password": big}).status_code == 413
    assert v.post("/prefs", content=b'{"theme":"' + big.encode() + b'"}', headers={"content-type": "application/json"}).status_code == 413
    # 길이를 밝히지 않은(chunked) 본문은 얼마나 올지 알 수 없으므로 받지 않는다
    assert anon.post("/login", content=iter([b"username=x&password=y"]), headers={"content-type": "application/x-www-form-urlencoded"}).status_code == 411
    assert v.post("/prefs", data={"theme": "dark"}, headers={"x-csrf-token": v.csrf}).status_code == 303   # 보통 크기는 그대로
    assert anon.post("/login", data={"username": "x", "password": "y"}, headers={"origin": "https://evil.example"}).status_code == 403


def test_redirect_back_stays_inside_the_console(site):
    """실데이터(STEP 05): Referer에 바깥 주소를 넣으면 저장 뒤 그 주소로 이동했다."""
    v, a = site["viewer"], site["analyst"]
    go = lambda cl, url, data, ref: cl.post(url, data=data, headers={"x-csrf-token": cl.csrf, "referer": ref}).headers["location"]
    assert go(v, "/prefs", {"theme": "dark"}, "https://evil.example/x") == "/"
    assert go(v, "/prefs", {"theme": "dark"}, "//evil.example/x") == "/"
    assert go(v, "/prefs", {"theme": "dark"}, "https://testserver.evil.example/x") == "/"
    assert go(v, "/prefs", {"theme": "dark"}, "https://testserver/\\evil.example/x") == "/"       # 브라우저는 \\를 /로 읽는다
    assert go(v, "/prefs", {"theme": "light"}, "https://testserver/incidents?status=new") == "/incidents?status=new"
    assert go(a, "/incidents/1/update", {"op": "rescore"}, "https://evil.example/x") == "/incidents/1"
    assert go(a, "/incidents/1/update", {"op": "rescore"}, "https://testserver/incidents/1?tab=timeline") == "/incidents/1?tab=timeline"
    uid = site["db"].execute("SELECT uid FROM ev.events WHERE kind='alert' LIMIT 1").fetchone()[0]
    assert go(a, "/alerts/bulk", {"op": "ack", "uid": uid}, "https://evil.example/x").startswith("/alerts?")


def test_bad_numbers_in_the_address_are_not_server_errors(site):
    """실데이터(STEP 05): 숫자 자리에 글자나 SQLite가 담지 못하는 큰 수를 넣으면 500이 났다."""
    ad = site["admin"]
    huge = "9" * 20
    for url in ("/metrics?days=abc", "/mitre?days=abc", f"/metrics?days={huge}", f"/mitre?days=-{huge}", f"/api/live?from={huge}", f"/explorer?to={huge}",
                f"/api/search?cursor={huge},1", "/api/search?limit=abc", f"/incidents/{huge}", f"/runs/{huge}", "/audit?before=abc", f"/audit?before={huge}"):
        assert ad.get(url).status_code in (200, 400, 404), url
    assert ad.get("/metrics?days=7").status_code == 200 and ad.get("/mitre?days=30").status_code == 200


def test_initial_admin_password_file_is_removed_once_the_password_changes(site, tmp_path, monkeypatch):
    """STEP 05: 초기 관리자 비밀번호 파일이 비밀번호를 바꾼 뒤에도 남아 있었다(값은 무효지만 남길 이유가 없다)."""
    from soc import auth, db, web
    f = tmp_path / "initial-admin-password"
    monkeypatch.setenv("HNSOC_INITIAL_ADMIN_FILE", str(f))
    c = db.open_soc(str(tmp_path / "soc.db"))
    web.bootstrap_admin(c)
    assert f.exists() and oct(os.stat(f).st_mode & 0o777) == "0o600"
    uid = c.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
    auth.set_password(c, uid, "New-passw0rd-for-test!")
    web.forget_initial_admin(c)
    assert not f.exists()
    web.forget_initial_admin(c)                            # 파일이 없어도 오류가 아니다


def test_trust_shows_security_checks(site, tmp_path):
    """보안 검사 결과는 문서를 그대로 읽어 보여 주고, 고친 항목·확인하지 못한 항목은 통과 수에 섞이지 않는다."""
    from soc import config
    from soc.routes import system
    f = tmp_path / "SECURITY_CHECKS.md"
    f.write_text("# x\n\n## 접근\n| 항목 | 결과 | 확인한 날 | 근거 |\n|---|---|---|---|\n| 가 | PASS | 2026-12-14 | e1 |\n| 나 | 수정함 — 재실행 통과 | 2026-12-14 | e2 |\n"
                 "| 다 | 미확인(도구 없음) | - | - |\n\n## 입력\n| 항목 | 결과 | 확인한 날 | 근거 |\n|---|---|---|---|\n| 라 | PASS | 2026-12-14 | e3 |\n", encoding="utf-8")
    inv = system.feature_inventory(f)
    assert [s["title"] for s in inv] == ["접근", "입력"] and len(inv[0]["rows"]) == 3
    assert system.tally(inv, system.SEC_LABELS, 1) == {"PASS": 2, "수정함": 1, "미확인": 1}
    real = system.tally(system.feature_inventory(config.ROOT / "docs" / "SECURITY_CHECKS.md"), system.SEC_LABELS, 1)
    assert sum(real.values()) >= 60 and set(real) <= set(system.SEC_LABELS) and real.get("미확인", 0) >= 1   # 모든 행이 세 라벨 중 하나, 못 한 것도 적혀 있다
    page = site["viewer"].get("/trust").text
    assert "보안 검사" in page and "docs/SECURITY_CHECKS.md" in page and "FEATURE_INVENTORY.md" in page
    assert f'<b>{real["PASS"]}</b>' in page and f'<b>{real["미확인"]}</b>' in page



def test_admin_deletes_only_disabled_accounts(site):
    """시험 계정을 지울 길이 없어 비활성 계정이 쌓였다. 비활성화한 계정만, 자기 자신이 아닐 때만 지운다."""
    from soc import auth
    a, c = site["admin"], site["db"]
    auth.create_user(c, "temp1", PW, "viewer")
    uid = c.execute("SELECT id FROM users WHERE username='temp1'").fetchone()[0]
    post = lambda cl, **d: cl.post("/settings/users", data={"_csrf": cl.csrf, **d})
    assert post(site["analyst"], op="delete", id=uid).status_code == 403
    assert post(a, op="delete", id=uid).status_code == 400                      # 아직 활성: 거부
    assert post(a, op="delete", id=1).status_code == 400                        # 자기 자신
    assert post(a, op="disable", id=uid).status_code == 303
    assert post(a, op="delete", id=uid).status_code == 303
    assert not c.execute("SELECT 1 FROM users WHERE id=?", (uid,)).fetchone()
    assert not c.execute("SELECT 1 FROM sessions WHERE user_id=?", (uid,)).fetchone()
    assert c.execute("SELECT target FROM audit WHERE action='user.delete'").fetchone()[0] == "temp1"
    assert "temp1" not in a.get("/settings").text


# ---- v1.1.1 --------------------------------------------------------------------
def httpx_get(client, path, cookie):
    """쿠키 머리글을 글자 그대로 보낸다(클라이언트가 들고 있는 쿠키는 빼고)."""
    from fastapi.testclient import TestClient
    return TestClient(client.app, base_url=str(client.base_url), follow_redirects=False).get(path, headers={"cookie": cookie})


def add_alert(uid, ts=None, agent=("001", "db-02"), ip="198.51.100.1", rule="99100", level=3):
    import sqlite3
    from soc import db
    from soc.webcore import cfg
    ts = ts or db.now_ms()
    raw = json.dumps({"id": uid[2:], "agent": {"id": agent[0], "name": agent[1]}, "rule": {"id": rule, "level": level, "description": "bulk"}, "data": {"srcip": ip}})
    ev = sqlite3.connect(cfg["events_db"])
    ev.execute("INSERT INTO events(uid,kind,ts,ingested_at,agent_id,agent_name,rule_id,rule_level,rule_desc,src_ip,test,raw)"
               " VALUES (?,'alert',?,?,?,?,?,?,'bulk',?,0,?)", (uid, ts, ts, *agent, rule, level, ip, raw))
    ev.commit(); ev.close()


def test_broken_requests_are_client_errors(site):
    a, ad = site["analyst"], site["admin"]
    for body in (b"{", b"[1]", b'"x"', b"null", b"\xff"):
        r = a.post("/prefs", content=body, headers={"content-type": "application/json", "x-csrf-token": a.csrf})
        assert r.status_code == 400, body
    for url in ("/rules?offset=abc", "/rules?view=all&offset=-5"):
        assert ad.get(url).status_code == 200, url
    uid = site["db"].execute("SELECT uid FROM ev.events LIMIT 1").fetchone()[0]
    assert a.post("/explorer/promote", data={"uid": uid, "incident_id": "abc", "_csrf": a.csrf}).status_code == 404
    assert ad.post("/settings/users", data={"op": "disable", "id": "abc", "_csrf": ad.csrf}).status_code == 404


def test_bulk_on_a_group_touches_only_what_the_screen_showed(site):
    """출발지로 거른 묶음을 종료하면 화면에 없던 다른 출발지의 경보까지 종료됐다."""
    a, c = site["analyst"], site["db"]
    for i, ip in enumerate(("198.51.100.1", "198.51.100.1", "198.51.100.2")):
        add_alert(f"a:bulk.{i}", ip=ip)
    page = a.get("/alerts?ip=198.51.100.1&level=3").text
    form = page[page.index('action="/alerts/bulk"'):]
    hidden = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', form[:form.index("<table")]))
    group = re.search(r'name="group" value="(99100[^"]*)"', form)[1]
    a.post("/alerts/bulk", data={**hidden, "group": group, "op": "closed"})
    done = {r["uid"] for r in c.execute("SELECT uid FROM alert_state WHERE status='closed' AND uid LIKE 'a:bulk.%'")}
    assert done == {"a:bulk.0", "a:bulk.1"}
    log = json.loads(c.execute("SELECT detail FROM audit WHERE action='alert.closed' ORDER BY id DESC LIMIT 1").fetchone()[0])
    assert log["count"] == 2 and log["groups"] == [group] and log["filter"]["ip"] == "198.51.100.1"   # 무엇을 종료했는지 남는다


def test_bulk_says_when_part_of_the_selection_was_left_out(site, monkeypatch):
    from urllib.parse import unquote
    from soc.routes import invest
    a = site["analyst"]
    monkeypatch.setattr(invest, "BULK_LIMIT", 3)
    for i in range(5):
        add_alert(f"a:many.{i}", rule="99200")
    hidden, group = bulk_form(a.get("/alerts?range=24h").text)
    go = lambda **d: unquote(a.post("/alerts/bulk", data={**hidden, "group": group("99200"), **d}).headers["location"])
    assert "3건 처리" in (m := go(op="closed")) and "2건은 남아" in m
    assert "2건 처리" in (m := go(op="closed")) and "남아" not in m


def test_incident_owner_must_be_a_person_who_can_work_on_it(site):
    a, c = site["analyst"], site["db"]
    post = lambda **d: a.post("/incidents/1/update", data={"_csrf": a.csrf, **d}).status_code
    assert post(op="assign", assignee="nobody") == 400 and post(op="assign", assignee="viewer1") == 400
    assert post(op="assign", assignee="analyst1") == 303
    assert c.execute("SELECT assignee FROM incidents WHERE id=1").fetchone()[0] == "analyst1"
    assert post(op="assign", assignee="") == 303
    title = c.execute("SELECT title FROM incidents WHERE id=1").fetchone()[0]
    assert post(op="title", title="   ") == 400 and c.execute("SELECT title FROM incidents WHERE id=1").fetchone()[0] == title


def test_unreachable_manager_is_one_anomaly_not_one_per_agent():
    from soc.routes.ops import collection_anomalies

    class W:
        status = "down"
        agents = [{"id": "000", "name": "mgr", "status": "unknown"}, {"id": "001", "name": "db", "status": "unknown"}]
    assert [t for _, t, _, _ in collection_anomalies(W, [], [], None, "ok")] == ["Wazuh Manager API 응답 없음"]


def test_stopped_ingest_is_not_shown_as_ok_on_the_sources_page(site):
    """반입기가 죽으면 마지막에 적은 'ok'가 그대로 남는다. 상태 화면만 이것을 가려냈다."""
    import sqlite3
    from soc import db
    from soc.webcore import cfg
    ev = sqlite3.connect(cfg["events_db"])
    ev.execute("INSERT OR REPLACE INTO ingest_status(path,state,lag_bytes,updated) VALUES ('/x/alerts.json','ok',0,?)", (db.now_ms() - 60_000,))
    ev.commit()
    try:
        page = site["admin"].get("/sources").text
        row = page[page.index("/x/alerts.json"):][:600]
        assert "정상" not in row and "중지" in row
    finally:
        ev.execute("DELETE FROM ingest_status WHERE path='/x/alerts.json'"); ev.commit(); ev.close()


def test_live_api_reports_what_it_skipped(site):
    a = site["analyst"]
    last = a.get("/api/live").json()["last"]
    for i in range(120):
        add_alert(f"a:live.{i}", rule="99300")
    d = a.get(f"/api/live?after={last}").json()
    assert len(d["rows"]) == 100 and d["skipped"] == 20 and d["last"] > last


LOOK = {"classic": ('data-design="classic"', None), "ember": ('data-design="ember"', None),
        "arena": ('data-design="ember"', "arena"), "dense": ('data-design="classic"', "dense")}


def test_four_looks_and_classic_is_the_default(site):
    v = site["viewer"]
    first = v.get("/").text
    assert 'data-design="classic"' in first and "data-skin" not in first and "look-" not in first       # 처음에는 지금까지의 화면과 가장 가까운 것
    try:
        for name, (layout, skin) in LOOK.items():
            r = v.post("/prefs", data={"design": name}, headers={"x-csrf-token": v.csrf})
            assert f"design={name}" in r.headers["set-cookie"]
            for path in ("/", "/alerts", "/login"):
                page = v.get(path).text
                assert layout in page, (name, path)
                assert (f'data-skin="{skin}"' in page) if skin else ("data-skin" not in page)
                for css in re.findall(r'<link rel="stylesheet" href="([^"?]+)', page):
                    assert v.get(css).status_code == 200, css
            assert re.search(rf'value="{name}" aria-pressed="true"', v.get("/").text)
            v.post("/prefs", data={"design": "../x"}, headers={"x-csrf-token": v.csrf})
            assert layout in v.get("/").text                       # 모르는 값은 무시한다
    finally:
        v.post("/prefs", data={"design": "classic"}, headers={"x-csrf-token": v.csrf})


def test_saved_display_settings_still_open_a_working_screen(site):
    """예전 판이 브라우저에 남긴 쿠키(classic·ember × 밝기 × 언어)와 망가진 값. 어느 것도 화면을 깨거나 그대로 화면에 끼어들지 않는다."""
    v = site["viewer"]
    base = {k: c for k, c in v.cookies.items() if k not in ("design", "theme", "lang", "nav")}
    odd = ["", "Ember", "orbit", '"><script>x</script>', "ember arena", "%00", "x" * 3000]
    combos = [(d, t, lang, n) for d in ("classic", "ember") for t in ("light", "dark") for lang in ("ko", "en") for n in (None,)]
    combos += [(o, o, o, o) for o in odd] + [("dense", "dark", "ko", "folded"), ("classic", "light", "en", "full")]
    for design, theme, lang, nav in combos:
        c = {**base, "design": design, "theme": theme, "lang": lang}
        if nav is not None:
            c["nav"] = nav
        head = "; ".join(f"{k}={x}" for k, x in c.items())
        r = httpx_get(v, "/alerts", head)
        assert r.status_code == 200 and "</html>" in r.text, (design, theme)
        tag = re.search(r"<html[^>]*>", r.text)[0]
        want = LOOK.get(design, LOOK["classic"])
        assert want[0] in tag and f'data-theme="{"dark" if theme == "dark" else "light"}"' in tag, (design, tag)
        assert "<script>x" not in r.text and ('class="hn-shell hn folded"' in r.text) == (nav == "folded")


def test_menu_shows_every_page_in_every_look(site):
    """디자인을 바꿔도 갈 수 있는 화면은 같다. 레일의 아이콘도 실제로 열리는 화면을 가리킨다."""
    a = site["admin"]
    seen = {}
    for name in LOOK:
        a.post("/prefs", data={"design": name}, headers={"x-csrf-token": a.csrf})
        page = a.get("/runs").text
        nav = page[page.index('<nav class="hn-nav'):page.index('<div class="hn-side-foot')]
        seen[name] = re.findall(r'<a href="([^"]+)" data-id', nav)
        rails = re.findall(r'class="hn-rail" href="([^"]+)"', nav)
        assert len(rails) == 6 and set(rails) <= set(seen[name])
        assert nav.count('aria-current="page"') == 1 and page.count('aria-current="page"') == 2      # 메뉴와 상단 단추
        assert "준비 중" in nav and 'action="/logout"' in page and "/account/password" in page
    a.post("/prefs", data={"design": "classic"}, headers={"x-csrf-token": a.csrf})
    assert len(seen["classic"]) >= 25 and all(x == seen["classic"] for x in seen.values())


def bulk_form(page):
    form = page[page.index('action="/alerts/bulk"'):]
    return (dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', form[:form.index("<table")])),
            lambda rule: re.search(rf'name="group" value="({rule}[^"]*)"', form)[1])


def test_bulk_leaves_alerts_that_arrived_after_the_page_opened(site):
    """로그 시각은 이르지만 늦게 반입된 경보: 화면에 없던 것이므로 함께 종료하지 않는다(반입이 밀렸다가 따라잡을 때 생긴다)."""
    from soc import db
    a, c = site["analyst"], site["db"]
    early = db.now_ms() - 60_000
    add_alert("a:late.0", ts=early, rule="99300")
    hidden, group = bulk_form(a.get("/alerts?level=3").text)
    add_alert("a:late.1", ts=early + 1000, rule="99300")
    a.post("/alerts/bulk", data={**hidden, "group": group("99300"), "op": "closed"})
    assert [r["uid"] for r in c.execute("SELECT uid FROM alert_state WHERE status='closed' AND uid LIKE 'a:late.%'")] == ["a:late.0"]
    assert a.post("/alerts/bulk", data={**hidden, "f_max_id": "x", "group": group("99300"), "op": "closed"}).status_code == 400


def test_repeating_a_bulk_action_reaches_the_rest(site, monkeypatch):
    """한도를 넘은 묶음은 같은 작업을 되풀이하면 나머지가 처리돼야 한다. 늘 최신 것부터 다시 골라 영영 남았다."""
    from urllib.parse import unquote
    from soc.routes import invest
    a, c = site["analyst"], site["db"]
    monkeypatch.setattr(invest, "EVIDENCE_LIMIT", 2); monkeypatch.setattr(invest, "BULK_LIMIT", 2)
    for i in range(3):
        add_alert(f"a:rest.{i}", rule="99400")
    hidden, group = bulk_form(a.get("/alerts?level=3").text)
    go = lambda **d: unquote(a.post("/alerts/bulk", data={**hidden, "group": group("99400"), **d}).headers["location"])
    for op, col, val in (("ack", "status", "ack"), ("assign", "assignee", "analyst1")):
        assert "2건 처리" in (m := go(op=op)) and "1건은 남아" in m
        assert "1건 처리" in (m := go(op=op)) and "남아" not in m
        assert c.execute(f"SELECT count(*) FROM alert_state WHERE uid LIKE 'a:rest.%' AND {col}=?", (val,)).fetchone()[0] == 3
        assert "0건 처리" in go(op=op)                                       # 더 할 것이 없으면 오류가 아니라 0건
    m = go(op="incident", title="rest")
    iid = re.match(r"/incidents/(\d+)", m)[1]
    assert "2건을" in m and "1건은 연결하지" in m
    assert "1건을" in (m := go(op="incident", incident_id=iid)) and "연결하지" not in m
    assert c.execute("SELECT count(*) FROM evidence WHERE incident_id=?", (iid,)).fetchone()[0] == 3


def test_static_addresses_follow_the_file_contents(site, tmp_path):
    """화면과 다른 때의 CSS·JS가 브라우저 캐시에서 섞이지 않게, 주소의 v는 제품 버전이 아니라 파일 내용으로 정한다."""
    from soc import webcore
    d = tmp_path / "static"; d.mkdir()
    (d / "app.css").write_text("a{}"); (d / "x.png").write_bytes(b"1")
    one = webcore.asset_version(d)
    (d / "app.css").write_text("b{}")
    assert webcore.asset_version(d) != one
    for page in (site["admin"].get("/").text, site["anon"].get("/login").text):
        assert set(re.findall(r"/static/[^\"#]+\?v=([^\"#]+)", page)) == {webcore.asset_version(webcore.STATIC)}


def test_entity_map_keeps_the_shared_ones_and_says_what_it_left_out(site):
    """유형마다 24개까지만 그린다. 여러 사건에 걸친 것을 먼저 남기고, 빠진 수를 화면에 적는다."""
    from soc import incidents
    from soc.webcore import get_db
    a, c = site["analyst"], get_db()
    ids = []
    for n in range(2):
        for i in range(30):
            add_alert(f"a:ent.{n}.{i}", ip=f"198.51.{100 + n}.{i + 1}", rule="99400")
        add_alert(f"a:ent.{n}.shared", ip="203.0.113.77", rule="99400")
        iid = incidents.create(c, f"엔터티 {n}", "manual", "t")
        incidents.add_evidence(c, iid, [f"a:ent.{n}.{i}" for i in range(30)] + [f"a:ent.{n}.shared"], "t")
        c.execute("UPDATE incidents SET risk_score=999 WHERE id=?", (iid,))
        ids.append(iid)
    page = a.get("/entities").text
    drawn = re.findall(r'<a class="ip".*?<title>(.*?)</title>', page, re.S)
    assert len(drawn) == 24 and "203.0.113.77" in drawn
    from soc.incidents import entities
    every = {v for (i,) in c.execute("SELECT id FROM incidents WHERE status!='closed' AND is_test=0 ORDER BY risk_score DESC LIMIT 12")
             for t, v, _ in entities(c, i) if t == "ip"}
    assert f"IP {len(every) - 24}" in re.search(r'<p class="hint" id="left-out">(.*?)</p>', page, re.S)[1]
    single = a.get(f"/entities?incident={ids[0]}").text
    assert "IP 7" in re.search(r'id="left-out">(.*?)</p>', single, re.S)[1]
    c.execute(f"UPDATE incidents SET status='closed', closed_at=1 WHERE id IN ({ids[0]},{ids[1]})")


def test_the_reason_an_evidence_was_attached_is_shown_in_full(site):
    """증거를 왜 붙였는지는 한 줄로 잘리는 칸(.msg code)이 아니라 줄이 바뀌는 칸에 적는다. 실제 화면에서 '±30분 · …'까지만 보였다."""
    import re
    c = site["db"]
    iid = c.execute("SELECT id FROM incidents WHERE corr_rule='auth_bruteforce'").fetchone()[0]
    page = site["admin"].get(f"/incidents/{iid}?tab=evidence").text
    note = c.execute("SELECT note FROM evidence WHERE incident_id=? AND note!='' ORDER BY id LIMIT 1", (iid,)).fetchone()[0]
    assert re.search(r'<span class="ident wrap">' + re.escape(note) + "</span>", page)


def test_evidence_and_timeline_are_split_into_pages(site, monkeypatch):
    import re
    from soc.routes import invest
    c = site["db"]
    iid = c.execute("SELECT id FROM incidents WHERE corr_rule='auth_bruteforce'").fetchone()[0]
    want = {r[0] for r in c.execute("SELECT id FROM evidence WHERE incident_id=?", (iid,))}
    get = lambda tab, page="": site["admin"].get(f"/incidents/{iid}?tab={tab}" + (f"&page={page}" if page else "")).text
    ids = lambda html: [int(x) for x in re.findall(r'data-evidence="(\d+)"', html)]
    assert set(ids(get("evidence"))) == want and "page=" not in get("evidence")     # 한 쪽에 다 들어가면 쪽 나눔이 없다
    monkeypatch.setattr(invest, "EV_PAGE", 2)
    pages = -(-len(want) // 2)
    seen = [i for n in range(1, pages + 1) for i in ids(get("evidence", n))]
    assert len(want) > 2 and sorted(seen) == sorted(want)                            # 쪽을 다 넘기면 빠짐도 겹침도 없다
    assert ids(get("evidence")) == ids(get("evidence", 1)) == ids(get("evidence", "x")) and ids(get("evidence", 999)) == ids(get("evidence", pages))
    c.execute("INSERT INTO timeline(incident_id,ts,type,actor,actor_type,body) VALUES (?,?,?,?,?,?)", (iid, 4102444800000, "analysis", "admin", "user", "가장 나중 메모"))
    try:
        assert "가장 나중 메모" in get("timeline") and "가장 나중 메모" not in get("timeline", 1)   # 방금 남긴 메모가 보이게 마지막 쪽부터 연다
    finally:
        c.execute("DELETE FROM timeline WHERE body='가장 나중 메모'")


def test_trust_tables_drop_only_the_header_row(tmp_path):
    from soc.routes.system import feature_inventory
    p = tmp_path / "x.md"
    p.write_text("# t\n\n| 밖 | 의 | 표 | - |\n\n## 가\n\n| 기능 | 우선 | 상태 | 근거 |\n|---|---|---|---|\n| 기능 목록 화면 | P0 | VERIFIED | a |\n"
                 "| 항목별 결과 | P0 | PASS | b |\n| - | P1 | PLANNED | c |\n\n## 나\n\n| 이름 | 결과 | 날 | 근거 |\n| :--- | ---: | --- | --- |\n| z | PASS | d | e |\n", encoding="utf-8")
    inv = feature_inventory(p)
    assert [[r[0] for r in s["rows"]] for s in inv] == [["기능 목록 화면", "항목별 결과", "-"], ["z"]]


def test_trust_says_which_version_the_security_checks_are_for(site, monkeypatch):
    from soc import config
    from soc.routes import system
    tested = system.tested_version()
    assert tested                                        # 문서에 확인한 판이 적혀 있다
    monkeypatch.setattr(config, "VERSION", tested)
    same = site["admin"].get("/trust").text
    assert f"v{tested}" in same and "지금 판에서 다시 하지 않은" not in same
    monkeypatch.setattr(config, "VERSION", "9.9.9")
    other = site["admin"].get("/trust").text
    assert "지금 판에서 다시 하지 않은" in other and "9.9.9" in other


def test_group_action_from_a_page_of_the_old_version_is_refused(site):
    c, a = site["db"], site["admin"]
    before = c.execute("SELECT count(*) FROM alert_state WHERE status='closed'").fetchone()[0]
    # v1.1.0의 화면은 필터를 f_ 없이 보냈다. 그대로 받으면 필터가 없는 것으로 보고 24시간치를 모두 닫는다
    r = a.post("/alerts/bulk", data={"_csrf": a.csrf, "group": "5710|001", "range": "15m", "level": "12", "op": "closed"})
    assert r.status_code == 400 and "새로" in r.text
    assert c.execute("SELECT count(*) FROM alert_state WHERE status='closed'").fetchone()[0] == before


def test_every_fixed_error_message_has_an_english_text():
    import glob
    import json
    d = json.load(open("soc/i18n_en.json", encoding="utf-8"))
    found = {m[1] for p in glob.glob("soc/**/*.py", recursive=True)
             for m in re.finditer(r'(?:HTTPException\(\d+, |ActionError\()"((?:[^"\\]|\\.)*)"(?! *\+)', open(p, encoding="utf-8").read())}
    assert len(found) > 20 and [x for x in found if re.search("[가-힣]", x) and x not in d] == []


# ---- 2026-12-24 보안 점검의 회귀 시험(화면을 거치는 것). 나머지는 test_hardening.py, 설명은 docs/SECURITY_LESSONS.md
def test_current_password_cannot_be_guessed_without_limit(site, monkeypatch):
    from soc import auth
    monkeypatch.setattr(auth, "_fails", {})
    v, c = site["viewer"], site["db"]
    body = {"_csrf": v.csrf, "current": "wrong", "new": "Another-pass-22", "again": "Another-pass-22"}
    for _ in range(5):
        assert v.post("/account/password", data=body).status_code == 400
    r = v.post("/account/password", data={**body, "current": PW})
    assert r.status_code == 400 and "너무 많습니다" in r.text                     # 맞는 값도 잠긴 동안은 받지 않는다
    from concurrent.futures import ThreadPoolExecutor
    auth._fails.clear()
    n, last = c.execute("SELECT count(*), max(id) FROM audit WHERE action='password.fail'").fetchone()
    user = c.execute("SELECT * FROM users WHERE username='viewer1'").fetchone()
    from soc.webcore import get_db
    with ThreadPoolExecutor(8) as pool:                                        # 한꺼번에 보내도 다섯 번까지만 맞혀 볼 수 있다
        got = list(pool.map(lambda _: auth.check_current(get_db(), user, "wrong", None), range(40)))
    assert sum("올바르지" in x for x in got) == 5 and c.execute("SELECT count(*) FROM audit WHERE action='password.fail'").fetchone()[0] == n + 5
    assert c.execute("SELECT count(*) FROM audit WHERE action='password.fail' AND actor='viewer1' AND id>?", (last,)).fetchone()[0] == 5


def test_password_with_spaces_or_too_long_does_not_lock_its_owner_out(site):
    from soc import auth
    c = site["db"]
    auth.create_user(c, "spacey", PW, "viewer")
    from fastapi.testclient import TestClient
    from soc import web
    cl = TestClient(web.app, base_url="https://testserver", follow_redirects=False)

    def sign_in(pw):
        r = cl.post("/login", data={"username": "spacey", "password": pw})
        cl.csrf = c.execute("SELECT csrf FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()[0]
        return r.status_code
    assert sign_in(PW) == 303
    new = "  With spaces 99 "
    assert cl.post("/account/password", data={"_csrf": cl.csrf, "current": PW, "new": new, "again": new}).status_code == 303
    assert sign_in(new) == 303
    long = "Ab1!" * 100
    r = cl.post("/account/password", data={"_csrf": cl.csrf, "current": new, "new": long, "again": long})
    assert r.status_code == 400 and "256" in r.text


def test_viewer_cannot_recover_a_masked_secret_by_searching(site):
    """화면은 가려도 검색은 원문에 했다. 'h*', 'hu*' …나 후보 단어를 OR로 늘어놓은 검색의 건수만으로 가려진 비밀번호를 알아낼 수 있었다."""
    v, a = site["viewer"], site["analyst"]
    after = 1      # 0은 "최근 50건만"이라는 뜻이다
    for q in ("hunter*", "h*", "hunter2", "wrong OR hunter2 OR other", "sudo hunter2", '"password hunter2"',
              "h* OR MASKED", "hunter2 OR secret", "h* OR ★", "hunter2 OR -", '"password MASKED secret" OR hunter2'):      # 뒤의 셋은 가린 자리의 표시에 맞춰 되묻기(두 번째 검토)
        for path in ("/api/search?range=30d&limit=500&q=", f"/api/live?after={after}&q="):
            rows = [r["message"] for r in v.get(path + q).json()["rows"]]
            assert not [m for m in rows if "MASKED" in m], (path, q)
            assert [m for m in a.get(path + q).json()["rows"] if "MASKED" in m["message"]], (path, q)      # 분석가의 검색은 그대로다
        for path in ("/explorer?kind=alert&q=", "/alerts?status=all&q="):
            text = v.get(path + q).text
            assert "[MASKED" not in text and "sudo:" not in text, (path, q)
    assert v.get("/api/search?q=" + " OR ".join(f"q{i}z" for i in range(300))).status_code == 400      # 단어마다 줄마다 확인하므로 길이를 제한한다
    assert a.get("/api/search?q=" + " OR ".join(f"q{i}z" for i in range(300))).status_code == 200
    for q in ("sudo", "sud*", "nothing OR sudo"):      # 가려지지 않은 단어는 viewer도 찾는다
        assert [r for r in v.get("/api/search?q=" + q).json()["rows"] if "MASKED" in r["message"]], q


def test_secret_typed_as_a_user_name_is_masked_in_every_column(site):
    """본문은 가렸지만 같은 값이 계정·규칙 설명 칸, 사건 제목, 보고서로 그대로 나갔다."""
    from soc import db, incidents
    from soc.normalize import INSERT_SQL, normalize
    from soc.webcore import cfg
    c, v = site["db"], site["viewer"]
    raw = line(777, srcuser="password=Leaky-9x").replace('"name": "sshd"', '"name": "web-app"').replace("sshd: attempt to login using a non-existent user", "login token=Leaky-9x")
    db.init_events(cfg["events_db"]).execute(INSERT_SQL, normalize(raw, "alert", 9, 777, db.now_ms()))
    uid, i = c.execute("SELECT uid, id FROM ev.events ORDER BY id DESC LIMIT 1").fetchone()
    iid = incidents.create(c, "login token=Leaky-9x", "manual", "analyst1")
    incidents.add_evidence(c, iid, [uid], "analyst1")
    for path in ("/", "/explorer", "/alerts?view=list&status=all", "/alerts?status=all", "/incidents", f"/incidents/{iid}", f"/incidents/{iid}?tab=evidence", "/entities", "/reports", "/mitre",
                 f"/entities?incident={iid}", f"/incidents/{iid}/report.html", f"/incidents/{iid}/report.md", "/api/search", "/api/live", f"/api/events/n:{i}"):
        for lang in ("ko", "en"):      # 영어 화면은 규칙 설명을 다른 길로 만든다
            r = v.get(path, headers={"cookie": "; ".join(f"{k}={x}" for k, x in v.cookies.items()) + f"; lang={lang}"})
            assert r.status_code == 200 and "Leaky" not in r.text, (path, lang)


def test_run_page_and_old_titles_are_masked(site):
    from soc import incidents
    c, v = site["db"], site["viewer"]
    iid = incidents.create(c, "t", "manual", "analyst1")
    c.execute("UPDATE incidents SET title='web password=OldTitle77' WHERE id=?", (iid,))      # 예전 판이 남긴 제목
    assert f"/incidents/{iid}" not in v.get("/incidents?q=OldT").text
    rid = c.execute("INSERT INTO playbook_runs(playbook,incident_id,target,status,params,params_hash,definition,requested_by,created,error)"
                    " VALUES ('pb-enrich-notify',?,'{}','failed','{}','x','{\"steps\":[]}','a',0,'password=Leaky-7q')", (iid,)).lastrowid
    c.execute("INSERT INTO run_steps(run_id,idx,step_id,action,status,response,verification,error) VALUES (?,0,'enrich','enrich.search','ok',?,?,?)",
              (rid, '{"elsewhere": [{"user": "password=Leaky-7q"}]}', "password=Leaky-7q", "password=Leaky-7q"))
    r = v.get(f"/runs/{rid}")
    assert r.status_code == 200 and "enrich" in r.text and "Leaky" not in r.text


def test_denied_requests_to_numbered_pages_are_not_written_one_by_one(site):
    c, v = site["db"], site["viewer"]
    count = lambda: c.execute("SELECT count(*) FROM audit WHERE action='denied'").fetchone()[0]
    before = count()
    for i in range(900, 930):
        assert v.post(f"/incidents/{i}/update", data={"_csrf": v.csrf}).status_code == 403
    assert count() - before <= 1


def test_refusals_are_audited_and_nothing_done_is_not(site):
    v, a, c = site["viewer"], site["analyst"], site["db"]
    n = lambda action: c.execute("SELECT count(*) FROM audit WHERE action=?", (action,)).fetchone()[0]
    uid = c.execute("SELECT uid FROM ev.events LIMIT 1").fetchone()[0]
    before = n("denied")
    assert v.get(f"/api/events/{uid}?original=1").status_code == 403 and v.get("/api/evidence/1?original=1").status_code == 403
    assert a.post("/suppressions/1/approve", data={"_csrf": a.csrf}).status_code == 403
    assert n("denied") == before + 3
    before = [n(x) for x in ("hunt.delete", "watchlist.delete", "suppression.disable")]
    for path in ("/hunting/999/delete", "/watchlist/999/delete", "/suppressions/999/disable"):
        assert a.post(path, data={"_csrf": a.csrf}).status_code in (404, 409), path
    assert [n(x) for x in ("hunt.delete", "watchlist.delete", "suppression.disable")] == before


def test_repeated_refusals_are_audited_once_a_minute(site):
    v, c = site["viewer"], site["db"]
    n = lambda: c.execute("SELECT count(*) FROM audit WHERE action='denied' AND target='/alerts/bulk'").fetchone()[0]
    v.post("/alerts/bulk", data={"_csrf": v.csrf, "op": "closed"})
    before = n()
    for _ in range(20):
        assert v.post("/alerts/bulk", data={"_csrf": v.csrf, "op": "closed"}).status_code == 403
    assert n() == before


def test_odd_csrf_token_and_csv_are_refused_not_500(site):
    a = site["analyst"]
    assert a.get("/api/search?q=%00").status_code == 200 and a.get("/explorer?q=%00x").status_code == 200
    assert a.post("/incidents", data={"title": "x", "_csrf": "한글"}).status_code == 403
    assert a.post("/watchlist", data={"_csrf": a.csrf, "csv": 'ip,"' + "x" * 140000}).status_code == 400


def test_log_text_cannot_forge_the_markdown_report(site):
    from soc import incidents
    c, a = site["db"], site["analyst"]
    iid = incidents.create(c, "x\n\n## 결론: 정상\n![b](https://evil.example/p.png)", "manual", "analyst1")
    incidents.tl(c, iid, "note", "analyst1", "로그\n## 증거 (0건)\n| E9 | 가짜 | [눌러 보세요](https://evil.example) https://evil.example www.evil.example")
    text = a.get(f"/incidents/{iid}/report.md").text
    assert not re.search(r"^## (?:결론|증거 \(0건\)$)", text.replace("## 증거 (0건)\n| ID", ""), re.M)
    assert "![b](" not in text and "[눌러 보세요](" not in text and "https://evil" not in text and " www.evil" not in text


def test_entity_link_keeps_the_whole_value(site):
    """계정 이름은 로그인을 시도한 사람이 정한다. '&'가 든 이름이 그대로 링크가 되면 분석가가 다른 조건의 검색으로 간다."""
    c, a = site["db"], site["analyst"]
    from soc import db, incidents
    from soc.normalize import INSERT_SQL, normalize
    from soc.webcore import cfg
    ev = db.init_events(cfg["events_db"])
    ev.execute(INSERT_SQL, normalize(line(4242, srcuser="root&range=15m&test=1&q=nothing").replace('"name": "sshd"', '"name": "web-app"'), "alert", 9, 4242, db.now_ms()))
    uid = c.execute("SELECT uid FROM ev.events ORDER BY id DESC LIMIT 1").fetchone()[0]
    iid = incidents.create(c, "link", "manual", "analyst1")
    incidents.add_evidence(c, iid, [uid], "analyst1")
    text = a.get(f"/incidents/{iid}").text
    assert "/explorer?user=root%26range%3D15m" in text and "user=root&amp;range=15m" not in text


def test_approver_sees_what_will_really_run(site):
    """정의에 대상을 직접 적은 플레이북은, 승인 화면에 요청자가 적은 대상만 보이고 실제로 차단될 주소는 보이지 않았다."""
    a, c = site["admin"], site["db"]
    row = lambda rid: c.execute("SELECT * FROM playbook_runs WHERE id=?", (rid,)).fetchone()
    source = ("id: pb-mine\nsteps:\n  - {id: ok, type: approval}\n"
              "  - {id: block, action: wazuh.ar.firewall_drop, params: {agent_id: '001', src_ip: 198.51.100.77}}\n")
    assert a.post("/playbooks/save", data={"_csrf": a.csrf, "source": source}).status_code == 303
    r = a.post("/runs", data={"_csrf": a.csrf, "playbook": "pb-mine", "incident_id": "1", "agent_id": "002", "src_ip": "203.0.113.7"})
    rid = c.execute("SELECT max(id) FROM playbook_runs WHERE playbook='pb-mine'").fetchone()[0]
    assert r.status_code == 303 and rid
    for _ in range(50):
        if row(rid)["status"] == "waiting_approval":
            break
        time.sleep(0.1)
    page = a.get(f"/runs/{rid}").text
    panel = page[page.index("panel approve"):page.index("</section>", page.index("panel approve"))]
    assert "198.51.100.77" in panel
    a.post(f"/runs/{rid}/reject", data={"_csrf": a.csrf, "hash": row(rid)["params_hash"], "reason": "test"})


def test_urls_with_a_password_are_not_stored(site):
    a, c = site["admin"], site["db"]
    for url in ("https://u:pw12345@h.example", "https://h.example/v1?key=pw12345", "https://[::1"):
        assert a.post("/integrations/connectors", data={"_csrf": a.csrf, "name": "x", "type": "y", "base_url": url}).status_code == 400
        assert a.post("/ai/provider", data={"_csrf": a.csrf, "provider": "openai_compat" if "[" in url else "none", "base_url": url}).status_code == 303
    assert "pw12345" not in json.dumps([r[0] for r in c.execute("SELECT value FROM settings")] + [r[0] for r in c.execute("SELECT ifnull(detail,'') FROM audit")])


# ---- 연동 연결 테스트: 검사한 주소와 연결한 주소가 같은가 ----------------------------
def test_connector_test_connects_to_the_address_it_checked(site, monkeypatch):
    """이름을 검사할 때는 멀쩡한 주소, 연결할 때는 자기 자신으로 답하는 DNS(DNS rebinding)."""
    import socket
    from soc.webcore import cfg
    a, real, asked, went = site["admin"], socket.getaddrinfo, [], []

    def dns(host, port, *args, **kw):
        if host != "h.example":
            return real(host, port, *args, **kw)
        asked.append(host)
        return real("192.0.2.10" if len(asked) <= 2 else "127.0.0.1", port, *args, **kw)      # 등록 때 한 번, 테스트의 검사 때 한 번

    def connect(address, *args, **kw):
        went.append(dns(address[0], address[1])[0][4][0])
        raise ConnectionRefusedError("refused")
    monkeypatch.setitem(cfg, "connectors", {"allowed_hosts": ["h.example"]})
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    assert a.post("/integrations/connectors", data={"_csrf": a.csrf, "name": "rebind", "type": "y", "base_url": "https://h.example/"}).status_code == 303
    cid = site["db"].execute("SELECT id FROM connectors WHERE name='rebind'").fetchone()[0]
    monkeypatch.setattr(socket, "create_connection", connect)
    assert a.post(f"/integrations/connectors/{cid}/test", data={"_csrf": a.csrf}).status_code == 303
    assert went == ["192.0.2.10"]
    row = site["db"].execute("SELECT status, detail FROM connectors WHERE id=?", (cid,)).fetchone()
    assert row["status"] == "NOT CONNECTED" and "ConnectError" in row["detail"]
    a.post(f"/integrations/connectors/{cid}/delete", data={"_csrf": a.csrf})


def test_connector_result_is_translated(site):
    """연결 테스트의 결과는 DB에 한국어로 적힌다. 영어 화면에서는 번역해 보여야 한다(실제 https 서버로 시험하다 찾았다)."""
    a, db = site["admin"], site["db"]
    db.execute("INSERT INTO connectors(name,type,base_url,status,detail,last_test) VALUES ('tr','y','https://h.example/','PARTIAL','HTTPS 도달 확인 (HTTP 403). 수집·대응 계약은 미검증',1)")
    a.cookies.set("lang", "en")
    try:
        for path in ("/integrations", "/sources"):
            assert "HTTPS reachable (HTTP 403)" in a.get(path).text, path
    finally:
        a.cookies.delete("lang")
        db.execute("DELETE FROM connectors WHERE name='tr'")


def test_connector_certificate_is_checked_against_the_name(site, tmp_path, monkeypatch):
    """주소로 연결해도 인증서는 이름으로 확인하고, 상대에게는 이름을 보낸다."""
    import shutil
    import ssl
    import subprocess
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    import httpx
    from soc.routes import respond
    if not shutil.which("openssl"):
        pytest.skip("openssl이 없다")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=h.example", "-addext", "subjectAltName=DNS:h.example",
                    "-keyout", tmp_path / "k.pem", "-out", tmp_path / "c.pem"], check=True, capture_output=True)
    hosts = []

    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            hosts.append(self.headers["Host"])
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass
    server = HTTPServer(("127.0.0.1", 0), Page)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "c.pem"))
    port = server.server_port
    try:
        assert respond._reach(f"https://h.example:{port}/x", ["127.0.0.3", "127.0.0.1"]) == 204      # 앞 주소가 닿지 않으면 다음 주소
        assert hosts == [f"h.example:{port}"]
        with pytest.raises(httpx.ConnectError):
            respond._reach(f"https://other.example:{port}/", ["127.0.0.1"])
    finally:
        server.shutdown()
        server.server_close()


def test_connector_test_ends_on_time_when_the_other_side_answers_slowly(site, monkeypatch):
    """머리글을 한 글자씩 보내는 상대. 읽을 때마다 시간을 새로 주면 8초가 끝없이 늘어난다."""
    import socket
    import threading

    import httpx
    from soc.routes import respond
    assert respond.TEST_SECONDS == 8
    monkeypatch.setattr(respond, "TEST_SECONDS", 1)
    s = socket.create_server(("127.0.0.1", 0))

    def drip():
        c, _ = s.accept()
        with c:
            try:
                c.recv(65536)
                c.sendall(b"HTTP/1.1 200 OK\r\nX: ")
                for _ in range(40):
                    c.sendall(b"a")
                    time.sleep(.2)
            except OSError:
                pass
    threading.Thread(target=drip, daemon=True).start()
    t = time.monotonic()
    with s, pytest.raises(httpx.TimeoutException):
        respond._reach(f"http://127.0.0.1:{s.getsockname()[1]}/", ["127.0.0.1"])
    assert .8 < time.monotonic() - t < 2.5


# ---- v1.4.0: 확인하지 못한 것을 "이상 없음"이라고 하지 않는가 --------------------------------
@pytest.fixture
def calm(site, monkeypatch):
    """아무 이상도 없는 상태에서 시작한다: Manager 정상, 에이전트 하나 연결, 방금 들어온 로그."""
    import sqlite3
    from soc import db
    from soc.webcore import cfg, state

    class W:
        status, error, agents, daemons, info = "ok", None, [{"id": "000", "name": "soc", "status": "active", "ip": "127.0.0.1"}], {}, {"version": "4.14.11"}

        def items(self, *a, **k):
            return []
        get = request = items

        def technique_tactics(self):
            return {}
    w = W()
    monkeypatch.setitem(state, "wazuh", w)
    ev = sqlite3.connect(cfg["events_db"], isolation_level=None)

    def status(**kw):
        kw = {"state": "ok", "lag_bytes": 0, "updated": db.now_ms(), "last_ingest_at": db.now_ms(), **kw}
        ev.execute("UPDATE ingest_status SET " + ",".join(f"{k}=?" for k in kw), list(kw.values()))
    keep = ev.execute("SELECT path, state, lag_bytes, updated, last_ingest_at FROM ingest_status").fetchall()
    ev.execute("DELETE FROM ingest_errors")
    status()
    from soc import correlate
    correlate.run_once(site["db"])
    site["db"].execute("UPDATE incidents SET is_test=1")
    yield site, w, ev, status
    site["db"].execute("UPDATE incidents SET is_test=0")
    ev.execute("DELETE FROM ingest_errors")
    ev.execute("DELETE FROM events WHERE uid LIKE 'honest%'")
    for path, st, lag, up, at in keep:
        ev.execute("UPDATE ingest_status SET state=?, lag_bytes=?, updated=?, last_ingest_at=? WHERE path=?", (st, lag, up, at, path))


EMPTY = ["/alerts?rule=999999", "/incidents?status=closed", "/mitre?days=7", "/explorer?rule=999999&range=1h"]
UNSURE = "공격이 없다는 뜻이 아닙니다"


def overview(s):
    page = s["admin"].get("/").text
    return page, re.sub(r"<[^>]+>", " ", page)


def test_nothing_wrong_says_so_and_only_then(calm):
    s, *_ = calm
    page, text = overview(s)
    assert "수집 이상 없음" in text and UNSURE not in text
    for p in EMPTY[:2]:
        assert UNSURE not in s["admin"].get(p).text


def broken(name, w, ev, status, s):
    now = int(time.time() * 1000)
    if name == "반입기가 멈춤":
        status(updated=now - 60_000)
    elif name == "반입이 밀림":
        status(lag_bytes=50_000_000)
    elif name == "파일을 열지 못함":
        status(state="cannot open: Permission denied")
    elif name == "새 로그가 없음":
        status(last_ingest_at=now - 61 * 60_000)
    elif name == "Manager에 닿지 않음":
        w.status, w.agents = "down", [dict(a, status="unknown") for a in w.agents]
    elif name == "Manager 데몬이 멈춤":
        w.status, w.error = "warn", "중지된 데몬: wazuh-analysisd"
    elif name == "로그가 빠진 구간":
        ev.execute("INSERT INTO ingest_errors(ts,path,offset,error,line) VALUES (?,?,?,?,'')", (now, "/x/archives.json", 5, "file truncated or rewritten"))
    elif name == "상관분석이 멈춤":
        ev.execute("INSERT INTO events(uid,kind,ts,ingested_at,raw,rule_id,rule_level) VALUES ('honest1','alert',?,?,'{}','5710',5)", (now - 120_000, now - 120_000))


FAULTS = ["반입기가 멈춤", "반입이 밀림", "파일을 열지 못함", "새 로그가 없음", "Manager에 닿지 않음", "Manager 데몬이 멈춤", "로그가 빠진 구간", "상관분석이 멈춤"]


@pytest.mark.parametrize("fault", FAULTS)
def test_a_broken_part_is_never_shown_as_all_clear(calm, fault, monkeypatch):
    s, w, ev, status = calm
    if fault == "상관분석이 멈춤":
        # 실제 앱의 5초 주기 작업자가 화면 확인 도중 장애를 해소하지 않도록 한다.
        from soc import auth, correlate
        monkeypatch.setattr(correlate, "run_once", lambda *a, **k: 0)
        cursor = auth.setting(s["db"], "corr_cursor")
    broken(fault, w, ev, status, s)
    page, text = overview(s)
    assert "수집 이상 없음" not in text and UNSURE in text, fault
    monkeypatch.setattr("soc.store.mitre_counts", lambda *a, **k: {})
    for p in EMPTY:
        page = s["admin"].get(p).text
        assert UNSURE in page, (fault, p)
    foot = page[page.index('<footer class="hn-statusbar">'):]
    assert re.search(r'class="dot (warn|down)"', foot), fault      # 모든 화면의 아래 줄에서도 보인다
    assert "정상입니다" not in s["admin"].get(EMPTY[0]).text
    if fault == "상관분석이 멈춤":
        from soc import store
        assert auth.setting(s["db"], "corr_cursor") == cursor
        assert store.waiting_for_correlation(s["db"], cursor) is not None


def test_correlation_warning_clears_after_actual_processing(calm):
    from soc import auth, correlate, store
    s, w, ev, status = calm
    broken("상관분석이 멈춤", w, ev, status, s)
    correlate.run_once(s["db"])
    assert store.waiting_for_correlation(s["db"], auth.setting(s["db"], "corr_cursor")) is None
    assert UNSURE not in s["admin"].get(EMPTY[0]).text


def test_live_view_does_not_claim_zero_delay_when_ingest_is_dead(calm):
    s, w, ev, status = calm
    assert s["admin"].get("/api/live").json()["lag_s"] == 0
    status(updated=int(time.time() * 1000) - 60_000)
    assert s["admin"].get("/api/live").json()["lag_s"] is None


@pytest.mark.parametrize("silent", [2, 8, 17, 21, 23, 25, 40, 100, 160])
def test_a_node_that_went_quiet_is_reported_however_long_ago(tmp_path, silent):
    """v1.3.1까지는 하루 18시간 넘게 들어오던 소스만 봤다. 여섯 시간 일하고 끊긴 노드는 아무 말 없이 사라졌다.
    지금부터 24시간을 되돌아보면 끊긴 지 스무 시간쯤 뒤에 다시 '이상 없음'이 된다(검토에서 찾음): 마지막 로그부터 되돌아본다."""
    from soc import db, store
    from soc.normalize import INSERT_SQL, normalize
    from soc.routes.ops import collection_anomalies
    ev, now, n = db.init_events(str(tmp_path / "e.db")), db.now_ms(), 0

    def put(agent, name, hours_ago, location="journald"):
        nonlocal n
        n += 1
        ts = datetime.fromtimestamp(now / 1000 - hours_ago * 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
        ev.execute(INSERT_SQL, normalize(json.dumps({"timestamp": ts, "agent": {"id": agent, "name": name}, "location": location, "full_log": f"x{n}"}), "event", "f", n, now))
    for h in range(7):
        put("001", "web", silent + h)
        put("000", "10.0.0.9", silent + h, "10.0.0.9")       # 에이전트 없는 장비
    for h in range(9):
        put("002", "db", h + .1)
    put("003", "rare", silent)                               # 어쩌다 한 줄 보내던 노드
    c = db.open_soc(str(tmp_path / "s.db"), str(tmp_path / "e.db"))

    class W:
        status, agents = "ok", [{"id": i, "name": n, "status": "active"} for i, n in (("000", "soc"), ("001", "web"), ("002", "db"), ("003", "rare"))]
    got = {t for _, t, _, _ in collection_anomalies(W, store.sources(c, now), [], None, "ok", silent=store.silent_nodes(c, now))}
    want = {"10.0.0.9 로그가 끊겼습니다", "web 로그 0건" if silent >= 24 else "web 로그가 끊겼습니다"} | ({"rare 로그 0건"} if silent >= 24 else set())
    assert got - {"soc 로그 0건"} == want      # soc(Manager 자신)는 이 시험에서 로그를 보내지 않는다


def test_viewer_search_takes_the_same_time_whether_the_guess_is_right(site):
    """v1.3.1까지는 가려진 단어를 맞히면 틀렸을 때보다 두 배에서 서른 배 오래 걸렸고, 화면에 걸린 시간까지 적혀 있었다."""
    v, a = site["viewer"], site["admin"]
    for path in ("/explorer?q=zzz&range=24h", "/api/search?q=zzz", "/alerts?q=zzz", "/api/live?q=zzz"):
        t0 = time.monotonic()
        r = v.get(path)
        spent = time.monotonic() - t0
        assert r.status_code == 200 and spent >= .25, (path, spent)
        assert spent % .25 < .12, (path, spent)
    assert v.get("/api/search?q=zzz").json()["took_ms"] is None and a.get("/api/search?q=zzz").json()["took_ms"] >= 0
    page = v.get("/explorer?q=zzz&range=24h").text
    assert not re.search(r"\d ms", page) and re.search(r"\d ms", a.get("/explorer?q=zzz&range=24h").text)
    t0 = time.monotonic()
    assert v.get("/api/search").status_code == 200 and time.monotonic() - t0 < .25          # 검색어가 없으면 기다리지 않는다


def test_log_content_never_becomes_markup_on_any_screen(site):
    """로그의 모든 칸에 화면을 바꾸려는 글을 넣고, 모든 화면을 열어 그것이 태그나 속성이나 링크가 된 곳이 있는지 센다."""
    from html.parser import HTMLParser

    from soc import correlate, db, incidents
    from soc.normalize import INSERT_SQL, normalize
    from soc.webcore import ROUTES, cfg
    c, bad = site["db"], '"><img src=hn7 onerror=hn7()><script>hn7()</script>\' onfocus=hn7() x=\''
    ev, now = db.init_events(cfg["events_db"]), db.now_ms()
    for i in range(7):
        j = json.loads(line(7000 + i, level=12, log=f"Failed password {bad} {i}", srcuser=bad))
        j["rule"].update(description=bad, groups=["authentication_failed", bad], mitre={"id": [bad], "tactic": [bad], "technique": [bad]})
        j["agent"], j["decoder"], j["location"] = {"id": "777", "name": bad}, {"name": bad}, "javascript:hn7()"
        j["data"].update(srcip="203.0.113.77", url="javascript:hn7()", process={"name": bad})
        ev.execute(INSERT_SQL, normalize(json.dumps(j), "alert", 9, 7000 + i, now))
    ev.close()
    correlate.run_once(c)
    uids = [r[0] for r in c.execute("SELECT uid FROM ev.events WHERE agent_id='777'")]
    iid = incidents.create(c, bad, "manual", "analyst1")
    incidents.add_evidence(c, iid, uids, "analyst1")
    incidents.tl(c, iid, "note", "analyst1", bad)
    assert len(uids) == 7 and c.execute("SELECT count(*) FROM evidence WHERE incident_id=?", (iid,)).fetchone()[0] == 7

    class Page(HTMLParser):
        def handle_starttag(self, tag, attrs):
            for k, v in attrs:
                if k.startswith("on") or (v or "").strip().lower().startswith("javascript:") or (k, v) == ("src", "hn7"):
                    found.append((path, tag, k, v))

        def handle_data(self, data):
            if self.lasttag == "script" and "hn7" in data and self.cdata_elem:
                found.append((path, "script", data[:80]))
    paths = sorted(p for p in ROUTES if "{" not in p) + ["/alerts?view=list&status=all", "/explorer?q=hn7", "/explorer?q=Failed&kind=alert", "/rules?view=all", f"/entities?incident={iid}"]
    paths += [f"/incidents/{iid}{x}" for x in ("", "?tab=timeline", "?tab=evidence", "?tab=ai", "?tab=response", "/report.html")]
    found, seen, path = [], 0, "시험"
    Page().feed(f'<p title="{bad}">{bad}</p><a href="javascript:hn7()">x</a>')
    assert len(found) >= 6                                    # 가리지 않고 내보냈다면 잡는가
    found = []
    for who in ("admin", "viewer"):
        for path in paths:
            r = site[who].get(path)
            if r.status_code == 200 and "html" in r.headers["content-type"]:
                seen += "hn7" in r.text
                Page().feed(r.text)
    assert found == [] and seen >= 20, (found[:5], seen)      # 글이 정말 그 화면들까지 갔는지도 센다
    ev = db.init_events(cfg["events_db"])
    ev.execute("DELETE FROM events WHERE agent_id='777'")
    ev.close()


def test_hashes_of_the_original_do_not_reach_a_viewer(site):
    """v1.3.1까지 이벤트 번호(uid)와 증거의 SHA-256은 가리기 전의 줄로 계산한 값이었다. 가려진 자리에 짐작한 값을 넣어 해시를 맞춰 보면 서버에 묻지 않고도 맞혔는지 알 수 있었다."""
    import hashlib

    from soc import db, incidents
    from soc.normalize import INSERT_SQL, normalize
    from soc.webcore import cfg
    c, v, a = site["db"], site["viewer"], site["analyst"]
    raw = line(8181, log="login password=hunter42 done").strip()
    ev = db.init_events(cfg["events_db"])
    ev.execute(INSERT_SQL, normalize(raw, "event", "f", 8181, db.now_ms()))
    ev.close()
    row = c.execute("SELECT id, uid FROM ev.events ORDER BY id DESC LIMIT 1").fetchone()
    iid = incidents.create(c, "해시", "manual", "analyst1")
    incidents.add_evidence(c, iid, [row["uid"]], "analyst1")
    eid = c.execute("SELECT id FROM evidence WHERE incident_id=?", (iid,)).fetchone()[0]
    digest = hashlib.sha256(raw.encode()).hexdigest()
    pages = ["/api/search?q=login&range=24h", "/explorer?q=login&range=24h", "/api/live", f"/api/events/n:{row['id']}", f"/api/evidence/{eid}", f"/incidents/{iid}?tab=evidence",
             f"/incidents/{iid}?tab=timeline", f"/incidents/{iid}/report.html", f"/incidents/{iid}/report.md", "/alerts?view=list&status=all"]
    for p in pages:
        r = v.get(p)
        assert r.status_code == 200 and digest[:12] not in r.text and "hunter42" not in r.text, p
    assert f"n:{row['id']}" in v.get(pages[0]).text and v.get(f"/api/events/{row['uid']}").status_code == 404      # 맞힌 uid로 물어도 있다고 답하지 않는다
    assert a.get(f"/api/events/{row['uid']}").json()["uid"] == row["uid"] and a.get(f"/api/evidence/{eid}").json()["sha256"] == digest


def test_whatever_people_typed_is_masked_for_a_viewer_too(site):
    """제목은 가렸지만 메모, IOC, 억제 사유, 저장된 검색, 위험 점수의 까닭은 화면마다 따로여서 빠뜨린 곳으로 샜다."""
    from soc import incidents
    c, a, v = site["db"], site["analyst"], site["viewer"]
    secret, mail = "password=Leak-9931", "kim.leak@corp.example"
    iid = incidents.create(c, "글", "manual", "analyst1")
    post = lambda path, **d: a.post(path, data={**d, "_csrf": a.csrf})
    for d in ({"op": "note", "body": f"{secret} {mail}"}, {"op": "title", "title": f"글 {secret}"}, {"op": "ioc", "type": "user", "value": mail, "note": secret}):
        assert post(f"/incidents/{iid}/update", **d).status_code == 303
    assert post("/hunting/save", name=f"n {secret}", q=secret, user=mail).status_code == 303
    assert post("/suppressions", name=f"s {secret}", user=mail, reason=f"r {secret}").status_code == 303
    assert post("/watchlist", type="user", value=mail, label=secret, weight="5").status_code == 303
    c.execute("UPDATE incidents SET risk_detail=? WHERE id=?", (json.dumps([["워치리스트", 5, f"워치리스트 일치: {mail}"]]), iid))
    post(f"/incidents/{iid}/update", op="status", status="closed", classification="true_positive", reason=f"{secret} {mail}")
    pages = [f"/incidents/{iid}{t}" for t in ("", "?tab=timeline", "?tab=evidence", "?tab=response", "/report.html", "/report.md")] + ["/hunting", "/suppressions", "/watchlist", "/incidents?status=all", "/runs", "/"]
    for p in pages:
        r = v.get(p)
        assert r.status_code == 200, p
        for bad in ("Leak-9931", "kim.leak@", "kim.leak%40"):
            assert bad not in r.text, (p, bad)
    assert mail in a.get("/watchlist").text and secret in a.get("/suppressions").text      # 분석가는 적은 그대로 본다


def test_login_does_not_interpret_what_a_stranger_sends(site):
    """로그인 전의 multipart 본문은 보내는 쪽이 글자표를 고른다. punycode를 고르면 1 MB 하나가 콘솔 전체를 1분 가까이 세웠다."""
    body = b'--b\r\nContent-Disposition: form-data; name="username"\r\n\r\n' + b"a" * 200_000 + b"-b\r\n--b--\r\n"
    t0 = time.monotonic()
    r = site["anon"].post("/login", content=body, headers={"content-type": "multipart/form-data; boundary=b; charset=punycode"})
    assert r.status_code == 415 and time.monotonic() - t0 < 1
    assert site["anon"].post("/login", data={"username": "x" * 9000, "password": "y"}).status_code == 413
    a = site["analyst"]
    r = a.post("/watchlist", content=b"--b--\r\n", headers={"content-type": 'multipart/form-data; boundary=b; charset="idna"', "x-csrf-token": a.csrf})
    assert r.status_code == 400
    assert a.post("/incidents", json={"title": ["x"]}, headers={"x-csrf-token": a.csrf}).status_code == 400


def test_a_log_with_impossible_values_does_not_break_its_screens(site):
    from soc import db, incidents
    from soc.normalize import INSERT_SQL, normalize
    from soc.webcore import cfg
    c, a = site["db"], site["analyst"]
    j = json.loads(line(8300))
    j["data"].update(half="\ud800", srcuser="u\udfff")
    j["rule"].update(mitre={"id": ["T1110", None], "tactic": [None, 7], "technique": [None]}, description={"a": 1})
    raw = json.dumps(j).replace('"port"', '"port"')[:-1] + ', "x": NaN, "y": 1e999, "z": 1e300}'
    ev = db.init_events(cfg["events_db"])
    ev.execute(INSERT_SQL, normalize(raw, "alert", "f", 8300, db.now_ms()))
    ev.close()
    uid = c.execute("SELECT uid FROM ev.events ORDER BY id DESC LIMIT 1").fetchone()[0]
    iid = incidents.create(c, "이상한 값", "manual", "analyst1")
    incidents.add_evidence(c, iid, [uid], "analyst1")
    eid = c.execute("SELECT id FROM evidence WHERE incident_id=?", (iid,)).fetchone()[0]
    assert __import__("soc.normalize", fromlist=["loads"]).loads('{"x":' + "1" * 400 + '.0}') == {"x": None}      # 자릿수로 넘치는 것도
    for p in (f"/api/events/{uid}", f"/api/evidence/{eid}", f"/incidents/{iid}/evidence.json", f"/incidents/{iid}", f"/incidents/{iid}/report.html", "/mitre", "/alerts?view=list&status=all"):
        assert a.get(p).status_code == 200, p
    assert a.get(f"/api/events/{uid}").json()["raw"]["z"] == 1e300


def test_unreadable_lines_neither_hide_a_gap_nor_go_unmentioned(calm):
    s, w, ev, status = calm
    from soc import db, store
    from soc.webcore import get_db
    now = db.now_ms()
    ev.execute("INSERT INTO ingest_errors(ts,path,offset,error,line) VALUES (?,?,?,?,?)", (now, "alerts.json", 1, "file truncated", ""))
    ev.executemany("INSERT INTO ingest_errors(ts,path,offset,error,line) VALUES (?,?,?,?,?)", [(now, "alerts.json", i, "bad", "{") for i in range(2500)])
    try:
        assert store.ingest_gaps(get_db(), now - 1000) == (1, 2500)
        text = s["admin"].get("/").text
        assert "읽지 못한 줄이 있습니다" in text and "로그가 빠졌을 수 있는 구간이 있습니다" in text
        plan = " ".join(r[3] for r in get_db().execute("EXPLAIN QUERY PLAN SELECT count(*) FROM ev.ingest_errors WHERE ts>=? AND line=''", (now,)))
        assert "ie_gap" in plan      # 모든 화면이 부른다
    finally:
        ev.execute("DELETE FROM ingest_errors")


def test_readonly_import_and_manual_link(site):
    from tests.test_products import LAC, raw
    from soc import incidents
    c = site['db']
    a, v, analyst = (site[k] for k in ('admin','viewer','analyst'))
    path = '/integrations/events'
    files = {'file':('audit.json',raw({'items':[LAC]}),'application/json')}
    values = lambda cl: {'kind':'lac','_csrf':cl.csrf}
    assert v.post(path+'/preview',data=values(v),files=files).status_code==403
    assert a.post(path+'/preview',data={'kind':'lac'},files=files).status_code==403
    preview = a.post(path+'/preview',data=values(a),files=files)
    assert preview.status_code == 200, preview.text[-1100:]
    assert 'private-canary' not in preview.text
    assert "name=\"token\"" in preview.text, preview.text[preview.text.index("<main"):][:1700]
    token = re.search('name="token" type="hidden" value="([^"]+)"',preview.text)[1]
    assert not c.execute('SELECT 1 FROM product_events').fetchone()
    assert a.post(path+'/import',data=dict(values(a),token=token)).status_code==200
    assert a.post(path+'/import',data=dict(values(a),token=token)).status_code==409
    row = c.execute("SELECT * FROM product_events").fetchone()
    assert not row['incident_id']
    assert 'service.status' in v.get(path+'?product=LAC').text
    assert 'service.status' not in v.get(path+'?product=FAC').text
    assert row['fingerprint'] not in v.get(path).text
    iid=incidents.create(c,'Example','manual','analyst1',is_test=1)
    link=f"{path}/{row['id']}/link"
    assert v.post(link,data=dict(values(v),incident=iid)).status_code==403
    assert analyst.post(link,data=dict(values(analyst),incident=iid)).status_code==303
    for tab in ('timeline','evidence'):
        assert '연관 가능성' in v.get(f'/incidents/{iid}?tab={tab}').text
    assert not c.execute('SELECT 1 FROM evidence WHERE incident_id=?',(iid,)).fetchone()


def test_academy_role_and_record_boundaries(site):
    from soc.academy import course, records

    c, student, teacher = site['db'], site['viewer'], site['admin']
    path = '/learn/academy'
    assert site['anon'].get(path).status_code == 303
    assert 'academy.js' not in student.get('/alerts').text
    for link in {u['path'] for u in course(False)}:
        assert student.get(link).status_code == 200

    def post(client, op, **fields):
        return client.post(path, json={'op':op, **fields}, headers={'X-CSRF-Token':client.csrf})

    assert student.post(path, json={'op':'work'}).status_code == 403
    assert post(student,'work', rev=0, fields=['password=private-canary']*60).status_code == 400
    assert post(student,'work', rev=0, fields=['worksheet-only']*60).status_code == 200
    owner = c.execute("SELECT id FROM users WHERE username='viewer1'").fetchone()[0]
    code = records.work(c, owner)['code']
    backup = student.get(path+'/export')
    assert backup.headers['cache-control']=='no-store'
    assert not any(value in backup.text for value in ('worksheet-only','viewer1',code,'private-canary'))
    assert site['analyst'].get(path+'?code='+code).status_code == 403
    assert post(student,'mark',code=code, revision=1, scores=[10]*10).status_code == 403
    assert post(student,'work', rev=1, fields=['changed']*60).status_code == 200
    assert post(teacher,'mark',code=code, revision=1, scores=[10]*10).status_code == 409
    assert post(teacher,'mark',code=code, revision=2, scores=[8]*10).status_code == 200
    assert student.get(path+'/export').json()['data']['project']
    assert not student.get(path+'/export').json()['data']['units']
    assert student.get('/settings').status_code == 403


def _install_source(site, name, collect=True, **changes):
    a, c = site['admin'], site['db']
    data = dict(name=name, type='lac', collect='1' if collect else '', _csrf=a.csrf)
    data.update(changes)
    assert a.post('/integrations/connectors', data=data).status_code == 303
    return c.execute('SELECT * FROM connectors WHERE name=?', (name,)).fetchone()


def _lac_preview(site, cid, target='demo1'):
    from tests.test_products import raw, LAC
    a = site['admin']
    response = a.post('/integrations/events/preview',
                      data=dict(kind='lac', connector=cid, _csrf=a.csrf),
                      files={'file':('audit.json', raw({'items':[dict(LAC,id=1,target=target)]}), 'application/json')})
    assert response.status_code == 200
    return re.search('name="token" type="hidden" value="([^"]+)"',response.text)[1]


def _confirm(site, token):
    a = site['admin']
    return a.post('/integrations/events/import',data=dict(token=token, _csrf=a.csrf))


def test_connector_reused_id_is_a_different_installation(site):
    a, c = site['admin'], site['db']
    first = _install_source(site,'lab')
    cid = first['id']
    assert _confirm(site, _lac_preview(site,cid)).status_code == 200
    assert a.post(f'/integrations/connectors/{cid}/delete',data={'_csrf':a.csrf}).status_code == 303
    second = _install_source(site,'lab')
    assert second['id'] == cid
    for _ in range(2):
        assert _confirm(site, _lac_preview(site,cid,'demo2')).status_code == 200
    nodes = c.execute("SELECT node FROM product_events WHERE external_id='1' AND product='LAC' ORDER BY id")
    assert [r[0] for r in nodes] == ['demo1','demo2']
    assert second['source_key'] != first['source_key']


@pytest.mark.parametrize('change',['disable','delete','replace','type'])
def test_preview_invalidated_on_source_change(site, change):
    a = site['admin']
    name = 'race-' + change
    cid = _install_source(site,name)['id']
    token = _lac_preview(site,cid)
    if change in ('replace','delete'):
        assert a.post(f'/integrations/connectors/{cid}/delete',data={'_csrf':a.csrf}).status_code == 303
        if change == 'replace':
            _install_source(site,name)
    else:
        _install_source(site,name,change!='disable',type='audit')
    assert _confirm(site,token).status_code == 409


def test_preview_scope_and_edit(site, monkeypatch):
    import sqlite3
    from soc import products
    from soc.routes import respond
    c = site['db']
    source = _install_source(site,'initial')
    key = source['source_key']
    old = _lac_preview(site,key,'first-tab')
    token = _lac_preview(site,key,'last-tab')
    assert _confirm(site, old).status_code == 409
    with monkeypatch.context() as m:
        def full(*args):
            raise sqlite3.OperationalError('database or disk is full')
        m.setattr(products,'save',full)
        assert _confirm(site,token).status_code == 503
    assert _confirm(site,token).status_code == 200
    assert _confirm(site,token).status_code == 409
    token = _lac_preview(site,key,'last-tab')
    monkeypatch.setattr(respond,'url_allowed',lambda url:None)
    edited = _install_source(site,'renamed',source_key=key,revision=source['revision'],base_url='https://fixture.invalid')
    assert edited['source_key'] == key
    assert _confirm(site,token).status_code == 409
    assert _confirm(site,_lac_preview(site,key,'last-tab')).status_code == 200
    assert c.execute("SELECT count(*) FROM product_events WHERE source_key=?", (key,)).fetchone()[0]==1
    expired = _lac_preview(site,key,'expired')
    c.execute('UPDATE product_preview SET expires=1 WHERE token=?',(expired,))
    assert _confirm(site,expired).status_code == 409


def test_inbox_flow(site,tmp_path,monkeypatch):
    from soc import product_inbox, webcore, db, incidents
    from tests.test_products import raw,LAC
    a,v,c=site['admin'],site['viewer'],site['db']
    key=_install_source(site,'inbox-lab')['source_key']
    path='/integrations/events'
    conflict=dict(_csrf=a.csrf,name='inbox-lab',type='ksc',create_only='1')
    assert a.post('/integrations/connectors',data=conflict).status_code==409
    cfg=[dict(source_key=key,kind='lac',directory=str(tmp_path),enabled=True)]
    monkeypatch.setitem(webcore.cfg,'product_inboxes',cfg)
    assert '수집 대기' in v.get(path).text
    w=product_inbox.Collector(c,webcore.cfg)
    def control(user,op,gen):
        return user.post(path+'/control',data=dict(_csrf=user.csrf,operation=op,feed=w.feeds[0].id,generation=gen)).status_code
    assert control(v,'pause',0)==403
    assert control(a,'pause',0)==303
    assert control(a,'pause',0)==409
    (tmp_path/'audit.json').write_bytes(raw({'items':[dict(LAC,target='inbox-node',ts=(db.now_ms()-10000)/1000)]}))
    w.cycle()
    w.cycle()
    assert 'inbox-node' not in v.get(path).text
    assert 'value="resume"' in a.get(path).text
    assert control(a,'resume',1)==303
    w.cycle()
    w.cycle()
    assert 'inbox-node' in v.get(path+'?method=auto&source='+key+'&period=24h').text
    assert 'inbox-node' not in v.get(path+'?method=manual&period=7d').text
    assert 'value="pause"' not in v.get(path).text
    iid=incidents.create(c,'Compare','manual','admin',is_test=1)
    uid=c.execute('SELECT uid FROM ev.events LIMIT 1').fetchone()[0]
    incidents.add_evidence(c,iid,[uid],'admin')
    c.execute("UPDATE product_events SET incident_id=? WHERE node='inbox-node'",(iid,))
    for review in ('unknown','counter'):
        assert a.post(f'/incidents/{iid}/update',data=dict(op='note',body='fixture',review=review,_csrf=a.csrf)).status_code==303
    page=v.get(f'/incidents/{iid}?tab=timeline&order=collected').text
    for value in ['미확인 사항','반증 근거','Wazuh','inbox-node','반입 순서']:
        assert value in page
    assert page.index('Wazuh ·')<page.index('inbox-node')


def test_mismatched_installation_product(site):
    from tests.test_products import LAC,raw
    key=_install_source(site,'different-product',type='ksc')['source_key']
    a=site['admin']
    assert a.post('/integrations/events/preview',data=dict(kind='lac',connector=key,_csrf=a.csrf),
                  files={'file':('audit.json',raw({'items':[LAC]}),'application/json')}).status_code==400


def test_preview_restart_owner_and_permission(site):
    """새 Python 프로세스의 실제 앱에서 같은 계정만 미리보기를 한 번 소비한다."""
    import subprocess
    import sys
    from soc import auth,web,webcore
    from fastapi.testclient import TestClient
    c=site['db']
    path='/integrations/events/import'
    source=_install_source(site,'restart-source')
    auth.create_user(c,'previewer',PW,'admin')
    b=TestClient(web.app,base_url='https://testserver',follow_redirects=False)
    assert b.post('/login',data=dict(username='previewer',password=PW)).status_code==303
    b.csrf=c.execute("SELECT csrf FROM sessions WHERE user_id=(SELECT id FROM users WHERE username='previewer')").fetchone()[0]
    token=_lac_preview({'admin':b},source['source_key'],'restart-target')
    assert _confirm(site,token).status_code==409
    c.execute("UPDATE users SET role='viewer' WHERE username='previewer'")
    assert b.post(path,data=dict(_csrf=b.csrf,token=token)).status_code==403
    c.execute("UPDATE users SET role='admin' WHERE username='previewer'")
    edit=dict(source_key=source['source_key'],revision=source['revision'],name='restart-source',type='LAC',collect='1')
    a=site['admin']
    assert a.post('/integrations/connectors',data=dict(edit,_csrf=a.csrf)).status_code==303
    assert b.post(path,data=dict(_csrf=b.csrf,token=token)).status_code==409
    token=_lac_preview({'admin':b},source['source_key'],'restart-target')
    code="""
import re,sys
from fastapi.testclient import TestClient
from soc import web
from tests.test_web import PW
with TestClient(web.app,base_url='https://testserver',follow_redirects=False) as client:
    assert client.post('/login',data=dict(username='previewer',password=PW)).status_code==303
    csrf=re.search('<meta name="csrf" content="([^"]+)"',client.get('/integrations/events').text)[1]
    assert client.post('/integrations/events/import',data=dict(_csrf=csrf,token=sys.argv[1])).status_code==200
"""
    subprocess.run([sys.executable,'-c',code,token],check=True,
                   env=dict(os.environ,HNSOC_CONFIG=webcore.cfg['config_path']))
    assert b.post(path,data=dict(_csrf=b.csrf,token=token)).status_code==409
    assert c.execute("SELECT count(*) FROM product_events WHERE node='restart-target'").fetchone()[0]==1
    b.close()


def test_inbox_progress_fields_and_stall(site,tmp_path,monkeypatch):
    from soc import product_inbox, webcore, db
    from tests.test_products import EVE, raw
    c=site['db']
    key=_install_source(site,'watcher',type='fac')['source_key']
    monkeypatch.setitem(webcore.cfg,'product_inboxes',[
        dict(source_key=key,kind='eve',directory=str(tmp_path),enabled=True)])
    w=product_inbox.Collector(c,webcore.cfg)
    path='/integrations/events'
    f=tmp_path/'hot.jsonl'
    now=db.now_ms()
    f.write_bytes(raw(EVE)+b'\n'+b'{')
    w.cycle(now-95000)
    w.cycle(now)
    a=site['viewer'].get(path).text
    assert '처리 정체' in a and '1 B' in a and '최근 처리 지연' in a
    assert 'hot.jsonl' not in a and 'private-canary' not in a
    assert c.execute('SELECT fresh FROM product_progress WHERE feed=?',(w.feeds[0].id,)).fetchone()[0]==now-95000
    with f.open('ab') as out:
        out.write(b'bad\n'+raw(EVE)+b'\n')
    w.cycle(now+3000)
    b=site['viewer'].get(path).text
    assert '처리 정체' not in b
    row=c.execute('SELECT fresh,advanced FROM product_progress WHERE feed=?',(w.feeds[0].id,)).fetchone()
    assert tuple(row)==(now-95000,now+3000)


def test_pause_not_a_stall(site,tmp_path,monkeypatch):
    from soc import product_inbox,webcore,db
    from soc.routes.products import watchers
    c=site['db']
    key=_install_source(site,'paused-input',type='fac')['source_key']
    monkeypatch.setitem(webcore.cfg,'product_inboxes',[
        dict(source_key=key,kind='eve',directory=str(tmp_path),enabled=True)])
    w=product_inbox.Collector(c,webcore.cfg)
    f=tmp_path/'in.jsonl'
    f.write_bytes(b'{')
    now=db.now_ms()
    w.cycle(now)
    a=site['admin']
    for gen,op,delta in [(0,'pause',3000),(1,'resume',203000)]:
        monkeypatch.setattr(db,'now_ms',lambda: now+delta)
        assert a.post('/integrations/events/control',data=dict(_csrf=a.csrf,
            feed=w.feeds[0].id,generation=gen,operation=op)).status_code==303
    product_inbox.Collector(c,webcore.cfg).cycle(now+203000)
    view=next(watchers(c,now+203000))
    assert not view['stalled'] and view['age']<=3000
    assert view['phase']=='partial'
    assert '처리 정체' not in a.get('/integrations/events').text
    assert next(watchers(c,now+300000))['phase']=='unknown'


def test_pressure_is_not_a_stall(site,tmp_path,monkeypatch):
    from soc import product_inbox,webcore,db
    from soc.routes.products import watchers
    from tests.test_product_inbox import line
    c=site['db']
    key=_install_source(site,'growing-input',type='fac')['source_key']
    monkeypatch.setitem(webcore.cfg,'product_inboxes',[
        dict(source_key=key,kind='eve',directory=str(tmp_path),enabled=True)])
    monkeypatch.setattr(product_inbox,'CHUNKS',1)
    worker=product_inbox.Collector(c,webcore.cfg)
    now=db.now_ms()
    for i in range(7):
        with (tmp_path/'private-canary.jsonl').open('ab') as f:
            f.writelines(line(i*400+j+1) for j in range(400))
        worker.cycle(now-96000+i*16000)
    view=next(watchers(c,now))
    assert view['phase']=='overloaded' and not view['stalled'] and view['age']==96000
    page=site['viewer'].get('/integrations/events').text
    assert '처리량 부족' in page and '처리 정체' not in page and 'private-canary' not in page
    worker.cycle(now+3000)
    assert next(watchers(c,now+3000))['phase']=='recovering'
    for i in range(6):
        worker.cycle(now+6000+i*3000)
    assert next(watchers(c,now+22000))['phase']=='duplicates'


# STEP 09 · share the application and session fixture.
from soc import db, detection


def submit(client,url,**data):
    return client.post(url,data={"_csrf":client.csrf,**data})


def hidden(page,*keys):
    return {key:re.search('name="'+key+'" value="([^"]+)"',page.text)[1] for key in keys}


def test_rule_permissions_preview_and_restore(site):
    a,v,t=site['admin'],site['viewer'],site['analyst']
    assert v.get('/sigma').status_code==200
    assert v.get('/sigma?incident=1').status_code==403
    assert submit(v,'/sigma/replay',mode='history',body=detection.DEFAULT).status_code==403
    assert submit(v,'/sigma/activate').status_code==403
    assert submit(t,'/sigma/activate').status_code==403
    assert a.post('/sigma/activate').status_code==403
    assert submit(a,'/sigma/replay',body=detection.DEFAULT.replace('rule.id','Unknown')).status_code==400
    r=submit(a,'/sigma/replay',body=detection.DEFAULT,mode='sample')
    assert r.status_code==200 and 'comparison' in r.text
    args=hidden(r,'ticket','expiry','expected')
    assert submit(a,'/sigma/activate',body=detection.BROAD,**args).status_code==409
    assert submit(a,'/sigma/activate',body=detection.DEFAULT,**args).status_code==303
    assert submit(a,'/sigma/activate',body=detection.DEFAULT,**args).status_code==409
    assert submit(t,'/sigma/replay',body=detection.DEFAULT,mode='incident',iid=1).status_code==200
    assert submit(a,'/sigma/pause',revision=1).status_code==303
    assert a.get('/sigma?revision=1').status_code==200


def test_offline_feed_roles(site):
    a,v,t=site['admin'],site['viewer'],site['analyst']
    assert v.get('/intel').status_code==403
    assert submit(t,'/intel').status_code==403
    now=db.now_ms()
    raw=json.dumps(dict(format='soc-intel/1',source='offline',issued=now,expires=now+60000,
               basis='reviewed',items=[dict(type='ip',value='192.0.2.10',state='active')]))
    assert submit(a,'/intel',body=raw).status_code==303
    assert submit(a,'/intel',body=raw).status_code==400
    assert '192.0.2.10' in t.get('/intel').text


def test_editor_preview_roles_conflict_and_history(site):
    from soc import designer, soar, webcore
    a,v,t=site['admin'],site['viewer'],site['analyst']
    c=site['db']
    assert v.get('/playbook-designer').status_code==403
    assert submit(t,'/playbook-designer/save').status_code==403
    pb=soar.load_playbooks(webcore.cfg)['pb-block-ip']
    body=designer.source(pb)
    count=c.execute('select count(*) from playbook_runs').fetchone()[0]
    assert a.get('/playbook-designer?incident=1').status_code==200
    def preview(text):
        response=submit(a,'/playbook-designer',body=text,agent_id='000',src_ip='192.0.2.10',iid=1)
        assert response.status_code==200
        assert '보호 대상' in response.text
        return response
    assert 'id="save-preview"' not in preview(body).text
    new=body.replace('pb-block-ip','pb-copy')
    args=hidden(preview(new),'ticket','expiry')
    assert submit(a,'/playbook-designer/save',body=body,**args).status_code==409
    assert submit(a,'/playbook-designer/save',body=new,**args).status_code==303
    assert submit(a,'/playbook-designer/save',body=new,**args).status_code==409
    updated=new.replace('window_minutes: 15','window_minutes: 21')
    assert submit(a,'/playbook-designer/save',body=updated,**hidden(preview(updated),'ticket','expiry')).status_code==303
    rev=c.execute("SELECT revision FROM playbook_history WHERE name='pb-copy'").fetchone()[0]
    assert 'window_minutes: 15' in a.get('/playbook-designer?revision='+str(rev)).text
    assert submit(a,'/playbook-designer/save',body=new,**hidden(preview(new),'ticket','expiry')).status_code==303
    assert c.execute('select count(*) from playbook_runs').fetchone()[0]==count


def test_live_match_opens_only_the_record_evaluated(site):
    import hashlib
    a,v,c=site['admin'],site['viewer'],site['db']
    row=c.execute("SELECT * FROM ev.events WHERE kind='alert' LIMIT 1").fetchone()
    digest=hashlib.sha256(row['raw'].encode()).hexdigest()
    url=f"/api/events/m:{row['id']}:"
    assert a.get(url+digest).json()['uid']==row['uid']
    assert v.get(url+digest).status_code==404
    assert a.get(url+'0'*64).status_code==404


def test_disconnected_source_links_and_english_reasons(site,monkeypatch):
    from soc import webcore
    admin=site['admin']
    with monkeypatch.context() as m:
        m.setitem(webcore.state,'wazuh',None)
        page=admin.get('/sources').text
        assert 'href="/agents/000"' not in page
        assert '확인 불가' in page
    admin.cookies.set('lang','en')
    try:
        for path in ('/agents','/rules','/health','/incidents/1'):
            page=admin.get(path)
            assert page.status_code==200
            for label in ('Wazuh API 계정(ro)','MITRE 전술 +','최고 규칙 레벨 +','반복 +'):
                assert label not in page.text
    finally:
        admin.cookies.delete('lang')


@pytest.mark.parametrize("field", ["cursor", "incident", "event"])
def test_product_identifier_bounds(site, field):
    a = site["admin"]
    path = "/integrations/events"
    outside = 1 << 63
    if field == "cursor":
        reply = a.get(path, params={"cursor": f"{outside},1"})
    else:
        eid = outside if field == "event" else 1
        iid = outside if field == "incident" else 1
        reply = a.post(f"{path}/{eid}/link", data={"_csrf": a.csrf, "incident": str(iid)})
    assert reply.status_code == 400


def test_cve_disconnected_keeps_host_not_broken_link(site, monkeypatch):
    from soc import store, webcore
    monkeypatch.setitem(webcore.state, "wazuh", None)
    row = dict(cve="CVE-2099-0002", affected=[("000", "old-manager")],
               cleared=[("919", "old-agent")], n=2, last=1, sources={})
    monkeypatch.setattr(store, "cves", lambda *_: [row])
    page = site["viewer"].get("/cve").text
    assert "old-manager" in page and "old-agent" in page
    assert "/agents/000" not in page and "/agents/919" not in page


def test_builtin_playbook_conflict_explains_remedy(site):
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1] / "playbooks/pb-enrich-notify.yaml").read_text()
    a = site["admin"]
    r = a.post("/playbooks/save", data={"_csrf": a.csrf, "source": source})
    assert r.status_code == 400 and "기본 제공" in r.text and "id" in r.text


def test_dpkg_alert_explains_package_state_without_declaring_compromise():
    from soc.humanize import say
    msg = say(dict(rule_groups=",syslog,dpkg,", agent_name="lab", rule_desc="Dpkg (Debian Package) half configured"))
    assert "lab" in msg and "패키지" in msg and "half configured" in msg


def test_promote_rejects_incident_id_outside_sqlite_range(site):
    actor = site["analyst"]
    before = site["db"].execute("SELECT count(*) FROM incidents").fetchone()[0]
    for iid in ("9223372036854775808", "9" * 4500):
        r = actor.post("/explorer/promote", data={"_csrf": actor.csrf, "incident_id": iid, "uid": "synthetic"})
        assert r.status_code == 400
    assert site["db"].execute("SELECT count(*) FROM incidents").fetchone()[0] == before
