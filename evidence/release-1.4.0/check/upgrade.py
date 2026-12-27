"""v1.3.1 설치본에 만든 것이 v1.4.0으로 올린 뒤에도 남는지 본다(root로, 설치본의 Python으로).
  upgrade.py before   쓰던 사람처럼 계정·사건·설정·플레이북을 만들고 DB를 통째로 적어 둔다
  upgrade.py after    같은 것을 다시 읽어 견준다. 예전 비밀번호로 로그인하고, 예전 판에서 요청한 실행을 새 판에서 승인한다"""
import hashlib
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time

import httpx

DATA, ETC, KEEP = "/var/lib/hacknyang-soc", "/etc/hacknyang-soc", "/root/check"
BASE = os.environ["HNSOC_BASE"]
NOTE = """id: my-note
name: 내가 만든 플레이북
description: 승인을 받은 뒤 메모를 남긴다
trigger: {on: manual}
target: []
steps:
  - id: ok
    type: approval
  - id: note
    action: notify.note
    params: {message: "올리기 전 판에서 요청한 실행"}
"""
bad = []


def ok(name, cond, info=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f" — {info}" if info != "" else ""), flush=True)
    if not cond:
        bad.append(name)


def soc(name="soc"):
    c = sqlite3.connect(f"file:{DATA}/{name}.db?mode=ro", uri=True, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def one(sql, *p, db="soc"):
    r = soc(db).execute(sql, p).fetchone()
    return r and r[0]


class Web:
    def __init__(self, user, pw, cookie=None):
        self.c = httpx.Client(base_url=BASE, verify=f"{ETC}/tls/ca.crt", timeout=60)
        self.status = None
        if cookie:
            self.c.cookies.update(cookie)
        else:
            self.status = self.c.post("/login", data={"username": user, "password": pw}).status_code

    def get(self, path):
        return self.c.get(path, follow_redirects=False)

    def post(self, path, **data):
        csrf = re.search(r'name="_csrf" value="([^"]+)"', self.c.get("/account/password").text).group(1)
        return self.c.post(path, data={"_csrf": csrf, **data})


def tables(name):
    c, out = soc(name), {}      # rowid가 없는 표는 시간별 집계(source_hours)뿐이고, 켜 두면 스스로 바뀐다
    for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE '%fts%' AND name NOT LIKE 'sqlite_%' AND sql NOT LIKE '%WITHOUT ROWID%'").fetchall():
        rows = c.execute(f"SELECT rowid _r, * FROM {t}").fetchall()
        rows = [r for r in rows if t != "settings" or r["key"] not in MOVING]      # settings는 이름으로 견준다: INSERT OR REPLACE가 rowid를 새로 준다
        out[t] = {str(r["key"] if t == "settings" else r["_r"]): {k: (hashlib.sha256(r[k]).hexdigest() if isinstance(r[k], bytes) else r[k]) for k in r.keys() if k != "_r"} for r in rows}
    return out


def files():
    out = {}
    for top in (f"{DATA}/playbooks", f"{ETC}/soc.yaml", f"{ETC}/secrets.env", f"{ETC}/wazuh-api.crt", f"{ETC}/tls"):
        for d, _, fs in (os.walk(top) if os.path.isdir(top) else [(os.path.dirname(top), 0, [os.path.basename(top)])]):
            for f in fs:
                out[f"{d}/{f}"] = hashlib.sha256(open(f"{d}/{f}", "rb").read()).hexdigest()
    return out


def before():
    os.makedirs(KEEP, mode=0o700, exist_ok=True)
    first = open(f"{DATA}/initial-admin-password").read().split()[1]
    pw = {u: secrets.token_urlsafe(15) + "aZ9!" for u in ("admin", "soc-verify", "analyst1", "resp1", "viewer1")}
    a = Web("admin", first)
    a.post("/account/password", current=first, new=pw["admin"], again=pw["admin"])
    make = "import json,sys; from soc import auth,config,db; c=db.open_soc(config.load()['soc_db']);" \
           "[auth.create_user(c,*u) for u in json.load(sys.stdin)]"
    users = [["soc-verify", pw["soc-verify"], "admin", 1], ["analyst1", pw["analyst1"], "analyst", 0], ["resp1", pw["resp1"], "analyst", 1], ["viewer1", pw["viewer1"], "viewer", 0]]
    subprocess.run(["sudo", "-u", "hnsoc", "env", f"HNSOC_CONFIG={ETC}/soc.yaml", "/opt/hacknyang-soc/.venv/bin/python", "-c", make], input=json.dumps(users), text=True, check=True, cwd="/opt/hacknyang-soc")
    fd = os.open(f"{ETC}/verify-account.pass", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, pw["soc-verify"].encode()); os.close(fd)
    a = Web("admin", pw["admin"])
    ok("새 비밀번호로 로그인", a.get("/").status_code == 200)
    uid = one("SELECT uid FROM events WHERE kind='alert' AND user IS NOT NULL ORDER BY id DESC LIMIT 1", db="events")
    steps = {
        "사건 만들기": a.post("/incidents", title="올리기 전에 만든 사건"),
        "워치리스트": a.post("/watchlist", type="ip", value="203.0.113.9", label="test attacker", weight="20"),
        "검색 저장": a.post("/hunting/save", name="실패한 로그인", q="Failed", range="7d"),
        "플레이북 저장": a.post("/playbooks/save", source=NOTE),
        "보존 정책": a.post("/settings/retention", event_days="9", alert_days="31"),
        "억제 규칙": a.post("/suppressions", name="시험 억제", rule_id="5501", reason="시험", days="7"),
        "로그를 사건으로": a.post("/explorer/promote", uid=uid, title="로그에서 만든 사건"),
        "AI 설정": a.post("/ai/provider", provider="none", model="m-1", base_url="", timeout_seconds="77", max_events="33", monitoring_min_level="11"),
    }
    iid = one("SELECT id FROM incidents WHERE title='올리기 전에 만든 사건'")
    steps["메모"] = a.post(f"/incidents/{iid}/update", op="note", body="올리기 전의 메모")
    steps["담당자"] = a.post(f"/incidents/{iid}/update", op="assign", assignee="analyst1")
    for ip in ("203.0.113.51", "203.0.113.52"):      # 같은 사건에 같은 대상으로는 한 번만 요청할 수 있다
        steps[f"실행 요청 {ip}"] = a.post("/runs", playbook="my-note", incident_id=str(iid), src_ip=ip)
    for k, r in steps.items():
        ok(k, r.status_code == 303, r.status_code if r.status_code == 303 else f"{r.status_code} {re.sub('<[^>]+>', ' ', r.text)[-300:]}")
    ok("상관분석이 만든 사건이 있음", one("SELECT count(*) FROM incidents WHERE corr_rule IS NOT NULL") > 0)
    subprocess.run(["soc-ctl", "stop"], check=True)
    state = {"pw": pw, "cookies": dict(a.c.cookies), "soc": tables("soc"), "events": tables("events"), "files": files()}
    subprocess.run(["soc-ctl", "start"], check=True)
    with open(f"{KEEP}/state.json", "w") as f:
        json.dump(state, f, ensure_ascii=False)
    print("적어 둠:", {t: len(r) for t, r in {**state["soc"], **state["events"]}.items() if r})


def again():
    """올리기 직전의 상태로 다시 적는다(만든 뒤에 다른 점검이 바꾼 것이 있을 수 있다)."""
    state = json.load(open(f"{KEEP}/state.json"))
    subprocess.run(["soc-ctl", "stop"], check=True)
    state.update(soc=tables("soc"), events=tables("events"), files=files())
    subprocess.run(["soc-ctl", "start"], check=True)
    with open(f"{KEEP}/state.json", "w") as f:
        json.dump(state, f, ensure_ascii=False)


def opens():
    """로그인되고 화면이 열리는가(되돌린 판과 다시 올린 판에서)."""
    a = Web("soc-verify", open(f"{ETC}/verify-account.pass").read())
    codes = {p: a.get(p).status_code for p in ("/", "/alerts", "/explorer?range=7d&q=sshd", "/incidents?status=all", "/playbooks", "/runs", "/settings")}
    ok("로그인되고 화면이 열림", a.status == 303 and set(codes.values()) == {200}, codes)
    print("판:", re.search(r"v1\.\d+\.\d+", a.get("/").text).group(0))


# 켜 두면 스스로 바뀌는 것: 로그인 시각, 반입 위치와 상태, 지표
LIVE = {"sessions": None, "checkpoints": None, "ingest_status": None, "mask_check": None, "users": {"last_login", "failed", "locked_until"}, "meta": None,
        "suppressions": {"hits", "last_hit"}}
# 켜 둔 서버에는 로그가 계속 들어온다. 그사이 경보가 더 붙은 사건은 점수와 시각이 달라지는 것이 맞다. 증거가 늘지 않았는데 달라졌으면 실패다
GROWN = {"risk_detail", "risk_score", "severity", "last_event_ts", "updated"}
MOVING = {"corr_cursor", "corr_seen_ts"}      # 상관분석이 어디까지 읽었는지. 켜 두면 계속 앞으로 간다


def same(state):
    lost, changed = {}, {}
    for name in ("soc", "events"):
        now = tables(name)
        grew = lambda rid: sum(str(r["incident_id"]) == rid for r in now["evidence"].values()) > sum(str(r["incident_id"]) == rid for r in state["soc"]["evidence"].values())
        for t, rows in state[name].items():
            for rid, row in rows.items():
                new = now.get(t, {}).get(rid)
                skip = LIVE.get(t, set())
                if new is None:
                    if skip is not None:
                        lost.setdefault(t, []).append(rid)
                elif skip is not None:
                    d = {k: (row[k], new.get(k)) for k in row if k not in skip and row[k] != new.get(k)}
                    if t == "incidents" and set(d) <= GROWN and d and grew(rid):
                        continue
                    if d:
                        changed.setdefault(t, []).append((rid, d))
    ok("없어진 행 0", not lost, {t: len(r) for t, r in lost.items()} or sum(len(r) for n in ("soc", "events") for r in state[n].values()))
    ok("달라진 행 0", not changed, str(changed)[:600] if changed else "")
    f = files()
    ok("설정·비밀값·인증서·플레이북 파일이 같음", all(f.get(k) == v for k, v in state["files"].items()), f"{len(state['files'])}개")


def kept():
    """실패한 올리기를 되돌린 뒤: 데이터와 로그인이 그대로인가."""
    state = json.load(open(f"{KEEP}/state.json"))
    same(state)
    ok("예전 비밀번호로 로그인", Web("admin", state["pw"]["admin"]).status == 303)
    opens()


def after():
    state = json.load(open(f"{KEEP}/state.json"))
    same(state)
    old = Web(None, None, state["cookies"])
    ok("올리기 전의 로그인이 살아 있음", old.get("/").status_code == 200)
    who = {u: Web(u, p) for u, p in state["pw"].items()}
    ok("다섯 계정 모두 예전 비밀번호로 로그인", all(w.status == 303 and w.get("/").status_code == 200 for w in who.values()), {u: w.status for u, w in who.items()})
    page = who["admin"].get("/playbooks?id=my-note").text
    ok("내 플레이북이 열리고 오류가 없음", "내가 만든 플레이북" in page and "형식 오류" not in page)
    settings = who["admin"].get("/settings").text
    ok("보존 정책이 그대로", 'value="9"' in settings and 'value="31"' in settings)
    ai = who["admin"].get("/ai/provider").text
    ok("AI 설정이 그대로", 'value="77"' in ai and 'value="33"' in ai and 'value="m-1"' in ai)
    ok("판 표시", f"v{os.environ['WANT']}" in who["admin"].get("/").text, os.environ["WANT"])
    nav = sorted(set(re.findall(r'href="(/[a-z][a-z/-]*)"', who["admin"].get("/").text)) - {"/logout"})
    for u in ("admin", "analyst1", "resp1", "viewer1"):
        codes = {p: who[u].get(p).status_code for p in nav}
        ok(f"{u}: 화면 {len(nav)}개", all(c in ((200,) if u == "admin" else (200, 303, 403)) for c in codes.values()), {p: c for p, c in codes.items() if c != 200})
    # 예전 판에서 admin이 요청한 실행 둘: 승인자가 셋(admin은 responder, soc-verify, resp1)이므로 스스로는 못 하고 다른 사람은 된다
    runs = [r["id"] for r in soc().execute("SELECT id FROM playbook_runs WHERE status='waiting_approval' ORDER BY id")]
    ok("승인을 기다리던 실행이 남아 있음", len(runs) == 2, runs)

    def approve(w, rid):
        h = re.search(r'name="hash" value="([^"]+)"', w.get(f"/runs/{rid}").text)
        return w.post(f"/runs/{rid}/approve", hash=h.group(1) if h else one("SELECT params_hash FROM playbook_runs WHERE id=?", rid) or "")
    r = approve(who["admin"], runs[0])
    ok("다른 승인자가 있으면 자기 요청은 승인할 수 없음", r.status_code == 400 and "다른" in r.text and one("SELECT status FROM playbook_runs WHERE id=?", runs[0]) == "waiting_approval", r.status_code)
    r = approve(who["resp1"], runs[0])
    for _ in range(30):
        if one("SELECT status FROM playbook_runs WHERE id=?", runs[0]) not in ("waiting_approval", "running"):
            break
        time.sleep(1)
    ok("다른 승인자가 승인하면 끝까지 됨", one("SELECT status FROM playbook_runs WHERE id=?", runs[0]) == "succeeded", (r.status_code, one("SELECT status FROM playbook_runs WHERE id=?", runs[0])))
    r1 = who["admin"].post("/settings/approval", self_approval="1")
    r2 = approve(who["admin"], runs[1])
    time.sleep(5)
    ok("설정에서 풀면 자기 요청도 승인됨", r1.status_code == 303 and one("SELECT status FROM playbook_runs WHERE id=?", runs[1]) == "succeeded", (r2.status_code, one("SELECT status FROM playbook_runs WHERE id=?", runs[1])))
    ok("둘 다 감사 기록에 남음", one("SELECT count(*) FROM audit WHERE action='settings.self_approval'") == 1)
    who["admin"].post("/settings/approval", self_approval="0")
    # 로그의 비밀값: 분석가는 가려진 줄을 보고, viewer는 맞혀 볼 수 없다
    v, an = who["viewer1"], who["analyst1"]
    seen = lambda w, q: w.get(f"/explorer?range=7d&q={q}").text
    ok("분석가가 비밀번호 든 줄을 찾으면 값이 가려져 나옴", "[MASKED" in seen(an, "hnsoc-secret") and "Hunter-9x" not in seen(an, "hnsoc-secret"))
    ok("viewer가 가려진 값으로 찾으면 나오지 않음", "data-uid" not in seen(v, "Hunt*"))
    a_, b_ = (v.get(f"/explorer?range=7d&user={u}").text for u in ("password%3DHunter-9x", "password%3DWrong-9x"))
    strip = lambda s: re.sub(r"Hunter-9x|Wrong-9x|nonce=\S+|\d{2}:\d{2}:\d{2}", "", s)
    ok("viewer가 가려질 값으로 거르면 맞든 틀리든 같은 안내", "가려지는 값" in a_ and strip(a_) == strip(b_))


def outside():
    """바깥으로 나가는 연결: 실제 https 서버로 연결 테스트, 이 컴퓨터에 띄운 가짜 AI 서버로 사건 분석, 아무것도 보내지 않는 연결 끊기."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    a = Web("soc-verify", open(f"{ETC}/verify-account.pass").read())
    host = os.environ["REAL_HOST"]
    ok("연동 등록", a.post("/integrations/connectors", name="real", type="web", base_url=f"https://{host}/").status_code == 303)
    cid = one("SELECT id FROM connectors WHERE name='real'")
    t = time.time()
    a.post(f"/integrations/connectors/{cid}/test")
    r = soc().execute("SELECT status, detail FROM connectors WHERE id=?", (cid,)).fetchone()
    ok("실제 https 서버로 연결 테스트", r["status"] == "PARTIAL" and "HTTPS 도달 확인" in r["detail"], f"{r['detail']} · {time.time() - t:.1f}초")
    a.post("/ai/provider", provider="openai_compat", model="m", base_url=f"https://{host}/v1", timeout_seconds="20", max_events="50", monitoring_min_level="10")
    a.post("/ai/provider/test")
    msg = json.loads(one("SELECT value FROM settings WHERE key='ai_last_test'"))["msg"]
    ok("AI 주소가 실제 https 서버에 닿음(AI 서버가 아니므로 오류 응답을 받는다)", "HTTPStatusError" in msg, msg[:120])
    slow, asked = threading.Event(), []

    class Fake(BaseHTTPRequestHandler):
        def do_POST(self):
            q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            asked.append(q["messages"][1]["content"])
            ids = re.findall(r'"id": "(E\d+)"', asked[-1])[:2]
            out = json.dumps({"model": "fake-1", "choices": [{"message": {"content": json.dumps({"summary": "시험 응답", "verdict": "needs_more_info", "confidence": 0.5, "evidence_ids": ids,
                              "findings": [], "missing_info": [], "suggested_actions": []})}}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
            try:
                for b in (out[i:i + 1] for i in range(len(out))) if slow.is_set() else [out]:
                    self.wfile.write(b); self.wfile.flush()
                    if slow.is_set():
                        time.sleep(1)
            except OSError:
                pass

        def log_message(self, *x):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    a.post("/ai/provider", provider="openai_compat", model="m", base_url=f"http://127.0.0.1:{srv.server_port}/v1", timeout_seconds="10", max_events="50", monitoring_min_level="10")
    iid = one("SELECT id FROM incidents WHERE corr_rule IS NOT NULL ORDER BY id DESC LIMIT 1")

    def analyze():
        a.post(f"/incidents/{iid}/analyze")
        t = time.time()
        while time.time() - t < 60 and one("SELECT status FROM ai_analyses ORDER BY id DESC LIMIT 1") == "running":
            time.sleep(.5)
        r = soc().execute("SELECT status, error, model, duration_ms, invalid_refs, sent_evidence FROM ai_analyses ORDER BY id DESC LIMIT 1").fetchone()
        return dict(r)
    r = analyze()
    ok("같은 서버의 AI로 사건 분석(가짜 응답)", r["status"] == "done" and r["invalid_refs"] == "[]" and asked, r)
    ok("AI에 보낸 글에 비밀값이 없음", "Hunter-9x" not in "".join(asked))
    slow.set()
    r = analyze()
    ok("한 글자씩 답하는 AI는 정한 시간(10초, 재시도 한 번)에 끝남", r["status"] == "failed" and "Timeout" in (r["error"] or "") and r["duration_ms"] < 25000, r)
    a.post("/ai/provider", provider="none", model="m-1", base_url="", timeout_seconds="77", max_events="33", monitoring_min_level="11")
    import socket
    import ssl
    x = ssl.create_default_context(cafile=f"{ETC}/tls/ca.crt")
    h, p = re.match(r"https://([^:/]+):(\d+)", BASE).groups()
    t = time.time()
    with x.wrap_socket(socket.create_connection((h, int(p))), server_hostname=h) as s:
        s.settimeout(40)
        try:
            got = s.recv(1)
        except OSError:
            got = b""
    ok("아무것도 보내지 않는 연결은 약 10초 뒤 끊김", got == b"" and 8 < time.time() - t < 14, f"{time.time() - t:.1f}초")


def restore():
    """백업한 때로 돌아가는가."""
    a = Web("soc-verify", open(f"{ETC}/verify-account.pass").read())
    f = subprocess.run(["soc-ctl", "backup"], check=True, capture_output=True, text=True, cwd="/tmp").stdout.split()[-1]
    a.post("/incidents", title="백업 뒤에 만든 사건")
    n = one("SELECT count(*) FROM incidents")
    r = subprocess.run(["soc-ctl", "restore", f], capture_output=True, text=True, cwd="/root")
    time.sleep(4)
    ok("복구 명령", r.returncode == 0, (r.stdout + r.stderr)[-200:])
    ok("백업 뒤에 만든 사건이 사라짐", one("SELECT count(*) FROM incidents") == n - 1 and not one("SELECT count(*) FROM incidents WHERE title='백업 뒤에 만든 사건'"))
    ok("모두 로그아웃됨", a.get("/").status_code == 303)
    ok("다시 로그인됨", Web("soc-verify", open(f"{ETC}/verify-account.pass").read()).status == 303)


globals()[sys.argv[1]]()
print(f"\n실패 {len(bad)}건" + ("" if not bad else ": " + " / ".join(bad)))
sys.exit(bool(bad))
