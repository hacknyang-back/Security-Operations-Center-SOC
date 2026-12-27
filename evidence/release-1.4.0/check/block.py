"""진짜 Wazuh Manager와 진짜 에이전트(컨테이너)에서 차단을 승인하고, 겹치게 하고, 콘솔을 죽여 본다. root로, 설치본의 Python으로.
  block.py  끝나면 실패 수를 말한다. 방화벽은 컨테이너 안에서 직접 읽는다: 콘솔이 한 말과 실제가 같은지 보려는 것이다."""
import os
import re
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.argv = [sys.argv[0], "opens"]
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "upgrade.py")).read().rsplit("\n\nglobals()", 1)[0]
exec(compile(src, "upgrade.py", "exec"))
import json  # noqa: E402

sh = lambda *a: subprocess.run(a, capture_output=True, text=True)
ip = sh("docker", "inspect", "-f", "{{.NetworkSettings.IPAddress}}", "hnsoc-client").stdout.strip()
web = sh("docker", "inspect", "-f", "{{.NetworkSettings.IPAddress}}", "hnsoc-web").stdout.strip()
rules = lambda: sum(1 for x in sh("docker", "exec", "hnsoc-web", "iptables", "-S").stdout.splitlines() if ip in x and "INPUT" in x)
reach = lambda: "hello" in sh("docker", "exec", "hnsoc-client", "sh", "-c", f"nc -w 3 {web} 8080 </dev/null").stdout
state = json.load(open(f"{KEEP}/state.json"))
login = lambda u: Web(u, state["pw"][u])
admin, resp = login("admin"), login("resp1")


def until(f, seconds, step=1):
    t = time.time()
    while time.time() - t < seconds:
        if f():
            return time.time() - t
        time.sleep(step)
    return None


status = lambda rid: one("SELECT status FROM playbook_runs WHERE id=?", rid)


def request(iid):
    r = admin.post("/runs", playbook="pb-block-ip", incident_id=str(iid), agent_id=agent, src_ip=ip)
    return int(re.search(r"/runs/(\d+)", r.headers["location"]).group(1)) if r.status_code == 303 else (r.status_code, re.sub("<[^>]+>", " ", r.text)[-300:])


def approve(rid):
    until(lambda: status(rid) == "waiting_approval", 30, .2)
    h = one("SELECT params_hash FROM playbook_runs WHERE id=?", rid)
    return lambda w: w.post(f"/runs/{rid}/approve", hash=h).status_code


agent = sh("/var/ossec/bin/agent_control", "-l").stdout
agent = re.search(r"ID: (\d+), Name: web-01", agent).group(1)
ok("에이전트가 붙음", agent != "000", agent)
# 노드의 로그가 Manager를 지나 DB까지 오는지 먼저 본다: 막 켠 에이전트는 파일을 아직 열지 않았을 수 있다
def arrives():
    subprocess.run(["docker", "exec", "-i", "hnsoc-web", "sh", "-c", "cat >> /var/log/auth.log"], input=time.strftime("%b %e %H:%M:%S") + " web-01 hnsoc-app[9]: hnsoc-ready\n", text=True, check=True)
    time.sleep(2)
    return one("SELECT count(*) FROM events WHERE message LIKE '%hnsoc-ready%'", db="events")


got = until(arrives, 180)
ok("노드의 로그가 콘솔까지 옴", got is not None, f"{got and round(got, 1)}초")
if got is None:
    print(sh("docker", "exec", "hnsoc-web", "sh", "-c", "grep -iE 'logcollector|auth.log|error' /var/ossec/logs/ossec.log | tail -15; tail -3 /var/log/auth.log").stdout)
# 공격은 로그로만 만든다: 노드의 auth.log에 실패 줄을 적는다
for i in range(8):
    line = time.strftime("%b %e %H:%M:%S") + f" web-01 sshd[{4000 + i}]: Failed password for root from {ip} port {52000 + i} ssh2"
    subprocess.run(["docker", "exec", "-i", "hnsoc-web", "sh", "-c", "cat >> /var/log/auth.log"], input=line + "\n", text=True, check=True)
    time.sleep(.3)
iid = lambda: one("SELECT id FROM incidents WHERE corr_key=? AND status!='closed' ORDER BY id DESC LIMIT 1", f"ip:{ip}")
took = until(iid, 120)
ok("노드의 실패 로그가 사건이 됨", took is not None, f"{took and round(took, 1)}초")
inc = iid()
# 사건은 다섯 번째 줄에서 생긴다. 뒤의 세 줄이 오기를 기다렸다 센다: 바로 세면 아직 오지 않은 것과 빠진 것을 가를 수 없다
count = lambda: one("SELECT count(*) FROM evidence WHERE incident_id=?", inc)
all8 = until(lambda: count() >= 8, 60)
n = count()
other = one("SELECT count(*) FROM evidence WHERE incident_id=? AND added_by='correlation' AND snapshot NOT LIKE ?", inc, f"%{ip}%")
ok("상관분석이 넣은 증거는 그 주소의 로그뿐", n >= 8 and other == 0, (n, other, f"{all8 and round(all8, 1)}초 뒤 다 모임"))      # 나머지는 '같은 노드의 같은 계정'처럼 까닭을 달고 붙은 관련 로그다
until(lambda: rules() == 0, 300)      # 앞서 돌린 시험의 차단이 남아 있으면 풀리기를 기다린다
ok("막기 전에는 접속됨", reach() and rules() == 0)

arlog = lambda: sh("docker", "exec", "hnsoc-web", "cat", "/var/ossec/logs/active-responses.log").stdout
before_log = arlog()
# 1. 같은 실행을 둘이 동시에 승인한다
a = request(inc)
go_, codes = approve(a), []
who = [login("resp1"), login("soc-verify")]
ts = [threading.Thread(target=lambda w=w: codes.append(go_(w))) for w in who]
[t.start() for t in ts]; [t.join() for t in ts]
ok("동시 승인은 하나만 됨", sorted(codes) == [303, 400], codes)
took = until(lambda: rules() > 0, 60)
ok("노드의 방화벽에 차단이 들어감", took is not None and rules() == 1, rules())
ok("막힌 동안 접속되지 않음", not reach())
# 2. 풀리기 전에 같은 대상을 한 번 더
b = request(inc)
if isinstance(b, int):
    code = approve(b)(resp)
    until(lambda: status(b) not in ("pending", "running", "verifying", "waiting_approval"), 60)
    ok("풀리기 전에 같은 주소를 또 막지 않음", status(b) == "failed" and rules() == 1, (code, status(b), one("SELECT error FROM run_steps WHERE run_id=? AND error IS NOT NULL", b)))
else:
    ok("풀리기 전에 같은 주소를 또 막지 않음", rules() == 1, b)
took = until(lambda: status(a) in ("succeeded", "failed", "interrupted"), 300)
ok("차단이 풀린 것을 확인하고 끝남", status(a) == "succeeded" and rules() == 0 and reach(), (status(a), rules(), took and round(took)))
adds = arlog()[len(before_log):]
ok("명령은 한 번씩만 나감(add 1, delete 1)", (adds.count('"command":"add"'), adds.count('"command":"delete"')) == (1, 1), (adds.count('"command":"add"'), adds.count('"command":"delete"')))

# 3. 막아 둔 채로 콘솔을 강제로 끝낸다
c = request(inc)
ok("다시 요청됨", isinstance(c, int), c)
approve(c)(resp)
until(lambda: rules() == 1, 60)
until(lambda: one("SELECT status FROM run_steps WHERE run_id=? AND action='wazuh.ar.await_unblock'", c) in ("running", "verifying"), 60)
subprocess.run(["systemctl", "kill", "-s", "KILL", "hnsoc-web"], check=True)
ok("콘솔이 스스로 다시 뜸", until(lambda: sh("systemctl", "is-active", "hnsoc-web").stdout.strip() == "active" and status(c) == "interrupted", 60) is not None, status(c))
ok("끊긴 실행을 성공이라고 하지 않음", status(c) == "interrupted")
told = lambda: one("SELECT count(*) FROM timeline WHERE ref=? AND body LIKE '%차단 해제를 확인했습니다%'", f"run:{c}")
took = until(told, 300)
ok("이어받아 풀린 것을 한 번 알림", told() == 1 and rules() == 0, (told(), took and round(took)))

# 4. 막은 뒤 에이전트를 끈다: 해제를 볼 수 없다
d = request(inc)
approve(d)(login("resp1"))
until(lambda: rules() == 1, 60)
until(lambda: one("SELECT status FROM run_steps WHERE run_id=? AND action='wazuh.ar.await_unblock'", d) in ("running", "verifying"), 60)
sh("docker", "exec", "hnsoc-web", "/var/ossec/bin/wazuh-control", "stop")
until(lambda: status(d) in ("succeeded", "failed", "interrupted"), 400)
ok("해제를 못 봤으면 성공이라고 하지 않음", status(d) != "succeeded", status(d))
missing = lambda: one("SELECT count(*) FROM timeline WHERE ref=? AND body LIKE '%확인하지 못했습니다%'", f"run:{d}")
until(missing, 200)
ok("못 풀었을 수 있다고 알림", missing() >= 1, (missing(), "방화벽에 남은 규칙", rules()))
page = login("soc-verify").get("/").text
ok("개요가 이상 없음이라고 하지 않음", "풀렸는지 확인하지 못한 차단이 있습니다" in page)
print(f"\n실패 {len(bad)}건" + ("" if not bad else ": " + " / ".join(bad)))
sys.exit(bool(bad))
