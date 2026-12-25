"""로그가 많은 v1.2.0의 DB를 새 판으로 열었을 때: viewer 검색이 빨라지기까지 걸리는 시간, 그동안 수집이 밀리는지, 반입기 메모리.
  (예전 판 폴더에서) perf.py make <자료 폴더> <건수>      (새 판 폴더에서) perf.py run <자료 폴더>
만들어 낸 로그이고 Wazuh와 systemd의 상한 없이 잰다."""
import json
import os
import resource
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

sys.path.insert(0, os.getcwd())
mode, work = sys.argv[1], os.path.abspath(sys.argv[2])


def search(cfg, q, user):
    from soc import db, store
    c = db.open_soc(cfg["soc_db"], cfg["events_db"])
    f = {"range": "7d", "test": "1", "q": q, **({"masked_only": True} if user == "viewer" else {})}
    t = time.perf_counter()
    try:
        store.search(c, f, 100); store.histogram(c, f)
        return f"{time.perf_counter() - t:.2f}초"
    except store.QueryError as e:
        return f"{time.perf_counter() - t:.2f}초에 멈춤({str(e)[:24]}…)"


if mode == "make":
    subprocess.run([sys.executable, "scripts/bench.py", "--events", sys.argv[3], "--dir", work, "--repeat", "1", "--out", work + "/bench-old.json"], check=True, stdout=subprocess.DEVNULL)
    os.makedirs(work + "/logs/archives", exist_ok=True); os.makedirs(work + "/logs/alerts", exist_ok=True)
    for f in os.listdir(work):
        if f.startswith("bench.db"):
            os.rename(f"{work}/{f}", f"{work}/{f.replace('bench.db', 'events.db')}")
        elif f in ("alert.json", "event.json"):
            os.unlink(f"{work}/{f}")
    print("만든 로그", sqlite3.connect(work + "/events.db").execute("SELECT count(*) FROM events").fetchone()[0])
    sys.exit()

from soc import config, db, ingest, maskcheck      # noqa: E402
open(work + "/soc.yaml", "w").write(f"data_dir: {work}\nlog_dir: {work}/log\nwazuh: {{logs_dir: {work}/logs}}\nretention: {{event_days: 30, alert_days: 30}}\n")
cfg = config.load(work + "/soc.yaml")
open(work + "/logs/archives/archives.json", "a").close(); open(work + "/logs/alerts/alerts.json", "a").close()
t = time.perf_counter(); db.init_events(cfg["events_db"]).close()
print(f"처음 여는 데 {time.perf_counter() - t:.1f}초")
print("올린 직후     viewer", {q: search(cfg, q, "viewer") for q in ("sshd", "Failed")}, "분석가", {q: search(cfg, q, "analyst") for q in ("sshd", "Failed")}, flush=True)
if mode == "run":
    pid = os.fork()
    if not pid:
        ingest.run(cfg); os._exit(0)
stop, sent = threading.Event(), [0]


def feed(eps=50):
    with open(work + "/logs/archives/archives.json", "a") as f:
        while not stop.is_set():
            for _ in range(eps // 10):
                now = datetime.now(timezone.utc)
                sent[0] += 1
                f.write(json.dumps({"timestamp": now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000", "id": f"live.{sent[0]}", "agent": {"id": "001", "name": "node-01", "ip": "10.0.0.1"},
                                    "manager": {"name": "bench"}, "full_log": f"live{sent[0]} sshd[1]: Failed password for bob from 203.0.113.9 port 22 ssh2", "decoder": {"name": "sshd"}, "location": "/var/log/auth.log"}) + "\n")
            f.flush(); time.sleep(.1)


threading.Thread(target=feed, daemon=True).start()
t0, lags, rss = time.monotonic(), [], 0
while time.monotonic() - t0 < 1500:
    time.sleep(5)
    c = sqlite3.connect(f"file:{cfg['events_db']}?mode=ro", uri=True, timeout=10)
    left = int(c.execute("SELECT value FROM meta WHERE key='mask_from'").fetchone()[0])
    newest = c.execute("SELECT max(ts) FROM events").fetchone()[0]
    lags.append(time.time() - newest / 1000)
    rss = max(rss, int(next(l.split()[1] for l in open(f"/proc/{pid}/status") if l.startswith("VmHWM"))) // 1024)
    if left <= 0:
        break
done = time.monotonic() - t0
stop.set(); time.sleep(5)
got = sqlite3.connect(f"file:{cfg['events_db']}?mode=ro", uri=True).execute("SELECT count(*) FROM events WHERE uid LIKE '%live.%' OR message LIKE 'live%'").fetchone()[0]
print(f"예전 로그를 다 확인하는 데 {done:.0f}초(초당 50줄을 받으면서). 그동안 수집 지연 최대 {max(lags):.1f}초, 반입기 메모리 최대 {rss} MB, 보낸 줄 {sent[0]} = 들어온 줄 {got}: {sent[0] == got}")
print("다 확인한 뒤   viewer", {q: search(cfg, q, "viewer") for q in ("sshd", "Failed")}, "분석가", {q: search(cfg, q, "analyst") for q in ("sshd", "Failed")})
os.kill(pid, 15)
sys.exit(0 if sent[0] == got and left <= 0 else 1)
