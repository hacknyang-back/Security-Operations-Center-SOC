"""진짜로 가득 찬 디스크: 작은 tmpfs에 DB를 두고 수집기를 돌린다. root로, 또는 root 없이 격리된 이름공간에서: unshare -rm python3 fulldisk.py <소스 폴더>
  fulldisk.py <소스 폴더>   가득 찰 때까지 넣고, 넓혀 주고, 줄마다 한 번씩 들어갔는지 센다"""
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time

src, top = os.path.abspath(sys.argv[1]), os.path.join(os.environ.get("TMPDIR", "/tmp"), "hnsoc-full")
os.makedirs(f"{top}/data", exist_ok=True)
subprocess.run(["mount", "-t", "tmpfs", "-o", "size=600m", "tmpfs", f"{top}/data"], check=True)
with open(f"{top}/data/ballast", "wb") as f:      # 자리를 미리 차지해 24 MB만 남긴다. 지우면 넓어진다
    f.write(bytes(576 << 20))
for k in ("alerts", "archives"):
    os.makedirs(f"{top}/logs/{k}", exist_ok=True)
with open(f"{top}/soc.yaml", "w") as f:
    f.write(f"wazuh: {{logs_dir: {top}/logs}}\ndata_dir: {top}/data\nretention: {{event_days: 14, alert_days: 90}}\n")
env = {**os.environ, "HNSOC_CONFIG": f"{top}/soc.yaml", "PYTHONPATH": src}
N, bad = 60_000, []


def line(i):
    return json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S") + ".000+0000", "id": f"{i}.1", "agent": {"id": "001", "name": "web-01"}, "manager": {"name": "m"},
                       "decoder": {"name": "app"}, "location": "/var/log/app.log", "full_log": f"app request number n{i} " + "x" * 300})


def ok(name, cond, info=""):
    print(("PASS  " if cond else "FAIL  ") + name + f" — {info}", flush=True)
    if not cond:
        bad.append(name)


def count():
    try:
        c = sqlite3.connect(f"file:{top}/data/events.db?mode=ro", uri=True, timeout=5)
        return c.execute("SELECT count(*), count(DISTINCT uid) FROM events").fetchone()
    except sqlite3.Error as e:
        return str(e), 0


log = open(f"{top}/log", "w")
run = lambda: subprocess.Popen([sys.executable, "-m", "soc.ingest"], cwd=src, env=env, stdout=log, stderr=log)
p = run()
with open(f"{top}/logs/archives/archives.json", "a") as f:
    for i in range(N):
        f.write(line(i) + "\n")
last, still = None, 0
for _ in range(120):
    time.sleep(1)
    n = count()[0]
    still = still + 1 if n == last else 0
    last = n
    if still >= 15:
        break
full = os.statvfs(f"{top}/data")
ok("디스크가 정말 가득 차서 멈춤", isinstance(last, int) and 0 < last < N, f"{last}건, 남은 {full.f_bavail * full.f_bsize // 1024} KB, 수집기 {'켜져 있음' if p.poll() is None else '종료 ' + str(p.returncode)}")
said = open(f"{top}/log").read().lower()
ok("까닭을 로그에 남김", "disk is full" in said, said.strip().splitlines()[-1][:200] if said.strip() else "")
if p.poll() is None:      # 가득 찬 채로 강제로 끝낸다
    p.send_signal(signal.SIGKILL); p.wait()
os.unlink(f"{top}/data/ballast")
p = run()
for _ in range(240):
    time.sleep(1)
    if count()[0] == N:
        break
got = count()
ok("넓혀 주면 한 줄도 빠지거나 겹치지 않음", got == (N, N), f"{got} / {N}")
c = sqlite3.connect(f"file:{top}/data/events.db?mode=ro", uri=True)
ok("DB가 온전함", c.execute("PRAGMA integrity_check").fetchone()[0] == "ok")
c.close(); p.terminate(); p.wait()
subprocess.run(["umount", f"{top}/data"], check=True)
print(f"\n실패 {len(bad)}건")
sys.exit(bool(bad))
