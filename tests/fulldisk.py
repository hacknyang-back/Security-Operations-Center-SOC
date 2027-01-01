"""Isolated release runner only. Run python -m tests.fulldisk in a private mount namespace."""
from contextlib import closing
from tempfile import TemporaryDirectory
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time


def count(top):
    try:
        with closing(sqlite3.connect(f"file:{top}/data/events.db?mode=ro", uri=True, timeout=5)) as c:
            return c.execute("SELECT count(*), count(DISTINCT uid) FROM events").fetchone()
    except sqlite3.Error as e:
        return str(e), 0


def line(i):
    return json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S") + ".000+0000", "id": f"{i}.1", "agent": {"id": "001", "name": "web-01"}, "manager": {"name": "m"},
                       "decoder": {"name": "app"}, "location": "/var/log/app.log", "full_log": f"app request number n{i} " + "x" * 300})


def check(top, log):
    src = os.getcwd()
    N, bad = 60_000, []

    with open(f"{top}/data/ballast", "wb") as f:      # 자리를 미리 차지해 24 MB만 남긴다. 지우면 넓어진다
        f.write(bytes(576 << 20))
    for k in ("alerts", "archives"):
        os.makedirs(f"{top}/logs/{k}", exist_ok=True)
    with open(f"{top}/soc.yaml", "w") as f:
        f.write(f"wazuh: {{logs_dir: {top}/logs}}\ndata_dir: {top}/data\nretention: {{event_days: 14, alert_days: 90}}\n")
    env = {**os.environ, "HNSOC_CONFIG": f"{top}/soc.yaml", "PYTHONPATH": src}

    def ok(name, cond, info=""):
        print(("PASS  " if cond else "FAIL  ") + name + f" — {info}", flush=True)
        if not cond:
            bad.append(name)

    def run():
        return subprocess.Popen([sys.executable, "-m", "soc.ingest"], cwd=src, env=env, stdout=log, stderr=log)

    p = None
    try:
        p = run()
        with open(f"{top}/logs/archives/archives.json", "a") as f:
            for i in range(N):
                f.write(line(i) + "\n")
        last, still = None, 0
        for _ in range(120):
            time.sleep(1)
            n = count(top)[0]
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
            if count(top)[0] == N:
                break
        got = count(top)
        ok("넓혀 주면 한 줄도 빠지거나 겹치지 않음", got == (N, N), f"{got} / {N}")
        with closing(sqlite3.connect(f"file:{top}/data/events.db?mode=ro", uri=True)) as c:
            ok("DB가 온전함", c.execute("PRAGMA integrity_check").fetchone()[0] == "ok")
    finally:
        if p is not None and p.poll() is None:
            p.terminate()
            p.wait()
    print(f"실패 {len(bad)}건")
    return bool(bad)


if __name__ == "__main__":
    with TemporaryDirectory(prefix="soc-release-") as top:
        data = os.path.join(top, "data")
        os.mkdir(data)
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=600m", "tmpfs", data], check=True)
        try:
            with open(f"{top}/log", "w") as log:
                failed = check(top, log)
        finally:
            subprocess.run(["umount", data], check=True)
        sys.exit(failed)
