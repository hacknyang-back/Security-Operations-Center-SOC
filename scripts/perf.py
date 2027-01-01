#!/usr/bin/env python3
"""옛 판과 새 판을 같은 로그로 번갈아 잰다: 메모리, 쉴 때 CPU, 시작 시간, 초당 반입 줄 수와 밀린 시간, 상관분석 속도, 화면 시간.

  git worktree add /tmp/old v1.3.1
  scripts/perf.py make  <자료 폴더> --events 1000000          # 로그를 만든다. 먼저 크기를 셈해 보여 주고, 디스크 여유가 모자라면 만들지 않는다
  scripts/perf.py run   <자료 폴더> --tree old=/tmp/old --tree new=. --times 3 --json 결과.json
  scripts/perf.py table 결과.json                            # 마크다운 표. 차이가 흔들림 안이면 '비슷함'으로 적는다

판마다 자기 코드로 만든 DB를 쓰고(같은 로그 파일을 반입한다) 실제 프로세스 두 개(soc.web, soc.ingest)를 띄워 HTTPS로 잰다. Wazuh API는 없다.
로그는 모두 만들어 낸 것이다. 부하 표식(HNSOC-LOADTEST)을 붙이지 않는다: 표식이 있으면 개요와 경보 화면이 세지 않아 빈 화면을 재게 된다."""
import argparse
import json
import os
import random
import re
import shutil
import signal
import sqlite3
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROW_BYTES = 2100        # DB에서 한 줄이 차지하는 크기(실측 1.6~1.9 KB)에 여유를 더한 값
LINE_BYTES = 620        # 로그 파일의 한 줄
FREE_FLOOR = 5 << 30    # 만든 뒤에도 남아 있어야 하는 디스크
DAYS = 7
NODES = [(f"{i:03d}", f"node-{i:02d}", f"10.0.0.{i}") for i in range(1, 9)]
SSHD = ["syslog", "sshd", "authentication_failed"]


def stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"


def record(rnd, i, when):
    """(kind, 줄) 한둘. 경보는 실제처럼 archives에도 한 번 더 적힌다."""
    aid, name, addr = rnd.choice(NODES)
    ip, user, r = f"203.0.{rnd.randint(0, 40)}.{rnd.randint(1, 254)}", f"user{rnd.randint(0, 400)}", rnd.random()
    pid, rule = rnd.randint(100, 99999), None
    if r < .20:
        log, loc, dec = f"sshd[{pid}]: Failed password for invalid user {user} from {ip} port {rnd.randint(1024, 65000)} ssh2", "/var/log/auth.log", "sshd"
        rule = {"id": "5710", "level": 5, "description": "sshd: Attempt to login using a non-existent user", "groups": SSHD + ["invalid_login"], "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]}}
    elif r < .55:
        log, loc, dec = f"sshd[{pid}]: Connection closed by {ip} port {rnd.randint(1024, 65000)} [preauth]", "/var/log/auth.log", "sshd"
    elif r < .80:
        code = rnd.choice([200, 200, 200, 404])
        log, loc, dec = f'{ip} - - "GET /app/item/{rnd.randint(1, 99999)}?q=tok{rnd.randint(0, 5000)} HTTP/1.1" {code} {rnd.randint(100, 90000)}', "/var/log/nginx/access.log", "web-accesslog"
        if code == 404:
            rule = {"id": "31101", "level": 5, "description": "Web server 400 error code.", "groups": ["web", "accesslog", "attack"]}
    elif r < .98:
        log, loc, dec = f"sudo:   {user} : TTY=pts/{rnd.randint(0, 9)} ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/systemctl restart svc{rnd.randint(0, 50)}", "journald", "sudo"
    else:       # 가릴 것이 있는 줄: viewer의 검색이 한 줄씩 다시 보는 것
        log, loc, dec = f"cron[{pid}]: sshd backup --user {user} --password Hunter-{rnd.randint(1000, 9999)} started", "/var/log/syslog", "cron"
    if rule is None and rnd.random() < .004:
        rule = {"id": "550", "level": 7, "description": "Integrity checksum changed.", "groups": ["ossec", "syscheck"]}
    j = {"timestamp": stamp(when), "id": f"{when.timestamp():.0f}.{i}", "agent": {"id": aid, "name": name, "ip": addr}, "manager": {"name": "soc"},
         "full_log": f"{when:%b %d %H:%M:%S} {name} {log}", "predecoder": {"timestamp": f"{when:%b %d %H:%M:%S}", "hostname": name}, "decoder": {"name": dec},
         "location": loc, "data": {"srcip": ip, "srcuser": user} if dec != "cron" else {}}
    if rule:
        text = json.dumps({**j, "rule": rule})
        return [("alert", text), ("event", text)]
    return [("event", json.dumps(j))]


def free(path):
    return shutil.disk_usage(path).free


def make(a):
    os.makedirs(a.dir, exist_ok=True)
    need = a.events * (LINE_BYTES * (1 + a.trees) + ROW_BYTES * a.trees)      # 판마다 로그 파일의 사본도 갖는다
    print(f"만들 로그 {a.events:,}줄: 로그 파일과 사본 {a.trees}개 약 {a.events * LINE_BYTES * (1 + a.trees) / 1e9:.1f} GB + 판 {a.trees}개의 DB 약 {a.events * ROW_BYTES * a.trees / 1e9:.1f} GB. 디스크 여유 {free(a.dir) / 1e9:.1f} GB")
    if free(a.dir) - need < FREE_FLOOR:
        sys.exit(f"만들면 여유가 {FREE_FLOOR >> 30} GiB보다 적게 남아 만들지 않습니다. --events를 줄이세요.")
    rnd, now, n, i = random.Random(a.seed), datetime.now(timezone.utc), {"alert": 0, "event": 0}, 0
    files = {}
    for kind, sub in (("alert", "alerts"), ("event", "archives")):
        os.makedirs(f"{a.dir}/logs/{sub}", exist_ok=True)
        files[kind] = open(f"{a.dir}/logs/{sub}/{sub}.json", "w")
    while sum(n.values()) < a.events:
        age = DAYS * 86400 * .995 * (1 - sum(n.values()) / a.events)
        for kind, text in record(rnd, i, now - timedelta(seconds=age)):
            files[kind].write(text + "\n")
            n[kind] += 1
        i += 1
    for f in files.values():
        f.close()
    json.dump({"events": a.events, "rows": n, "seed": a.seed, "made": time.time()}, open(f"{a.dir}/data.json", "w"))
    print("만든 줄", n, "크기", {k: os.path.getsize(f.name) for k, f in files.items()})


# ---- 한 판을 띄워 재기 -------------------------------------------------------
class Tree:
    def __init__(self, name, src, data, port):
        self.name, self.src, self.data, self.port = name, os.path.abspath(src), data, port
        self.dir = f"{data}/{name}"
        self.logs = f"{self.dir}/logs"
        self.proc = {}
        import ssl
        for sub in ("alerts", "archives"):
            os.makedirs(f"{self.logs}/{sub}", exist_ok=True)
        if not os.path.exists(f"{data}/tls/server.crt"):
            subprocess.run(["bash", f"{HERE}/scripts/gen-tls.sh", f"{data}/tls"], check=True, capture_output=True)
        self.ca = ssl.create_default_context(cafile=f"{data}/tls/ca.crt")
        self.cfg = f"{self.dir}/soc.yaml"
        with open(self.cfg, "w") as f:
            f.write(f"data_dir: {self.dir}\nlog_dir: {self.dir}/log\nwazuh: {{logs_dir: {self.logs}, api_url: 'https://127.0.0.1:1', api_cert: {data}/none}}\n"
                    f"web: {{host: 127.0.0.1, port: {port}, tls_cert: {data}/tls/server.crt, tls_key: {data}/tls/server.key}}\nretention: {{event_days: 30, alert_days: 30}}\n")
        self.env = {**os.environ, "HNSOC_CONFIG": self.cfg, "PYTHONPATH": self.src, "PYTHONDONTWRITEBYTECODE": "1"}

    def py(self, code, *args):
        return subprocess.run([sys.executable, "-c", code, *args], cwd=self.src, env=self.env, check=True, capture_output=True, text=True).stdout

    def build(self):
        """로그 파일을 이 판의 반입기로 읽어 DB를 만든다. 반환: (초, 줄)"""
        for sub in ("alerts", "archives"):
            if not os.path.lexists(f"{self.logs}/{sub}/{sub}.json"):
                shutil.copy(f"{self.data}/logs/{sub}/{sub}.json", f"{self.logs}/{sub}/{sub}.json")
        out = self.py("import time, sys, sqlite3; from soc import config, ingest; t = time.perf_counter(); cfg = config.load(); ingest.run(cfg, once=True);"
                      "print(time.perf_counter() - t, sqlite3.connect(cfg['events_db']).execute('SELECT count(*) FROM events').fetchone()[0])").split()
        self.py("from soc import auth, config, db, correlate; cfg = config.load(); c = db.open_soc(cfg['soc_db'], cfg['events_db']); correlate.run_once(c);"
                "[c.execute('SELECT 1 FROM users WHERE username=?', (u,)).fetchone() or auth.create_user(c, u, 'Perf-check-9!', r) for u, r in (('viewer', 'viewer'), ('analyst', 'analyst'))]")
        return float(out[-2]), int(out[-1])

    def fresh(self):
        """재기 전의 상태로 되돌린다. 재는 동안 로그를 덧붙이므로, 그대로 두면 뒤의 판일수록 큰 DB를 재게 된다."""
        keep = f"{self.dir}/keep"
        logs = [f"{self.logs}/{sub}/{sub}.json" for sub in ("alerts", "archives")]
        if not os.path.exists(f"{keep}/sizes.json"):
            os.makedirs(keep, exist_ok=True)
            for name in ("events.db", "soc.db"):
                c = sqlite3.connect(f"{self.dir}/{name}")
                c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                c.close()
                shutil.copy(f"{self.dir}/{name}", keep)
            with open(f"{keep}/sizes.json", "w") as f:
                json.dump([os.path.getsize(p) for p in logs], f)
        for name in ("events.db", "soc.db"):
            for tail in ("-wal", "-shm"):
                if os.path.exists(f"{self.dir}/{name}{tail}"):
                    os.unlink(f"{self.dir}/{name}{tail}")
            shutil.copy(f"{keep}/{name}", self.dir)
        for p, size in zip(logs, json.load(open(f"{keep}/sizes.json"))):
            os.truncate(p, size)

    def start(self, part, *, web_module='soc.web'):
        """프로세스를 띄우고 일할 준비가 될 때까지의 초."""
        import httpx
        t = time.perf_counter()
        before = self.status_time()
        module = web_module if part=="web" else f"soc.{part}"
        self.proc[part] = subprocess.Popen([sys.executable, "-m", module], cwd=self.src, env=self.env, stdout=subprocess.DEVNULL, stderr=open(f"{self.dir}/{part}.log", "a"))
        while time.perf_counter() - t < 120:
            if part == "web":
                try:
                    if httpx.get(f"https://127.0.0.1:{self.port}/login", verify=self.ca, timeout=2).status_code == 200:
                        return time.perf_counter() - t
                except httpx.HTTPError:
                    pass
            elif (self.status_time() or 0) > (before or 0):
                return time.perf_counter() - t
            if self.proc[part].poll() is not None:
                raise SystemExit(f"{self.name} {part}가 꺼졌습니다: {open(f'{self.dir}/{part}.log').read()[-800:]}")
            time.sleep(.02)
        raise SystemExit(f"{self.name} {part}가 뜨지 않습니다")

    def ro(self):
        return sqlite3.connect(f"file:{self.dir}/events.db?mode=ro", uri=True, timeout=10)

    def status_time(self):
        try:
            c = self.ro()
            r = c.execute("SELECT max(updated) FROM ingest_status").fetchone()[0]
            c.close()
            return r
        except sqlite3.Error:
            return None

    def stop(self):
        for p in self.proc.values():
            p.send_signal(signal.SIGTERM)
        for p in self.proc.values():
            try:
                p.wait(20)
            except subprocess.TimeoutExpired:
                p.kill()
        self.proc = {}

    def usage(self):
        """{프로세스: (CPU 초, PSS MB, 최대 RSS MB)}"""
        out, hz = {}, os.sysconf("SC_CLK_TCK")
        for k, p in self.proc.items():
            f = open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()
            pss = int(re.search(r"^Pss:\s+(\d+)", open(f"/proc/{p.pid}/smaps_rollup").read(), re.M)[1]) / 1024
            hwm = int(re.search(r"^VmHWM:\s+(\d+)", open(f"/proc/{p.pid}/status").read(), re.M)[1]) / 1024
            out[k] = ((int(f[11]) + int(f[12])) / hz, pss, hwm)
        return out

    def login(self, user):
        import httpx
        c = httpx.Client(base_url=f"https://127.0.0.1:{self.port}", verify=self.ca, timeout=120)
        r = c.post("/login", data={"username": user, "password": "Perf-check-9!"})
        assert r.status_code == 303, (self.name, user, r.status_code)
        return c


SCREENS = {"개요": ("analyst", "/"), "경보 24시간": ("analyst", "/alerts?range=24h"), "경보 7일": ("analyst", "/alerts?range=7d"),
           "경보 7일 목록": ("analyst", "/alerts?range=7d&view=list"), "탐색 24시간": ("analyst", "/explorer?range=24h"), "탐색 7일": ("analyst", "/explorer?range=7d"),
           "검색 흔한 단어 7일(분석가)": ("analyst", "/explorer?range=7d&q=sshd"), "검색 흔한 단어 7일(viewer)": ("viewer", "/explorer?range=7d&q=sshd"),
           "검색 드문 단어 7일(분석가)": ("analyst", "/explorer?range=7d&q=user77"), "검색 드문 단어 7일(viewer)": ("viewer", "/explorer?range=7d&q=user77"),
           "데이터 소스": ("analyst", "/sources"), "엔진 상태": ("analyst", "/health"), "MITRE 7일": ("analyst", "/mitre?days=7"), "규칙": ("analyst", "/rules"), "상단 상태만(/lab)": ("analyst", "/lab")}


def screens(t, repeat):
    who = {u: t.login(u) for u in ("analyst", "viewer")}
    out = {}
    for name, (user, path) in SCREENS.items():
        v = []
        for _ in range(repeat):
            s = time.perf_counter()
            r = who[user].get(path)
            v.append((time.perf_counter() - s) * 1000)
            assert r.status_code == 200, (t.name, path, r.status_code)
            if v[-1] > 8000 and len(v) >= 2:
                break
        out[name] = round(statistics.median(v), 1)
    for c in who.values():
        c.close()
    return out


def append(t, n, seed, eps=None):
    """지금 시각의 로그 n줄을 붙인다. eps가 없으면 한꺼번에."""
    rnd, sent, t0 = random.Random(seed), 0, time.monotonic()
    out = {"alert": open(f"{t.logs}/alerts/alerts.json", "a"), "event": open(f"{t.logs}/archives/archives.json", "a")}
    while sent < n:
        for kind, text in record(rnd, seed * 10_000_000 + sent, datetime.now(timezone.utc)):
            out[kind].write(text + "\n")
            sent += 1
        if eps and sent % max(1, eps // 20) < 2:
            for f in out.values():
                f.flush()
            ahead = t0 + sent / eps - time.monotonic()
            if ahead > 0:
                time.sleep(ahead)
    for f in out.values():
        f.close()
    return sent


def behind(t):
    c = t.ro()
    off = {os.path.basename(p): o for p, o in c.execute("SELECT path, offset FROM checkpoints")}
    c.close()
    return sum(os.path.getsize(f"{t.logs}/{s}/{s}.json") - off.get(f"{s}.json", 0) for s in ("alerts", "archives"))


def flood(t, n, seed):
    """n줄이 한꺼번에 왔을 때: 초당 반입 줄 수. 그동안 개요 화면을 되풀이해 열어 느려지는지도 본다."""
    c, lat, done = t.login("analyst"), [], threading.Event()

    def look():
        while not done.is_set():
            s = time.perf_counter()
            c.get("/")
            lat.append((time.perf_counter() - s) * 1000)
            time.sleep(.5)
    sent = append(t, n, seed)
    th, s = threading.Thread(target=look), time.perf_counter()
    th.start()
    while behind(t) > 0 and time.perf_counter() - s < 600:
        time.sleep(.05)
    took = time.perf_counter() - s
    done.set()
    th.join()
    return {"flood_lines": sent, "flood_seconds": round(took, 2), "flood_eps": round(sent / took), "flood_overview_ms": round(statistics.median(lat), 1) if lat else None}


def steady(t, eps, seconds, seed):
    """초당 eps줄을 seconds초 동안: Manager가 적은 시각부터 DB에 들어갈 때까지."""
    c = t.ro()
    top = c.execute("SELECT max(id) FROM events").fetchone()[0]
    sent = append(t, eps * seconds, seed, eps)
    while behind(t) > 0:
        time.sleep(.05)
    d = sorted(r[0] for r in c.execute("SELECT ingested_at-ts FROM events WHERE id>?", (top,)))
    c.close()
    return {"steady_eps": eps, "steady_lost": sent - len(d), "delay_p50_ms": d[len(d) // 2], "delay_p95_ms": d[int(len(d) * .95)], "delay_max_ms": d[-1]}


CORR = """import time, sys, tempfile, os
from soc import config, db, correlate, auth
cfg = config.load()
with tempfile.TemporaryDirectory(dir=cfg['data_dir']) as d:
    c = db.open_soc(d + '/soc.db', cfg['events_db'])
    last = c.execute("SELECT max(id) FROM ev.events").fetchone()[0]
    first = c.execute("SELECT id FROM ev.events WHERE kind='alert' ORDER BY id DESC LIMIT 1 OFFSET ?", (int(sys.argv[1]),)).fetchone()[0]
    auth.set_setting(c, 'corr_cursor', first)
    t, n = time.perf_counter(), 0
    while auth.setting(c, 'corr_cursor') < last:
        got = correlate.run_once(c)
        n += got
        if not got: break
    print(round(n / (time.perf_counter() - t)))
"""


def measure(t, a, round_, big):
    m = {}
    t.fresh()
    m["start_ingest_s"] = round(t.start("ingest"), 2)
    m["start_web_s"] = round(t.start("web"), 2)
    end = time.time() + 900        # 처음 뜬 뒤의 정리(가림 확인 등)가 끝나기를 기다린다
    while time.time() < end:
        u = t.usage()["ingest"][0]
        time.sleep(3)
        if t.usage()["ingest"][0] - u < .15:
            break
    m["screens"] = screens(t, a.repeat)
    u0, s0 = t.usage(), time.monotonic()
    time.sleep(a.idle)
    u1, span = t.usage(), time.monotonic() - s0
    for k in ("web", "ingest"):
        m[f"idle_cpu_{k}_pct"] = round((u1[k][0] - u0[k][0]) / span * 100, 2)
        m[f"idle_pss_{k}_mb"] = round(u1[k][1], 1)
    m.update(steady(t, a.eps, a.seconds, 100 + round_))
    m.update(flood(t, a.flood, 500 + round_))
    u = t.usage()
    for k in ("web", "ingest"):
        m[f"peak_rss_{k}_mb"] = round(u[k][2], 1)
    t.stop()
    m["corr_alerts_per_s"] = int(t.py(CORR, "20000" if big else "300").split()[-1])
    return m


def run(a):
    data = json.load(open(f"{a.dir}/data.json"))
    trees = [Tree(*x.split("=", 1), a.dir, 18440 + i) for i, x in enumerate(a.tree)]
    out = {"when": datetime.now(timezone.utc).isoformat(timespec="seconds"), "data": data, "cpu": os.cpu_count(), "sqlite": sqlite3.sqlite_version, "python": sys.version.split()[0],
           "versions": {t.name: re.search(r'VERSION = "(.*)"', open(f"{t.src}/soc/config.py").read())[1] for t in trees}, "build": {}, "runs": {t.name: [] for t in trees}}
    for t in trees:
        if not os.path.exists(f"{t.dir}/events.db"):
            s, n = t.build()
            out["build"][t.name] = {"seconds": round(s, 1), "rows": n, "eps": round(n / s), "db_bytes": os.path.getsize(f"{t.dir}/events.db")}
            print(t.name, out["build"][t.name], flush=True)
        elif free(a.dir) < FREE_FLOOR:
            sys.exit("디스크 여유가 5 GiB보다 적습니다")
    # 개요와 엔진 상태는 '최근 15분에 저장한 로그'를 본다. 막 만든 DB는 전부가 그 안에 들어 늦게 만든 판만 느려 보인다(1.4.0을 재다가 속았다)
    newest = max(t.ro().execute("SELECT max(ingested_at) FROM events").fetchone()[0] for t in trees) / 1000
    if (wait := newest + 16 * 60 - time.time()) > 0:
        print(f"방금 만든 자료가 식기를 {wait:.0f}초 기다린다", flush=True)
        time.sleep(wait)
    try:
        for i in range(a.times):
            for t in trees if i % 2 == 0 else trees[::-1]:       # 순서도 번갈아: 늘 뒤에 재는 쪽이 캐시의 덕을 보지 않게
                m = measure(t, a, i, data["events"] > 50_000)
                out["runs"][t.name].append(m)
                print(t.name, i + 1, json.dumps(m, ensure_ascii=False), flush=True)
    finally:
        for t in trees:
            t.stop()
        if a.json:
            os.makedirs(os.path.dirname(os.path.abspath(a.json)), exist_ok=True)
            with open(a.json, "w") as f:
                f.write(json.dumps(out, ensure_ascii=False, indent=1) + "\n")


def table(a):
    d = json.load(open(a.json))
    names = list(d["runs"])
    flat = {n: [{**{k: v for k, v in m.items() if not isinstance(v, dict)}, **{f"화면 {k} (ms)": v for k, v in m["screens"].items()}} for m in d["runs"][n]] for n in names}
    print(f"로그 {d['data']['events']:,}줄, 판마다 {len(flat[names[0]])}번, 가운데 값(가장 작은 값~가장 큰 값)\n")
    print("| | " + " | ".join(f"{n} ({d['versions'][n]})" for n in names) + " | 차이 |\n|" + "---|" * (len(names) + 2))
    for k in flat[names[0]][0]:
        v = [[m[k] for m in flat[n] if m.get(k) is not None] for n in names]
        if not all(v):
            continue
        cells = [f"{statistics.median(x):,g} ({min(x):,g}~{max(x):,g})" for x in v]
        note = ""
        if len(v) == 2:
            o, n = map(statistics.median, v)
            apart = min(v[0]) > max(v[1]) or min(v[1]) > max(v[0])      # 두 판의 폭이 겹치면 나아졌다고 하지 않는다
            note = "같음" if o == n else f"{n / o:.2f}배" if apart and o and abs(n - o) / o > .1 else "비슷함"
        print(f"| {k} | " + " | ".join(cells) + f" | {note} |")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("make"); p.add_argument("dir"); p.add_argument("--events", type=int, default=1_000_000); p.add_argument("--seed", type=int, default=1); p.add_argument("--trees", type=int, default=2)
    p = sub.add_parser("run"); p.add_argument("dir"); p.add_argument("--tree", action="append", required=True, help="이름=소스 폴더"); p.add_argument("--times", type=int, default=3)
    p.add_argument("--repeat", type=int, default=7); p.add_argument("--idle", type=int, default=45); p.add_argument("--eps", type=int, default=500); p.add_argument("--seconds", type=int, default=20)
    p.add_argument("--flood", type=int, default=30_000); p.add_argument("--json")
    p = sub.add_parser("table"); p.add_argument("json")
    args = ap.parse_args()
    {"make": make, "run": run, "table": table}[args.cmd](args)
