"""장애를 겹쳐 규칙을 깨 보는 모델(docs/RULES.md). 진짜 반입기·상관분석·대응 코드를, 가짜 시계·가짜 Wazuh·가짜 방화벽 위에서 무작위 순서로 돌린다.

이야기는 [["attack","001"],["ingest",["die",3]],["ask","001",0],...] 같은 평범한 목록이다. 그래서 Hypothesis 없이도 다시 돌리고, 줄이고, 파일로 남길 수 있다.
한 걸음마다 '우리가 적은 것'을 '실제로 일어난 것'(쓴 로그, 보낸 명령, 방화벽의 상태)과 견준다. 실제 차단은 하지 않는다: 방화벽은 파이썬 사전이다.

  python -m tests.soc_model --minutes 50 --workers 4 --seed 1 --out broken/     발행 전의 긴 판
  python -m tests.soc_model --replay tests/broken/이름.json                      깨졌던 이야기 다시 돌리기
"""
import argparse
import functools
import gzip
import json
import os
import re
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from soc import config, correlate, db, incidents, ingest, maskcheck, related, soar, store, webcore, wazuh

START = 1_798_000_000_000
NODES = {"001": "192.0.2.11", "002": "192.0.2.12"}
IPS = ("203.0.113.7", "2001:db8::7")
TIMEOUT = 180
COUNTS = {}
BLOCK = "wazuh.ar.firewall_drop"


class Broken(AssertionError):
    pass


class Died(BaseException):
    """강제 종료. BaseException이라서 제품의 except Exception이 받아 낼 수 없다."""


class Clock:
    """제품 모듈이 보는 time. 잠들면 진짜로 자지 않고 시계만 간다."""
    def __init__(self, world):
        self.w = world

    def time(self):
        return self.w.now / 1000

    monotonic = perf_counter = time

    def sleep(self, s):
        self.w.sleeps(s)

    def __getattr__(self, name):
        return getattr(time, name)


class Conn:
    """k번째 SQL에서 죽거나(die) 잠겼다고 답하는(lock) DB 연결."""
    def __init__(self, c, fault=None):
        self.__dict__.update(c=c, fault=None)
        self.arm(fault)

    def arm(self, fault):
        self.__dict__["fault"] = list(fault) if fault else None

    def _tick(self):
        if self.fault:
            self.fault[1] -= 1
            if self.fault[1] < 0:
                kind, self.__dict__["fault"] = self.fault[0], None
                note(f"{kind} 중간에")
                raise Died if kind == "die" else sqlite3.OperationalError("database is locked" if kind == "lock" else "database or disk is full")

    def execute(self, sql, *a):
        if not sql.startswith("ROLLBACK"):
            self._tick()
        return self.c.execute(sql, *a)

    def executemany(self, *a):
        self._tick()
        return self.c.executemany(*a)

    def __getattr__(self, name):
        return getattr(self.c, name)


def note(k):
    COUNTS[k] = COUNTS.get(k, 0) + 1


class World:
    def __init__(self, folder):
        self.dir, self.now, self.story, self.seq, self.day = Path(folder), START, [], 0, 1
        self.logs = {"alert": self.dir / "alerts" / "alerts.json", "event": self.dir / "archives" / "archives.json"}
        for p in self.logs.values():
            p.parent.mkdir(parents=True)
            p.touch()
        # 실제로 일어난 것
        self.lines, self.junk, self.half, self.destroyed, self.destroyed_at = {}, [], {}, set(), None      # 쓴 줄 {번호: (종류, 원문)}
        self.attacks = {}                   # {주소: [번호]}
        self.walls, self.sent = [], []      # 실제 차단 [{agent, ip, run, at, until, released}], 보낸 명령 [(run, agent, ip)]
        self.stuck, self.mute = set(), set()  # 풀지 못하는 노드, Manager는 연결됐다고 하지만 명령을 듣지 못하는 노드
        self.yes, self.targets = {}, {}     # 우리가 승인한 실행 {run: 대상}, 요청할 때의 대상
        self.api, self.during, self.queue, self.was_cut, self.endless, self.deep, self.blamed = "ok", [], [], False, set(), 0, None
        self.old = [(m, "time", m.time) for m in (db, store, soar, ingest, correlate, maskcheck, incidents, related) if hasattr(m, "time")]
        self.old += [(soar, "_pool", soar._pool), (soar, "_state", soar._state), (soar, "execute", soar.execute), (webcore, "get_db", webcore.get_db),
                     (ingest, "MAX_LINE", ingest.MAX_LINE)]
        clock = Clock(self)
        for m, k, _ in self.old:
            if k == "time":
                setattr(m, k, clock)
        ingest.MAX_LINE = 1 << 20
        self.state_wazuh = webcore.state.get("wazuh")
        self.cfg = {**config.load(str(self.dir / "none.yaml")), "data_dir": str(self.dir), "events_db": str(self.dir / "events.db"), "soc_db": str(self.dir / "soc.db")}
        self.cfg["protected"] = {"agents": ["000"], "ips": [], "cidrs": []}
        webcore.state["wazuh"] = self
        soar._pool, soar._state = self, {"cfg": self.cfg, "wazuh": self}
        soar.execute = functools.partial(soar.execute, sleep=clock.sleep)
        webcore.get_db = lambda: self.c
        self.tails = self.c = self.quiet_since = None
        self.stopped = {"ingest": START, "web": START}
        self.start_ingest()
        self.start_web()
        correlate.run_once(self.c)
        self.cases = [incidents.create(self.c, f"사건 {i}", "manual", "analyst1", "human") for i in (1, 2)]
        self.write([self.line("event", "001", "first line")])
        self.ingest()

    def close(self):
        for m, k, v in self.old:
            setattr(m, k, v)
        webcore.state["wazuh"] = self.state_wazuh
        soar._live.clear()
        for c in (self.c, self.ev):
            if c:
                c.close()

    # ---- 가짜 Wazuh Manager(콘솔이 보는 것) ------------------------------------
    @property
    def status(self):
        return "down" if self.api == "down" else "ok"

    error, daemons, info = None, {}, {}

    @property
    def agents(self):
        return [{"id": "000", "name": "soc", "status": "active", "ip": "127.0.0.1"}] + [{"id": k, "name": f"node-{k}", "status": "active", "ip": v} for k, v in NODES.items()]

    def agent(self, i):
        return next((a for a in self.agents if a["id"] == i), None)

    def technique_tactics(self):
        return {}

    def blame(self, what):
        """제품이 부른 자리에서 깨진 것을 봤다. 여기서 던지면 제품의 except가 삼키므로 적어 두고, 걸음이 끝날 때 말한다."""
        self.blamed = self.blamed or what

    def active_response(self, agent, command, arguments=None, alert=None):
        run, ip, how = int(alert["rule"]["description"].rsplit(" ", 1)[1]), alert["data"]["srcip"], self.api
        self.events("sending")
        if how == "down":
            raise wazuh.WazuhError("연결 실패")
        if how == "refuse":
            raise wazuh.WazuhError("HTTP 403")
        if how == "die-before":
            self.api = "ok"
            raise Died
        self.sent.append((run, agent, ip))
        note("명령을 보냄")
        if run not in self.yes:
            self.blame(f"승인하지 않은 실행 #{run}이 명령을 보냄")
        elif self.yes[run] != (agent, ip):
            self.blame(f"승인한 대상 {self.yes[run]}과 다른 {(agent, ip)}을 차단함")
        if [s[0] for s in self.sent].count(run) > 1:
            self.blame(f"실행 #{run}이 같은 명령을 두 번 보냄")
        if any(w["agent"] == agent and w["ip"] == ip and w["released"] is None and self.now < w["until"] for w in self.walls):
            self.blame(f"이미 차단된 {agent} {ip}를 다시 차단함")
        if how == "lost":                      # 요청이 가다가 사라졌다. 콘솔은 그것을 모른다
            self.fail_unknown(run)
        if agent not in self.mute:
            self.walls.append({"agent": agent, "ip": ip, "run": run, "at": self.now, "until": self.now + TIMEOUT * 1000, "released": None})
            self.write([self.ar_line(agent, ip, "add")])
        self.events("sent")
        if how == "die-after":
            self.api = "ok"
            raise Died
        if how == "late":
            self.fail_unknown(run)
        return {"affected_items": [agent]}

    def fail_unknown(self, run):
        e = wazuh.WazuhError("답이 없음")
        e.unknown = True
        raise e

    # ---- 시간 ------------------------------------------------------------------
    def tick(self, seconds):
        self.now += int(seconds * 1000)
        for w in self.walls:
            if w["released"] is None and w["until"] <= self.now and w["agent"] not in self.stuck:
                w["released"] = w["until"]
                self.write([self.ar_line(w["agent"], w["ip"], "delete", w["until"])])

    def sleeps(self, seconds):
        """실행기가 기다리는 동안: 시계가 가고, 반입기는 살아 있으면 계속 읽는다."""
        self.tick(max(seconds, 10))
        self.events("waiting")
        if self.tails:
            self.poll()

    def events(self, when):
        """대응이 도는 도중에 끼어드는 일."""
        for e in [x for x in self.during if x[0] == when]:
            self.during.remove(e)
            note(f"도중에 {e[1]}")
            self.step(e[1], *e[2:], inside=True)

    # ---- 로그 쓰기 ---------------------------------------------------------------
    def line(self, kind, node, text, rule="1002", level=3, at=None, **data):
        self.seq += 1
        when = datetime.fromtimestamp((at or self.now) / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{(at or self.now) % 1000:03d}+0000"
        d = {"timestamp": when, "k": self.seq, "agent": {"id": node, "name": f"node-{node}"}, "full_log": text, "location": "journald", "decoder": {"name": "sshd"},
             **({"data": data} if data else {})}
        if kind == "alert":
            groups = {"5760": ["sshd", "authentication_failed"], "651": ["active_response"], "652": ["active_response"]}.get(rule, ["syslog"])
            d.update(id=f"{(at or self.now) // 1000}.{self.seq}", rule={"id": rule, "level": level, "description": "x", "groups": groups})
        return kind, self.seq, json.dumps(d, ensure_ascii=False, separators=(",", ":"))

    def ar_line(self, agent, ip, command, at=None):
        return self.line("alert", agent, f"active-response {command}", "651" if command == "add" else "652", 3, at, command=command,
                         parameters={"alert": {"data": {"srcip": ip}}, "program": "active-response/bin/firewall-drop"})

    def write(self, lines):
        for kind, k, text in lines:
            with open(self.logs[kind], "a", encoding="utf-8") as f:
                f.write(self.half.pop(kind, "") and "\n" or "")
                f.write(text + "\n")
            self.lines[k] = (kind, text)

    # ---- 반입기 ------------------------------------------------------------------
    def start_ingest(self):
        self.ev = Conn(db.init_events(self.cfg["events_db"]))
        self.ev.execute("PRAGMA busy_timeout=20")
        self.tails = [ingest.Tail(self.ev, str(p), k, {"batch_lines": 5, "max_read_bytes": 4096}) for k, p in self.logs.items()]
        self.stopped["ingest"] = None

    def stop_ingest(self):
        if self.tails:
            for t in self.tails:
                for f in (t.f, t.old):
                    if f:
                        f.close()
            self.ev.close()      # 끝맺지 않은 트랜잭션은 SQLite가 버린다
            self.tails, self.stopped["ingest"] = None, self.now

    def poll(self):
        """run()의 한 바퀴: 읽고, 오류는 다음 주기로 넘기고, 상태를 적는다."""
        try:
            for t in self.tails:
                try:
                    t.poll()
                except sqlite3.OperationalError:
                    pass
            try:
                for t in self.tails:
                    t._commit_status(eps=0)
                while maskcheck.backfill(self.ev) or maskcheck.fill_shown(self.ev):
                    pass
            except sqlite3.OperationalError:
                db.rollback(self.ev)
        except Died:
            self.stop_ingest()
            self.start_ingest()

    def ingest(self, fault=None, rounds=40):
        if self.tails:
            self.ev.arm(fault)
            for _ in range(rounds):
                self.poll()

    def stored(self):
        """저장된 줄 {번호: 몇 번}. 판정은 제품의 연결이 아니라 따로 연 읽기 전용 연결로 한다."""
        c, out = sqlite3.connect(f"file:{self.cfg['events_db']}?mode=ro", uri=True), {}
        for (raw,) in c.execute("SELECT raw FROM events"):
            k = json.loads(raw)["k"]
            out[k] = out.get(k, 0) + 1
            if self.lines[k][1] != raw:
                raise Broken(f"줄 {k}의 원문이 바뀌어 저장됨")
        self.lost_said = [r[0] for r in c.execute("SELECT ts FROM ingest_errors WHERE line=''")]
        self.junk_said = [r[0] for r in c.execute("SELECT line FROM ingest_errors WHERE line!=''")]
        c.close()
        return out

    # ---- 콘솔 ---------------------------------------------------------------------
    def start_web(self):
        c = db.open_soc(self.cfg["soc_db"], self.cfg["events_db"])
        c.execute("PRAGMA busy_timeout=20")
        self.c, self.stopped["web"], self.queue = Conn(c), None, []
        soar._live.clear()
        soar.mark_interrupted(self.c)

    def stop_web(self):
        if self.c:
            self.c.close()
            self.c, self.stopped["web"], self.queue, self.during = None, self.now, [], []

    def submit(self, fn, run_id):
        self.queue.append((fn, run_id))

    def work(self):
        while self.queue and self.c:
            fn, run_id = self.queue.pop(0)
            fn(run_id)

    def think(self):
        """콘솔의 뒤에서 도는 일 한 바퀴: 상관분석, 맡은 이 없는 실행 끝맺기, 차단 지켜보기."""
        for job in (lambda: correlate.run_once(self.c, soar.on_incident_created), lambda: soar.close_orphans(self.c), lambda: soar.watch_unblocks(self.c)):
            try:
                job()
            except sqlite3.OperationalError:
                db.rollback(self.c)

    def web(self, fn, fault=None):
        """콘솔이 하는 일 하나. 도중에 죽으면 다시 띄운다."""
        if not self.c:
            return
        self.deep += 1
        try:
            self.c.arm(fault)
            try:
                fn()
            except (soar.ActionError, sqlite3.OperationalError):
                if self.c:
                    db.rollback(self.c)
        except Died:
            if self.deep > 1:      # 콘솔은 하나다. 도중에 끼어든 일에서 죽으면 바깥 일도 함께 죽는다
                raise
            self.stop_web()
            self.start_web()
        else:
            if self.c:
                self.c.arm(None)
        finally:
            self.deep -= 1

    # ---- 이야기의 한 걸음 ----------------------------------------------------------
    def step(self, what, *a, inside=False):
        if not inside:
            self.story.append([what, *a])
        note(what)
        getattr(self, "do_" + what.replace("-", "_"))(*a)
        if not inside:
            self.check()

    def do_log(self, node, what):
        t = {"normal": "session opened for user deploy", "korean": "로그인 성공: 사용자 '김철수' <b>&\"\\ \u202e✓", "long": "x" * 20000, "v6": "from 2001:db8::1"}.get(what, what)
        both = [self.line("event", node, t), self.line("alert", node, t)]
        if what == "endless":
            for kind, p in self.logs.items():
                with open(p, "a") as f:
                    f.write("\0" * (3 << 20) + "\n")
                self.endless.add(kind)
            both = [self.line("event", node, "after")]
        if what == "junk":
            for kind, p in self.logs.items():
                self.seq += 1
                self.junk.append(f'{{"broken {self.seq}')
                with open(p, "a") as f:
                    f.write(self.junk[-1] + "\n")
        elif what == "twice":
            self.write([both[1], both[1]])
        elif what == "same-id":                 # Wazuh의 번호가 겹친 다른 경보
            one, two = (json.loads(self.line("alert", node, t)[2]) for _ in range(2))
            two["id"] = one["id"]
            self.write([("alert", d["k"], json.dumps(d, separators=(",", ":"))) for d in (one, two)])
        elif what == "half":                    # 아직 다 쓰지 않은 줄
            kind, k, text = both[1]
            with open(self.logs[kind], "a", encoding="utf-8") as f:
                f.write(text[:40])
            self.ingest(rounds=2)
            with open(self.logs[kind], "a", encoding="utf-8") as f:
                f.write(text[40:] + "\n")
            self.lines[k] = (kind, text)
        else:
            self.write(both)

    def do_attack(self, node):
        ip, rows = f"198.51.100.{len(self.attacks) + 1}", []
        for i in range(6):
            self.tick(1)
            rows.append(self.line("alert", node, f"Failed password for root from {ip} port {i} ssh2", "5760", 5, srcip=ip, srcuser="root"))
        self.attacks[ip] = [k for _, k, _ in rows]
        self.write(rows)

    def do_rotate(self, zipped):
        """하루가 지났다: 날짜 폴더로 옮기고 새 파일을 만든다."""
        self.day += 1
        when = datetime(2027, 1, 1) if self.day > 28 else datetime(2026, 12, self.day)
        for kind, p in self.logs.items():
            d = p.parent / when.strftime("%Y") / when.strftime("%b")
            d.mkdir(parents=True, exist_ok=True)
            dst = d / f"ossec-{'alerts' if kind == 'alert' else 'archive'}-{when:%d}.json"
            if dst.exists():
                return
            os.rename(p, dst)
            if zipped:
                with open(dst, "rb") as s, gzip.open(f"{dst}.gz", "wb") as g:
                    shutil.copyfileobj(s, g)
                dst.unlink()
            os.utime(f"{dst}.gz" if zipped else dst, (self.now / 1000, self.now / 1000))
            p.touch()

    def do_cut(self, refill):
        """누군가 로그 파일을 잘랐다(copytruncate). 아직 읽지 않은 줄은 사라진다."""
        have = self.stored()
        self.was_cut = True
        for kind, p in self.logs.items():
            text = p.read_text("utf-8", "replace")
            gone = {k for k, (_, t) in self.lines.items() if t in text and k not in have} if text else set()
            size = p.stat().st_size
            self.destroyed |= gone
            if gone and self.seen(p):
                self.destroyed_at = self.now
            self.junk = [j for j in self.junk if j not in text]
            if kind in self.endless and not self.seen(p):
                self.endless.discard(kind)
            os.truncate(p, 0)
            if refill:                           # 다음에 볼 때는 전보다 길다
                self.write([self.line(kind, "001", "refill " + "y" * 200) for _ in range(min(size // 400 + 2, 60))])

    def seen(self, p):
        """반입기가 이 파일을 읽은 적이 있는가. 한 번도 읽지 않은 새 파일에 썼다가 지운 것은 누구도 알 수 없다(RULES의 '막지 못하는 것')."""
        c = sqlite3.connect(f"file:{self.cfg['events_db']}?mode=ro", uri=True)
        r = c.execute("SELECT head_hash FROM checkpoints WHERE path=? AND offset>0", (str(p),)).fetchone()
        c.close()
        with open(p, "rb") as f:
            return bool(r and r[0]) and r[0] == ingest.head_hash_of(f)

    def do_ingest(self, fault=None):
        self.ingest(fault)

    def do_think(self, fault=None):
        self.web(self.think, fault)
        self.web(self.work)

    def do_wait(self, minutes):
        for _ in range(int(minutes * 2)):
            self.tick(30)
            self.ingest(rounds=3)
            self.web(self.think)
            self.web(self.work)

    def do_stall(self, minutes):
        """콘솔은 떠 있지만 뒤에서 도는 상관분석이 멈춰 있다."""
        for _ in range(int(minutes * 2)):
            self.tick(30)
            self.ingest(rounds=3)

    def do_stop_ingest(self):
        self.stop_ingest()

    def do_start_ingest(self):
        if not self.tails:
            self.start_ingest()
        self.ingest()

    def do_stop_web(self):
        self.stop_web()

    def do_start_web(self):
        if not self.c:
            self.start_web()

    def do_api(self, how):
        self.api = how

    def do_agent(self, node, how):
        for s, k in ((self.stuck, "stuck"), (self.mute, "mute")):
            (s.add if how == k else s.discard)(node)

    def do_ask(self, node, ip, case, fault=None):
        def go():
            run = soar.request_run(self.c, self.cfg, "pb-block-ip", self.cases[case], {"agent_id": node, "src_ip": IPS[ip]}, "analyst1")
            self.targets[run] = (node, IPS[ip])
        self.web(go, fault)
        self.web(self.work)

    def waiting(self, i):
        rows = [r[0] for r in self.c.execute("SELECT id FROM playbook_runs WHERE status='waiting_approval' AND playbook='pb-block-ip' ORDER BY id")] if self.c else []
        return rows[i % len(rows)] if rows else None

    def do_approve(self, i, fault=None, during=(), later=False):
        run = self.waiting(i)
        if run is None:
            return
        self.during = [*self.during, *map(list, during)]

        def go():
            seen = self.c.execute("SELECT params_hash FROM playbook_runs WHERE id=?", (run,)).fetchone()[0]
            real = sqlite3.connect(f"file:{self.cfg['soc_db']}?mode=ro", uri=True)
            try:
                self.yes[run] = self.targets.get(run) or tuple(json.loads(real.execute("SELECT target FROM playbook_runs WHERE id=?", (run,)).fetchone()[0])[k] for k in ("agent_id", "src_ip"))
                try:
                    soar.approve(self.c, run, "boss", seen)
                except BaseException:
                    if self.c:
                        db.rollback(self.c.c)
                    if real.execute("SELECT approved_by FROM playbook_runs WHERE id=?", (run,)).fetchone()[0] is None:
                        del self.yes[run]          # 승인이 남지 않았다
                    raise
            finally:
                real.close()
        self.web(go)
        if not later:
            self.web(self.work, fault)

    def do_approve_changed(self, i):
        """승인한 뒤 DB에서 대상을 바꾼다. 실행되면 안 된다."""
        run = self.waiting(i)
        if run is not None:
            self.do_approve(i, later=True)
            self.c.execute("UPDATE playbook_runs SET params=? WHERE id=?", (json.dumps({"agent_id": "002", "src_ip": "198.51.100.200"}), run))
            self.web(self.work)

    def do_reject(self, i):
        run = self.waiting(i)
        if run is not None:
            self.web(lambda: soar.approve(self.c, run, "boss", self.c.execute("SELECT params_hash FROM playbook_runs WHERE id=?", (run,)).fetchone()[0], False, "아니오"))

    def do_cancel(self, i):
        if not self.c:
            return
        rows = [r[0] for r in self.c.execute("SELECT id FROM playbook_runs WHERE status IN ('pending','running','waiting_approval','verifying') AND playbook='pb-block-ip' ORDER BY id")]
        if rows:
            run = rows[i % len(rows)]
            try:
                soar.cancel(self.c, run, "analyst1")
            except (soar.ActionError, sqlite3.OperationalError):
                db.rollback(self.c)

    def do_work(self, fault=None):
        self.web(self.work, fault)

    # ---- 규칙 ------------------------------------------------------------------------
    def check(self):
        """어느 때든 지켜야 하는 것."""
        if self.blamed:
            raise Broken(self.blamed)
        have = self.stored()
        twice = [k for k, n in have.items() if n > 1]
        if twice:
            raise Broken(f"R1 한 줄이 두 번 저장됨: {twice[:5]}")
        if not self.c:
            return
        h = webcore.topbar_health(self.c.c)
        if self.stopped["ingest"] and self.now - self.stopped["ingest"] > 15_000 + 5_000 and "ingest" not in h["trouble"]:
            raise Broken("R2 반입기가 멈췄는데 이상이 없다고 함")
        if self.api == "down" and "manager" not in h["trouble"]:
            raise Broken("R2 Manager에 닿지 않는데 이상이 없다고 함")
        behind = self.c.c.execute("SELECT min(ingested_at) FROM ev.events WHERE kind='alert' AND id>?", (webcore.auth.setting(self.c.c, "corr_cursor") or 0,)).fetchone()[0]
        if behind and self.now - behind > 90_000 and "detect" not in h["trouble"]:
            raise Broken("R2 상관분석이 밀렸는데 이상이 없다고 함")
        for r in self.c.c.execute("SELECT id, status FROM playbook_runs WHERE status='succeeded' AND playbook='pb-block-ip'"):
            mine = [w for w in self.walls if w["run"] == r["id"]]
            if len(mine) != 1 or mine[0]["released"] is None:
                raise Broken(f"R4 실행 #{r['id']}: 차단되고 풀린 것이 아닌데 성공이라고 함")

    def settle(self):
        """장애가 모두 끝나고 충분히 지난 뒤."""
        self.api, self.during = "ok", []
        self.do_start_ingest()
        self.do_start_web()
        self.web(self.work)
        self.do_wait(12)
        self.write([self.line("event", "001", "still here")])
        self.ingest()
        self.web(self.think)
        self.web(self.work)
        self.check()
        have, c = self.stored(), self.c.c
        self.destroyed_at = self.destroyed_at or (START if self.endless else None)
        lost = [k for k in self.lines if k not in have and k not in self.destroyed]
        if lost:
            raise Broken(f"R1 받은 줄이 저장되지 않음: {len(lost)}줄 {lost[:5]}")
        if self.destroyed_at and not any(t >= START for t in self.lost_said):
            raise Broken("R1 로그가 사라졌는데 빠진 구간이 적히지 않음")
        if self.destroyed_at and self.now - self.destroyed_at < 80000_000 and "gaps" not in webcore.topbar_health(c)["trouble"]:
            raise Broken("R2 로그가 빠졌는데 화면의 상태가 정상임")
        for j in self.junk:
            if self.junk_said.count(j) != 1:
                raise Broken(f"R1 깨진 줄이 {self.junk_said.count(j)}번 적힘")
        if not self.destroyed_at and not self.was_cut and webcore.topbar_health(c)["trouble"]:
            raise Broken(f"R2 다 나았는데 이상이 있다고 함: {webcore.topbar_health(c)['trouble']}")
        for ip, ks in self.attacks.items():
            if set(ks) & self.destroyed:
                continue
            rows = c.execute("SELECT id FROM incidents WHERE corr_rule IS NOT NULL AND (corr_key LIKE ? OR title LIKE ?)", (f"%{ip}", f"%{ip}")).fetchall()
            if len(rows) != 1:
                raise Broken(f"R3 공격 하나가 사건 {len(rows)}개가 됨")
            got = {json.loads(r[0])["k"] for r in c.execute("SELECT snapshot FROM evidence WHERE incident_id=? AND ifnull(note,'') NOT LIKE ?", (rows[0][0], related.NOTE + "%"))}
            if got != set(ks):
                raise Broken(f"R3 사건의 증거가 공격과 다름: 빠짐 {len(set(ks) - got)}, 남의 것 {len(got - set(ks))}")
        for r in c.execute("SELECT id, status FROM playbook_runs WHERE status IN ('pending','running','verifying')"):
            raise Broken(f"R5 실행 #{r['id']}이 '{r['status']}'로 남아 있음")
        for w in self.walls:
            said = [t[0] for t in c.execute("SELECT body FROM timeline WHERE ref=? ORDER BY id", (f"run:{w['run']}",))]
            run = c.execute("SELECT status FROM playbook_runs WHERE id=?", (w["run"],)).fetchone()
            free = run["status"] == "succeeded" or any("해제 기록을 확인했습니다" in t for t in said) or bool(c.execute(
                "SELECT 1 FROM run_steps WHERE run_id=? AND action='wazuh.ar.await_unblock' AND status='succeeded'", (w["run"],)).fetchone())
            warned = any("해제를 확인하지 못했습니다" in t for t in said)
            if free and w["released"] is None:
                raise Broken(f"R4 실행 #{w['run']}: 풀리지 않은 차단을 풀렸다고 함")
            if not free and not warned:
                raise Broken(f"R4 실행 #{w['run']}: 차단이 {'풀렸는지' if w['released'] else '풀리지 않은 것을'} 아무도 알리지 않음")
            if w["released"] is None and w["run"] not in soar.unreleased(c, self.now):
                raise Broken(f"R4 실행 #{w['run']}: 풀리지 않은 차단이 개요에 나오지 않음")


def replay(story):
    """이야기를 다시 돌린다. 깨진 규칙(없으면 빈 글자)."""
    folder = tempfile.mkdtemp(prefix="soc-model-")
    w = World(folder)
    try:
        for s in story:
            w.step(*s)
        w.settle()
        return ""
    except Broken as e:
        return str(e)
    finally:
        w.close()
        shutil.rmtree(folder, ignore_errors=True)


def machine():
    from hypothesis import strategies as st
    from hypothesis.stateful import RuleBasedStateMachine, rule
    node, few = st.sampled_from(sorted(NODES)), st.integers(0, 2)
    fault = st.one_of(st.none(), st.tuples(st.sampled_from(("die", "lock", "full")), st.integers(0, 60)).map(list))
    api = st.sampled_from(("ok", "ok", "down", "refuse", "lost", "late", "die-before", "die-after"))
    event = st.one_of(st.tuples(st.sampled_from(("sending", "sent", "waiting")), st.just("cancel"), few), st.tuples(st.sampled_from(("sending", "sent")), st.just("approve"), few),
                      st.tuples(st.just("waiting"), st.sampled_from(("stop-ingest", "start-ingest"))), st.tuples(st.just("waiting"), st.just("cut"), st.booleans()),
                      st.tuples(st.just("waiting"), st.just("attack"), node)).map(list)

    class Soc(RuleBasedStateMachine):
        def __init__(self):
            super().__init__()
            self.dir = tempfile.mkdtemp(prefix="soc-model-")
            self.w = World(self.dir)

        def go(self, *step):
            try:
                self.w.step(*step)
            except Broken as e:
                self.tell(e)

        def tell(self, e):
            raise Broken(f"{e}\nstory = {json.dumps(self.w.story, ensure_ascii=False)}") from None

        @rule(n=node, what=st.sampled_from(("normal", "korean", "long", "v6", "junk", "twice", "same-id", "half", "endless")))
        def log(self, n, what):
            self.go("log", n, what)

        @rule(n=node)
        def attack(self, n):
            self.go("attack", n)

        @rule(z=st.booleans())
        def rotate(self, z):
            self.go("rotate", z)

        @rule(refill=st.booleans())
        def cut(self, refill):
            self.go("cut", refill)

        @rule(f=fault)
        def ingest(self, f):
            self.go("ingest", f)

        @rule(f=fault)
        def think(self, f):
            self.go("think", f)

        @rule(m=st.sampled_from((.5, 1, 4)))
        def wait(self, m):
            self.go("wait", m)

        @rule(m=st.sampled_from((1, 3)))
        def stall(self, m):
            self.go("stall", m)

        @rule(what=st.sampled_from(("stop-ingest", "start-ingest", "stop-web", "start-web")))
        def switch(self, what):
            self.go(what)

        @rule(how=api)
        def manager(self, how):
            self.go("api", how)

        @rule(n=node, how=st.sampled_from(("fine", "stuck", "mute")))
        def agent(self, n, how):
            self.go("agent", n, how)

        @rule(n=node, ip=st.integers(0, 1), case=st.integers(0, 1), f=fault)
        def ask(self, n, ip, case, f):
            self.go("ask", n, ip, case, f)

        @rule(ip=st.integers(0, 1), how=api, f=fault, during=st.lists(event, max_size=2))
        def block(self, ip, how, f, during):
            """요청하고 승인하는 일은 여러 걸음이 맞아야 해서, 한 번에 가는 길을 따로 둔다."""
            self.go("ask", "001", ip, 0, None)
            self.go("api", how)
            self.go("approve", 0, f, during)
            self.go("api", "ok")

        @rule(i=few, f=fault, during=st.lists(event, max_size=2), later=st.booleans())
        def approve(self, i, f, during, later):
            self.go("approve", i, f, during, later)

        @rule(i=few, what=st.sampled_from(("cancel", "reject", "approve-changed")))
        def decide(self, i, what):
            self.go(what, i)

        def teardown(self):
            try:
                self.w.settle()
            except Broken as e:
                self.tell(e)
            finally:
                self.w.close()
                shutil.rmtree(self.dir, ignore_errors=True)
    return Soc


def settings_for(examples, steps=15, **more):
    from hypothesis import HealthCheck, settings
    return settings(max_examples=examples, stateful_step_count=steps, deadline=None, database=None, suppress_health_check=list(HealthCheck), **more)


def kind_of(broke):
    return re.sub(r"\[.*?\]|\d+(\.\d+)*", "N", broke)[:70]


def shorten(story, until=float("inf")):
    """같은 규칙이 같은 모양으로 깨지는 동안 걸음과 장애를 뺀다."""
    broke = replay(story)
    kind = kind_of(broke)

    def fewer(s):
        for i in reversed(range(len(s))):
            yield s[:i] + s[i + 1:]
        for i, x in enumerate(s):
            for k, v in enumerate(x[1:], 1):
                if isinstance(v, list) and v:
                    yield s[:i] + [[*x[:k], [] if isinstance(v[0], list) else None, *x[k + 1:]]] + s[i + 1:]
                    if isinstance(v[0], list):
                        for j in range(len(v)):
                            yield s[:i] + [[*x[:k], v[:j] + v[j + 1:], *x[k + 1:]]] + s[i + 1:]
    again = True
    while again and time.time() < until:
        again = False
        for shorter in fewer(story):
            if kind_of(out := replay(shorter)) == kind and shorter != story:
                story, broke, again = shorter, out, True
                break
    return story, broke


def hunt(seconds, seed_, out):
    """시간이 다 될 때까지 이야기를 만든다. 깨진 것은 줄여서 종류마다 가장 짧은 것을 남기고 계속한다."""
    import hashlib
    import logging

    from hypothesis import Phase, seed
    from hypothesis.stateful import run_state_machine_as_test
    logging.disable(logging.CRITICAL)
    end, runs, kinds, stories = time.time() + seconds, 0, {}, [0]
    out.mkdir(exist_ok=True, parents=True)

    class Enough(Exception):
        pass

    class Counted(machine()):
        def __init__(self):
            if time.time() > end:
                raise Enough
            stories[0] += 1
            super().__init__()
    while time.time() < end:
        try:
            run_state_machine_as_test(seed(seed_ + runs)(Counted), settings=settings_for(200, 20, phases=[Phase.generate], print_blob=False))
        except Enough:
            break
        except Exception as e:  # noqa: BLE001
            if time.time() > end and not isinstance(e, Broken):
                break
            for one in getattr(e, "exceptions", None) or [e]:
                if not isinstance(one, Broken):
                    raise
                story, broke = shorten(json.loads(str(one).rsplit("story = ", 1)[1]), end + 60)
                if not broke:      # 다시 돌리면 깨지지 않는다: 줄이지 않은 채 남긴다
                    broke, story = f"되풀이되지 않음: {str(one)[:200]}", json.loads(str(one).rsplit("story = ", 1)[1])
                key = kind_of(broke)
                kinds[key] = kinds.get(key, 0) + 1
                f = out / (hashlib.sha256(key.encode()).hexdigest()[:10] + ".json")
                if broke and (not f.exists() or len(json.dumps(story)) < len(json.dumps(json.loads(f.read_text())["story"]))):
                    f.write_text(json.dumps({"broke": broke, "story": story}, ensure_ascii=False, indent=1))
        runs += 1
    return {"stories": stories[0], "broke": kinds, "went through": dict(sorted(COUNTS.items()))}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--minutes", type=float, default=50)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", type=Path, default=Path("broken"))
    ap.add_argument("--replay", type=Path)
    a = ap.parse_args()
    if a.replay:
        import logging
        logging.disable(logging.CRITICAL)
        return print(replay(json.loads(a.replay.read_text())["story"]) or "모든 규칙이 지켜짐")
    from concurrent.futures import ProcessPoolExecutor
    with ProcessPoolExecutor(a.workers) as pool:
        for r in pool.map(hunt, [a.minutes * 60] * a.workers, [a.seed + 100000 * i for i in range(a.workers)], [a.out] * a.workers):
            print(json.dumps(r, ensure_ascii=False))


if __name__ == "__main__":
    main()
