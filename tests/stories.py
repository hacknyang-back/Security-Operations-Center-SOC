"""정답을 먼저 적은 작은 이야기들. 로그를 만들 때 "이 줄은 어떤 공격의 일부인가, 정상인가"를 적어 두고 그 목록으로만 채점한다.

지금 제품의 결과를 정답으로 삼지 않는다. 정답은 두 가지에서만 온다: 이야기를 쓴 사람의 뜻(누가 무엇을 하려 했는가)과 문서에 적힌 기준(몇 건, 몇 분).
여기서 채점하는 것은 우리 코드의 몫(수집, 정규화, 사건 묶기, 증거, 관련 로그, 검색)이다. 경보는 Wazuh 4.14의 규칙 번호·레벨·그룹을 본떠 만들어 낸 것이고,
Wazuh가 실제로 그 경보를 내는지는 여기서 알 수 없다(scripts/verify_detection.py가 진짜 Wazuh로 본다).

  채점표: .venv/bin/python tests/scorecard.py --n 3000 [--tree 다른 판의 폴더]"""
import collections
import json
import os
import random
import re

T0_HOURS = 27                                 # 이야기는 27시간 전에 시작한다: 하루에 걸친 느린 공격까지 24시간 창 안팎으로 놓을 수 있다
SSHD = ("syslog", "sshd")
RULE = {                                      # (레벨, 그룹, 설명). Wazuh v4.14.1의 규칙 파일에서 옮겨 적었다
    "5710": (5, (*SSHD, "authentication_failed", "invalid_login"), "sshd: Attempt to login using a non-existent user"),
    "5760": (5, (*SSHD, "authentication_failed"), "sshd: authentication failed."),
    "5712": (10, (*SSHD, "authentication_failures"), "sshd: brute force trying to get access to the system. Non existent user."),
    "5763": (10, (*SSHD, "authentication_failures"), "sshd: brute force trying to get access to the system. Authentication failed."),
    "5715": (3, (*SSHD, "authentication_success"), "sshd: authentication success."),
    "40112": (12, ("syslog", "attacks"), "Multiple authentication failures followed by a success."),
    "60122": (5, ("windows", "windows_security", "authentication_failed"), "Logon Failure - Unknown user or bad password"),
    "60106": (3, ("windows", "windows_security", "authentication_success"), "Windows Logon Success"),
    "5501": (3, ("pam", "syslog", "authentication_success"), "PAM: Login session opened."),
    "5402": (3, ("syslog", "sudo"), "Successful sudo to ROOT executed."),
    "5404": (10, ("syslog", "sudo"), "Three failed attempts to run sudo"),
    "5902": (8, ("syslog", "adduser"), "New user added to the system."),
    "2902": (7, ("syslog", "dpkg", "config_changed"), "New dpkg (Debian Package) installed."),
    "2904": (7, ("syslog", "dpkg", "config_changed"), "Dpkg (Debian Package) half configured."),
    "550": (7, ("ossec", "syscheck", "syscheck_entry_modified", "syscheck_file"), "Integrity checksum changed."),
    "510": (7, ("ossec", "rootcheck"), "Host-based anomaly detection event (rootcheck)."),
    "31101": (5, ("web", "accesslog", "attack"), "Web server 400 error code."),
    "19008": (7, ("sca",), "CIS benchmark: a check failed"),
    "19009": (7, ("sca",), "CIS benchmark: another check failed"),
    "19011": (9, ("sca",), "CIS benchmark: status changed"),
    "87900": (13, ("local", "ransomware"), "Files renamed in bulk by one process"),
    "92052": (12, ("local", "webshell"), "Web server started a shell"),
}
SIGNALS = ("5404", "5902", "550", "510")      # 침입한 뒤에 남는 서로 다른 신호(level 7 이상)
NAMES = ["root", "admin", "oracle", "guest", "김하늘", "o'neil", "svc-backup", "user name", "Ünal", "a;b|c", "<b>x</b>", "100%", "한글 이름", "🦊"]
ENTITY = re.compile(r"\[(7\d{6})\]")          # 줄마다 다른 프로세스 번호. 저장된 줄이 어느 줄인지 이것으로 안다


class Story:
    """rnd 하나로 정해지는 이야기. lines: 줄의 목록, attacks: 정답(사건 하나로 묶여야 하는 경보들)."""

    def __init__(self, seed, now_ms):
        self.rnd, self.seed = random.Random(seed), seed
        self.t0 = now_ms - T0_HOURS * 3600_000
        self.lines, self.attacks, self.traits = [], [], set()
        self.seq = 7_000_000
        self.tale = ""                                  # 지금 쓰고 있는 이야기의 이름. 잘못 울린 사건이 어느 이야기에서 나왔는지 적는 데 쓴다
        self.nodes = [self._node(i) for i in range(1, self.rnd.randint(3, 7))]
        self.ips = iter(self.rnd.sample(range(1, 250), 200))
        self.fails = collections.defaultdict(list)      # Wazuh의 묶음 규칙(8회/120초)을 흉내 내는 데 쓴다

    def _node(self, i):
        if self.rnd.random() < .12:                     # 에이전트 없이 Syslog로 보내는 장비
            return {"id": "000", "name": f"192.0.2.{i}", "ip": None, "device": True}
        return {"id": f"{i:03d}", "name": f"node-{i}", "ip": f"10.0.0.{i}" if self.rnd.random() < .85 else f"2001:db8:a::{i}", "device": False}

    def outside(self):
        """바깥 주소 하나. (로그에 적히는 모양, 한 모양으로 맞춘 것)"""
        n, r = next(self.ips), self.rnd.random()
        if r < .7:
            return [f"203.0.113.{n}"], f"203.0.113.{n}"
        if r < .85:                                     # 같은 상대가 두 모양으로 적힌다
            return [f"198.51.100.{n}", f"::ffff:198.51.100.{n}"], f"198.51.100.{n}"
        return [f"2001:db8::{n:x}", f"2001:0db8:0000:0000:0000:0000:0000:{n:04x}"], f"2001:db8::{n:x}"

    def inside(self):
        return [ip := f"10.9.0.{next(self.ips)}"], ip

    # ---- 한 줄 ------------------------------------------------------------
    def put(self, t, node, tag, text, rule=None, ip=None, user=None, program="sshd", decoder="sshd", **data):
        """t: 이야기 시작부터의 ms. tag: 공격 번호, ('곁', 번호) = 그 공격에 딸린 줄, None = 정상, '애매' = 채점하지 않는 줄."""
        self.seq += 1
        from datetime import datetime, timezone
        ts = self.t0 + int(t)
        when = datetime.fromtimestamp(ts / 1000, timezone.utc)
        d = {**data}
        if ip:
            d["srcip"] = ip
        if user:
            d["dstuser"] = user
        j = {"timestamp": f"{when:%Y-%m-%dT%H:%M:%S}.{ts % 1000:03d}+0000", "id": f"{ts // 1000}.{self.seq}", "manager": {"name": "soc"},
             "agent": {"id": node["id"], "name": "soc" if node["device"] else node["name"], **({"ip": node["ip"]} if node["ip"] else {})},
             "predecoder": {"timestamp": f"{datetime.fromtimestamp(ts / 1000 + node.get('skew', 0), timezone.utc):%b %d %H:%M:%S}", "program_name": program, "hostname": node["name"]},
             "decoder": {"name": decoder}, "data": d, "location": node["name"] if node["device"] else "/var/log/auth.log",
             "full_log": f"{when:%b %d %H:%M:%S} {node['name']} {program}[{self.seq}]: {text}"}
        if rule:
            level, groups, desc = RULE[rule]
            j["rule"] = {"id": rule, "level": level, "description": desc, "groups": list(groups)}
        self.lines.append({"seq": self.seq, "ts": ts, "json": j, "alert": bool(rule), "tag": tag, "node": node, "rule": rule, "tale": self.tale})
        return self.seq

    def fail(self, t, node, tag, src, user, wazuh=False):
        """비밀번호 실패 한 번. wazuh=True면 진짜처럼 120초 안의 8번째마다 묶음 규칙이 대신 나온다."""
        shape, exists = self.rnd.choice(src), user in ("root", "admin", "svc-backup")
        rule, h = "5760" if exists else "5710", self.fails[src[0], node["name"]]
        h[:] = [x for x in h if t - x < 120_000] + [t]
        if wazuh and len(h) >= 8:
            rule = "5763" if exists else "5712"
            h.clear()
            self.fails["묶음", src[0], node["name"]] = [t]
        return self.put(t, node, tag, f"Failed password for {'' if exists else 'invalid user '}{user} from {shape} port {self.rnd.randint(1024, 65000)} ssh2", rule, shape, user)

    def login(self, t, node, tag, src, user, wazuh=False):
        shape = self.rnd.choice(src)
        many = wazuh and any(t - x < 240_000 for x in self.fails["묶음", src[0], node["name"]])      # 40112는 원래 규칙(5715) 대신 나온다
        return self.put(t, node, tag, f"Accepted password for {user} from {shape} port {self.rnd.randint(1024, 65000)} ssh2", "40112" if many else "5715", shape, user)

    def attack(self, kind, seqs=(), **more):
        self.attacks.append({"kind": kind, "must": set(seqs), **more})
        return len(self.attacks) - 1

    # ---- 공격: 사건 하나가 되어야 한다 ---------------------------------------
    def brute(self):
        """한 출발지가 되풀이해 틀린다. 기준에 꼭 맞는 5건·600초부터 쏟아지는 것까지. 그 뒤 성공하고 다음 노드로 옮겨 가기도 한다."""
        k, (src, _), node, start = self.attack("반복 실패"), self.outside(), self.rnd.choice(self.nodes), self._when()
        r, wazuh = self.rnd.random(), self.rnd.random() < .6
        if r < .25:                                     # 기준에 꼭 맞춘다
            self.traits.add("기준 바로 앞뒤")
            times = sorted([0, 600_000] + [self.rnd.randint(1, 599_999) for _ in range(3)])
        elif r < .8:
            times = sorted(self.rnd.randint(0, 420_000) for _ in range(self.rnd.randint(6, 40)))
        else:
            self.traits.add("폭주")
            times = sorted(self.rnd.randint(0, 300_000) for _ in range(self.rnd.randint(210, 320)))
        where = [node] if self.rnd.random() < .65 or len(self.nodes) < 3 else self.rnd.sample(self.nodes, 3)
        if len(where) > 1:
            self.attacks[k]["kind"] = "여러 노드에 흩어진 반복 실패"
        user = self.rnd.choice(NAMES)
        for i, t in enumerate(times):
            u = user if self.rnd.random() < .5 else self.rnd.choice(NAMES)
            self.attacks[k]["must"].add(self.fail(start + t, where[i % len(where)], k, src, u, wazuh))
        end = start + times[-1]
        if r >= .25 and self.rnd.random() < .5 and times[-3] >= times[-1] - 590_000:
            self.takeover(k, src, where[0], end, wazuh, len(where) == 1)

    def takeover(self, k, src, node, end, wazuh, one):
        user, t = "root", end + self.rnd.randint(500, 9_000)
        self.attacks[k]["kind"] = "반복 실패 뒤 성공"
        self.attacks[k]["must"].add(self.login(t, node, k, src, user, wazuh and one))
        for i in range(self.rnd.randint(0, 3)):         # 들어온 뒤에 한 일: 관련 로그로 붙어야 한다
            self.put(t + 20_000 * (i + 1), node, ("곁", k), f"{user} : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/id {i}", "5402", None, user, "sudo", "sudo")
        rest = [n for n in self.nodes if n is not node and not n["device"]]
        here = node
        while rest and here["ip"] and self.rnd.random() < .6:
            self.traits.add("노드 사이 이동")
            nxt = rest.pop()
            t += self.rnd.randint(30_000, 1_700_000)
            self.attacks[k]["must"].add(self.login(t, nxt, k, [here["ip"]], "root"))
            here = nxt

    def few_then_success(self):
        """세 번만 틀리고 들어왔다(기준에 꼭 맞춤)."""
        k, (src, _), node, start = self.attack("실패 3건 뒤 성공"), self.outside(), self.rnd.choice(self.nodes), self._when()
        self.traits.add("기준 바로 앞뒤")
        user = self.rnd.choice(["root", "admin", "svc-backup", "alice"])      # 들어올 수 있는 이름: Linux의 계정 이름에는 공백이 없다
        for t in (0, self.rnd.randint(1, 500_000), self.rnd.randint(1, 500_000)):
            self.attacks[k]["must"].add(self.fail(start + t, node, k, src, user))
        self.attacks[k]["must"].add(self.login(start + 600_000, node, k, src, user))

    def slow(self):
        """천천히: 10분에 5건을 넘지 않게 몇 시간 동안 두드린다."""
        k, (src, _), node = self.attack("천천히 하는 반복 실패"), self.outside(), self.rnd.choice(self.nodes)
        n, gap, t = self.rnd.randint(25, 60), self.rnd.randint(160_000, 1_200_000), self.rnd.randint(0, 3600_000)
        for _ in range(n):
            self.attacks[k]["must"].add(self.fail(t, node, k, src, self.rnd.choice(NAMES)))
            t += gap + self.rnd.randint(0, 20_000)

    def spread_sources(self):
        """한 노드의 한 계정을 여러 주소에서 한두 번씩."""
        k, node, start = self.attack("주소를 바꿔 가며 한 계정을"), self.rnd.choice(self.nodes), self._when()
        for _ in range(self.rnd.randint(12, 30)):
            src, _ = self.outside()
            for _ in range(self.rnd.randint(1, 2)):
                self.attacks[k]["must"].add(self.fail(start + self.rnd.randint(0, 400_000), node, k, src, "admin"))

    def loud(self):
        """경보 하나로 충분한 큰일(level 12 이상)."""
        k, node, t = self.attack("고위험 경보"), self.rnd.choice(self.nodes), self._when()
        rule = self.rnd.choice(["87900", "92052"])
        for i in range(self.rnd.randint(1, 4)):
            self.attacks[k]["must"].add(self.put(t + i * self.rnd.randint(1000, 500_000), node, k, "event detected", rule, program="edr", decoder="edr"))

    def signals(self):
        """한 노드에서 서로 다른 신호 셋이 15분 안에(끝과 끝이 꼭 15분인 것까지)."""
        k, node, start = self.attack("한 노드의 서로 다른 신호"), self.rnd.choice(self.nodes), self._when()
        span = 900_000 if self.rnd.random() < .4 else self.rnd.randint(1000, 899_000)
        if span == 900_000:
            self.traits.add("기준 바로 앞뒤")
        for rule, t in zip(self.rnd.sample(SIGNALS, 3), (0, self.rnd.randint(1, span - 1), span)):
            self.attacks[k]["must"].add(self.put(start + t, node, k, "changed", rule, program="ossec", decoder="ossec"))

    # ---- 정상: 사건이 되면 잘못 울린 것이다 ------------------------------------
    def typo(self):
        """사람이 한두 번 틀리고 들어온다."""
        src, _ = self.inside()
        node, t, user = self.rnd.choice(self.nodes), self._when(), self.rnd.choice(["alice", "bob", "root", "김하늘"])
        for i in range(self.rnd.randint(0, 2)):
            self.fail(t + i * 4000, node, None, src, user)
        self.login(t + 12_000, node, None, src, user)

    def just_under(self):
        """기준 바로 앞: 10분에 4건, 또는 다섯 번째가 1 ms 늦다."""
        self.traits.add("기준 바로 앞뒤")
        src, _ = self.inside()
        node, t = self.rnd.choice(self.nodes), self._when()
        times = [0, 3000, 9000, 20_000] if self.rnd.random() < .5 else [0, 600_001, 600_500, 601_000, 602_000]
        for x in times:
            self.fail(t + x, node, None, src, "alice")

    def late_success(self):
        """세 번 틀리고 10분이 1 ms 지나서 들어온다."""
        self.traits.add("기준 바로 앞뒤")
        src, _ = self.inside()
        node, t = self.rnd.choice(self.nodes), self._when()
        for x in (0, 100_000, 200_000):
            self.fail(t + x, node, None, src, "bob")
        self.login(t + 600_001, node, None, src, "bob")

    def two_signals(self):
        """신호 둘, 또는 셋째가 15분을 1 ms 넘긴다."""
        self.traits.add("기준 바로 앞뒤")
        node, t = self.quiet_node(), self._when()
        for rule, x in list(zip(self.rnd.sample(SIGNALS, 3), (0, 5000, 900_001)))[:self.rnd.choice([2, 3])]:
            self.put(t + x, node, None, "changed", rule, program="ossec", decoder="ossec")

    def upgrade(self):
        """평소의 패키지 업데이트: 설치, 반쯤 설정됨, 파일이 바뀜."""
        node, t = self.quiet_node(), self._when()
        for i in range(self.rnd.randint(3, 12)):
            self.put(t + i * 3000, node, None, f"status installed pkg{i}", self.rnd.choice(["2902", "2904", "550"]), program="dpkg", decoder="dpkg")

    def config_check(self):
        node, t = self.rnd.choice(self.nodes), self._when()
        for i in range(self.rnd.randint(3, 20)):
            self.put(t + i * 200, node, None, f"check {i}", self.rnd.choice(["19008", "19009", "19011"]), program="sca", decoder="sca")

    def bridge(self):
        """관계없는 두 노드가 저마다 자기 안의 같은 주소(도커 다리, 링크로컬)에서 두세 번 틀린다."""
        two = [n for n in self.nodes if not n["device"]][:2]
        if len(two) < 2:
            return
        self.traits.add("같은 주소를 쓰는 관계없는 노드")
        ip, t = self.rnd.choice(["172.17.0.1", "fe80::1", "127.0.0.1"]), self._when()
        for i, n in enumerate(two):
            for x in range(3 if i else 2):
                self.fail(t + 1000 * x + i * 300, n, None, [ip], "app")

    def same_name(self):
        """이름만 같은 다른 노드의 평소 기록."""
        self.traits.add("같은 계정 이름을 쓰는 관계없는 노드")
        t = self._when()
        for n in self.nodes:
            self.put(t + self.rnd.randint(0, 60_000), n, None, "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", "5501", None, "root", "CRON", "pam")

    def chatter(self):
        for _ in range(self.rnd.randint(5, 60)):
            n = self.rnd.choice(self.nodes)
            self.put(self._when() + self.rnd.randint(0, 3600_000), n, None, self.rnd.choice(["request handled in 12 ms", "연결을 닫았습니다", "GET /health 200"]), program="app", decoder="app")

    def web_errors(self):
        src, _ = self.outside()
        n, t = self.rnd.choice(self.nodes), self._when()
        for i in range(self.rnd.randint(1, 30)):
            self.put(t + i * 700, n, None, f'"GET /old/{i} HTTP/1.1" 404 12', "31101", self.rnd.choice(src), None, "nginx", "web-accesslog")

    def _when(self):
        return self.rnd.randint(0, 22 * 3600_000)

    def quiet_node(self):
        """신호를 세는 이야기는 저마다 새 노드에 둔다. 우연히 겹친 두 이야기는 정답을 말할 수 없다."""
        n = self._node(len(self.nodes) + 20)
        self.nodes.append(n)
        return n

    # ---- 기준으로는 가를 수 없는 것: 틀릴 것을 알면서 넣는다. 숨기지 않고 얼마나 틀리는지 적는다 ------------------
    def forgot(self):
        """비밀번호를 잊은 사람이 1~2분 동안 대여섯 번 틀리고 들어온다. 사람은 정상이라고 하지만 기준(5건)은 넘는다."""
        src, _ = self.inside()
        node, t, n = self.rnd.choice(self.nodes), self._when(), self.rnd.randint(5, 7)
        for i in range(n):
            self.fail(t + i * 15_000, node, None, src, "bob")
        self.login(t + n * 15_000, node, None, src, "bob")

    def office(self):
        """회사 공유기 뒤의 수십 명: 하루 동안 한 주소에서 스무 번 넘게 틀리지만 들어온 것이 훨씬 많다."""
        src, _ = self.outside()
        node = self.rnd.choice(self.nodes)
        for i in range(self.rnd.randint(25, 40)):
            t = i * 2_000_000 + self.rnd.randint(0, 400_000)
            who = f"staff{self.rnd.randint(1, 60)}"
            self.fail(t, node, None, src, who)
            for k in range(self.rnd.randint(1, 3)):
                self.login(t + 9000 + k * 300_000, node, None, src, who if not k else f"staff{self.rnd.randint(1, 60)}")

    def broken_job(self):
        """틀린 비밀번호로 도는 작업. 한 시간마다(하루 24건: 기준 아래) 또는 30분마다(48건: 기준 위)."""
        src, _ = self.inside()
        node, every = self.rnd.choice(self.nodes), self.rnd.choice([3600_000, 1800_000])
        for t in range(0, 24 * 3600_000, every):
            self.fail(t, node, None, src, "svc-backup")

    def key_rollout(self):
        """배포 서버가 노드마다 한 번씩 틀린다(열쇠를 아직 안 옮김). 다섯 대부터는 기준을 넘는다."""
        src, _ = self.inside()
        t = self._when()
        for i, n in enumerate(self.nodes):
            self.fail(t + i * 2000, n, None, src, "root")

    def new_server(self):
        """서버 프로그램 설치: 패키지, 새 계정, 바뀐 파일. 침입자가 도구를 깔고 계정을 만든 것과 로그가 같다."""
        node, t = self.quiet_node(), self._when()
        for i, rule in enumerate(("2902", "5902", "550")):
            self.put(t + i * 3000, node, None, "installed", rule, program="dpkg", decoder="dpkg")

    def botnet(self):
        """봇넷: 여러 시간에 걸쳐 주소마다 한 번씩만."""
        k, node, t = self.attack("주소마다 한 번씩 여러 시간"), self.rnd.choice(self.nodes), self.rnd.randint(0, 3600_000)
        for _ in range(self.rnd.randint(20, 40)):
            self.attacks[k]["must"].add(self.fail(t, node, k, self.outside()[0], "admin"))
            t += self.rnd.randint(300_000, 1_500_000)

    def patient(self):
        """하루에 스무 번 안팎만 두드리는 출발지."""
        k, (src, _), node = self.attack("하루 24건 아래로 두드리기"), self.outside(), self.rnd.choice(self.nodes)
        for i in range(self.rnd.randint(12, 22)):
            self.attacks[k]["must"].add(self.fail(i * 3_600_000 + self.rnd.randint(0, 900_000), node, k, src, self.rnd.choice(NAMES)))


ATTACKS = (("brute", 5), ("few_then_success", 1), ("slow", 1), ("spread_sources", 1), ("loud", 1), ("signals", 1.5))
NORMAL = ("typo", "typo", "just_under", "late_success", "two_signals", "upgrade", "config_check", "bridge", "same_name", "chatter", "web_errors")


HARD = (("forgot", "정상"), ("office", "정상"), ("broken_job", "정상"), ("key_rollout", "정상"), ("new_server", "정상"), ("botnet", "공격"), ("patient", "공격"))


def make(seed, now_ms):
    s = Story(seed, now_ms)
    for n in s.nodes:
        if s.rnd.random() < .15:
            n["skew"] = s.rnd.choice([-86400, -3600, 3600, 86400 * 365])      # 시계가 틀린 노드: 원문의 시각만 틀리고 Wazuh가 적는 시각은 Manager의 것이다
            s.traits.add("시계가 틀린 노드")
    names, weights = zip(*ATTACKS)
    kinds = s.rnd.choices(names, weights, k=s.rnd.choice([0, 1, 1, 1, 2]))
    def tell(name):
        s.tale = name
        getattr(s, name)()
    for kind in kinds:
        if kind in ("signals", "loud"):
            node_taken = s.quiet_node()                 # 이 노드에 정상 신호를 따로 두지 않는다
            keep, s.nodes = s.nodes, [node_taken]
            tell(kind)
            s.nodes = keep
        else:
            tell(kind)
    for kind in s.rnd.sample(NORMAL, s.rnd.randint(2, 6)):
        tell(kind)
    if s.rnd.random() < .2:                             # 이야기 다섯 가운데 하나에는 가를 수 없는 것을 하나 넣는다
        tell(s.rnd.choice(HARD)[0])
        s.traits.add("기준으로 가를 수 없는 것")
    if kinds and len(s.lines) > 60:
        s.traits.add("정상 로그 속에 묻힌 공격")
    s.lines.sort(key=lambda x: (x["ts"], x["seq"]))
    return s


# ---- 전달: 순서가 바뀌고, 늦고, 두 번 오고, 깨진다 ------------------------------
def deliver(s):
    """이야기의 줄 → 파일에 적히는 차례 [(alert|event, bytes)]와 끊어 적는 곳. 정답은 바뀌지 않는다."""
    r = s.rnd
    order = list(s.lines)
    mess = r.random()
    if mess < .35:                                      # 가까운 것끼리 순서가 바뀐다
        s.traits.add("순서가 바뀐 로그")
        order.sort(key=lambda x: x["ts"] + r.randint(-90_000, 90_000))
    elif mess < .5:                                     # 한 노드의 것이 통째로 늦게 온다
        s.traits.add("늦게 온 로그")
        late = r.choice(s.nodes)["name"]
        order.sort(key=lambda x: x["node"]["name"] == late)
    out = []
    for x in order:
        text = json.dumps(x["json"], ensure_ascii=r.random() < .5)
        if x["alert"]:
            out.append(("alert", text.encode()))
            if r.random() < .04:
                s.traits.add("두 번 온 로그")
                out.append(("alert", text.encode()))
        out.append(("event", text.encode()))
    bad = []
    if r.random() < .5:
        s.traits.add("깨진 줄과 긴 줄")
        for _ in range(r.randint(1, 4)):
            bad.append((r.choice(["alert", "event"]), r.choice([
                b'{"timestamp": "2026-12-10T10:00', b"\x00\xff\xfe binary", b'{"timestamp":"never","id":"x"}', "한글만 있는 줄".encode(), b"[" * 3000, b'{"a":' + b"1" * 70_000])))
        for b in bad:
            out.insert(r.randint(0, len(out)), b)
        big = r.choice(s.lines)["json"]
        s.seq += 1
        long = {**big, "id": f"long.{s.seq}", "full_log": f"x app[{s.seq}]: " + "가나다 abc " * r.choice([10_000, 40_000])}
        long.pop("rule", None)
        out.append(("event", json.dumps(long).encode()))
        s.lines.append({"seq": s.seq, "ts": None, "json": long, "alert": False, "tag": "애매", "node": None, "rule": None, "tale": ""})
    return out, len(bad)


def run(s, folder, enrich=True):
    """제품의 실제 경로로 흘려 넣는다: 파일에 적기 → 반입 → 상관분석 → 증거 보강. 반환: 채점(dict)."""
    from soc import config, correlate, db, soar, store
    from soc.ingest import Tail
    paths = {}
    for kind, sub in (("alert", "alerts"), ("event", "archives")):
        os.makedirs(f"{folder}/{sub}", exist_ok=True)
        paths[kind] = f"{folder}/{sub}/{sub}.json"
        open(paths[kind], "wb").close()
    out, bad = deliver(s)
    ev = db.init_events(f"{folder}/events.db")
    c = db.open_soc(f"{folder}/soc.db", f"{folder}/events.db")
    correlate.run_once(c)
    cfg = {"batch_lines": s.rnd.choice([1, 7, 500]), "max_read_bytes": s.rnd.choice([300, 4096, 8 << 20])}
    tails = {k: Tail(ev, p, k, cfg) for k, p in paths.items()}
    agents = [{"id": n["id"], "name": n["name"], "ip": n["ip"]} for n in s.nodes if not n["device"]]

    def settle():
        while sum(t.poll() for t in tails.values()) or any(os.path.getsize(p) > tails[k].offset for k, p in paths.items()):
            pass
        while correlate.run_once(c, agents=agents):
            pass
    files = {k: open(p, "ab", buffering=0) for k, p in paths.items()}
    cuts = {s.rnd.randrange(len(out)) for _ in range(s.rnd.randint(0, 12))} if out else set()
    for i, (kind, raw) in enumerate(out):
        files[kind].write(raw + b"\n")
        if i in cuts:
            settle()
    settle()
    score = grade(s, c, store, bad)
    if enrich:
        ctx = {"db": c, "cfg": config.DEFAULTS, "run_id": 1, "actor": "automation", "actor_type": "automation"}
        for (iid,) in c.execute("SELECT id FROM incidents").fetchall():
            soar._enrich_search({**ctx, "incident_id": iid}, {"window_minutes": 30, "by": ["ip", "user"], "limit": 50})
        grade_related(s, c, score)
    for x in (*files.values(), ev, c):
        x.close()
    return score


def grade(s, c, store, bad):
    """정답지와 견준다. 숫자마다 '모두 맞는가'와 '남의 것이 섞이지 않았는가'를 함께 센다."""
    n = collections.Counter()
    by_seq, wrong = {x["seq"]: x for x in s.lines}, []
    # 1) 수집: 보낸 줄이 저마다 한 번씩 있는가. 깨진 줄은 기록으로 남았는가
    got = collections.Counter()
    uid = {}
    for r in c.execute("SELECT uid, kind, message, src_ip, user, agent_name, ts FROM ev.events"):
        m = ENTITY.search(r["message"] or "")
        seq = int(m[1]) if m else None
        got[seq, r["kind"]] += 1
        uid[r["uid"]] = seq
        x = by_seq.get(seq)
        if x and x["ts"]:      # 2) 정규화: 주소, 계정, 자산, 시각이 적은 그대로인가
            d = x["json"]["data"]
            from ipaddress import ip_address
            ip = ip_address(d["srcip"]) if d.get("srcip") else None
            want = (str(getattr(ip, "ipv4_mapped", None) or ip) if ip else None, d.get("dstuser"), x["node"]["name"], x["ts"])
            n["칸"] += 4
            miss = [(a, b) for a, b in zip(want, (r["src_ip"], r["user"], r["agent_name"], r["ts"])) if a != b]
            n["틀린 칸"] += len(miss)
            if miss:
                wrong.append(("칸", seq, miss))
    for x in s.lines:
        for kind in ("alert", "event")[0 if x["alert"] else 1:]:
            n["보낸 줄"] += 1
            k = got.pop((x["seq"], kind), 0)
            n["잃은 줄"] += k == 0
            n["겹친 줄"] += max(0, k - 1)
            if k != 1:
                wrong.append(("줄", x["seq"], kind, k))
    n["지어낸 줄"] += sum(got.values())
    n["깨진 줄"] += bad
    n["기록된 깨진 줄"] += c.execute("SELECT count(*) FROM ev.ingest_errors").fetchone()[0]
    # 3) 사건: 공격마다 사건 하나, 그 공격의 경보가 모두 들어 있고 남의 것은 없는가
    inc = {i: set() for (i,) in c.execute("SELECT id FROM incidents")}
    for i, u in c.execute("SELECT incident_id, event_uid FROM evidence"):
        inc[i].add(uid[u])
    owner = {q: k for k, a in enumerate(s.attacks) for q in a["must"]}
    false = collections.Counter()
    held = collections.defaultdict(list)
    for i, qs in inc.items():
        mine = {owner[q] for q in qs if q in owner}
        n["사건"] += 1
        if not mine:
            n["잘못 울린 사건"] += 1
            tale = collections.Counter(by_seq[q]["tale"] for q in qs).most_common(1)[0][0]
            false[tale] += 1
            n["그 가운데 가를 수 없는 것"] += tale in dict(HARD)
            wrong.append(("잘못 울림", c.execute("SELECT corr_rule||' '||corr_key FROM incidents WHERE id=?", (i,)).fetchone()[0]))
        n["섞인 사건"] += len(mine) > 1
        for k in mine:
            held[k].append(i)
        strange = [q for q in qs if q not in owner and by_seq[q]["tag"] != "애매"]
        if mine and strange:
            n["남의 증거"] += len(strange)
            wrong.append(("남의 증거", i, strange[:5]))
    kinds = collections.Counter()
    for k, a in enumerate(s.attacks):
        n["공격"] += 1
        kinds[a["kind"], "공격"] += 1
        if not held[k]:
            n["놓친 공격"] += 1
            kinds[a["kind"], "놓침"] += 1
            wrong.append(("놓침", a["kind"], len(a["must"])))
            continue
        n["더 쪼갠 사건"] += len(held[k]) - 1
        kinds[a["kind"], "쪼갬"] += len(held[k]) > 1
        if len(held[k]) > 1:
            wrong.append(("쪼갬", a["kind"], [c.execute("SELECT corr_rule FROM incidents WHERE id=?", (i,)).fetchone()[0] for i in held[k]]))
        have = set().union(*(inc[i] for i in held[k]))
        n["공격의 경보"] += len(a["must"])
        n["사건에 빠진 경보"] += len(a["must"] - have)
        kinds[a["kind"], "증거가 빠짐"] += bool(a["must"] - have)
        if a["must"] - have:
            wrong.append(("빠진 증거", a["kind"], len(a["must"]), sorted(a["must"] - have)[:5]))
    # 4) 검색: 줄 하나를 그 줄의 번호로 찾으면 그 줄(경보와 원본)만 나오는가
    for x in s.rnd.sample(s.lines, min(5, len(s.lines))):
        for viewer in ({}, {"masked_only": True}):
            rows, _ = store.search(c, {"q": str(x["seq"]), "range": "30d", **viewer})
            n["검색"] += 1
            if sorted(r["kind"] for r in rows) != (["alert", "event"] if x["alert"] else ["event"]):
                n["틀린 검색"] += 1
                wrong.append(("검색", x["seq"], len(rows)))
    # 5) 위험 점수: 가장 높은 레벨은 붙은 증거의 것이어야 한다
    for r in c.execute("SELECT id, risk_detail FROM incidents").fetchall():
        level = {a: p for a, p, _ in json.loads(r["risk_detail"] or "[]")}.get("최고 규칙 레벨")
        want = max((by_seq[q]["json"]["rule"]["level"] for q in inc[r["id"]] if by_seq[q]["alert"]), default=0) * 4
        n["점수"] += 1
        n["틀린 점수"] += level != want
    s.core = {i: set(q) for i, q in inc.items()}
    s.uid = uid
    return {"n": n, "kinds": kinds, "wrong": wrong, "traits": s.traits, "false": false}


def grade_related(s, c, score):
    """관련 로그: 그 공격에 딸린 줄은 붙고, 다른 노드의 상관없는 줄은 붙지 않았는가."""
    n, by_seq = score["n"], {x["seq"]: x for x in s.lines}
    owner = {q: k for k, a in enumerate(s.attacks) for q in a["must"]}
    now = {i: set() for i in s.core}
    for i, u in c.execute("SELECT incident_id, event_uid FROM evidence"):
        now[i].add(s.uid[u])
    for i, core in s.core.items():
        mine = {owner[q] for q in core if q in owner}
        if not mine:
            continue
        for q in now[i] - core:
            tag, x = by_seq[q]["tag"], by_seq[q]
            n["붙인 관련 로그"] += 1
            theirs = tag if isinstance(tag, int) else tag[1] if isinstance(tag, tuple) else None
            near = any(by_seq[p]["node"] is x["node"] for p in core)      # 같은 노드의 평소 기록은 사람이 봐야 안다
            if theirs not in mine and tag != "애매" and not near:
                n["상관없는 관련 로그"] += 1
                score["wrong"].append(("상관없는 관련 로그", i, q))
    for k, a in enumerate(s.attacks):
        side = {x["seq"] for x in s.lines if x["tag"] == ("곁", k)}
        held = [i for i, core in s.core.items() if core & a["must"]]
        if side and held and len(a["must"]) < 45:
            n["딸린 줄"] += len(side)
            n["못 찾은 딸린 줄"] += len(side - set().union(*(now[i] for i in held)))

