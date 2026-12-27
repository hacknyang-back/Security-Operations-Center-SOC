"""Wazuh JSON(alerts.json / archives.json) → events 테이블 컬럼. 원본은 덮어쓰지 않고 raw로 그대로 보존한다.
매핑표는 docs/DATA_MODEL.md와 일치해야 한다."""
import re
import hashlib
import ipaddress
import json
from datetime import datetime

LOADTEST_MARK = "HNSOC-LOADTEST"


MAX_DEPTH = 64          # Wazuh의 실제 로그는 10단을 넘지 않는다
_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|["\[{\]}]', re.S)


def loads(text):
    """로그 JSON을 읽는다. 원문을 다시 읽는 모든 곳(화면·사건·AI 입력)이 json.loads 대신 이것을 쓴다.
    MAX_DEPTH보다 깊은 곳은 읽지 않고 표시로 바꾼다. 파서에는 깊이 한계가 있어서, 괄호를 겹친 로그 한 줄은 아예 반입되지 않거나(그 줄의 탐지가 사라진다)
    반입은 되고 화면·점수 계산이 오류로 멈춘다. 저장된 원문(raw)은 그대로다."""
    if text.count("{") + text.count("[") > MAX_DEPTH:
        out, depth, at = [], 0, 0
        for m in _TOKEN.finditer(text):
            c = m[0]
            if c == '"':
                raise ValueError("unterminated string")
            if c in "[{":
                depth += 1
                if depth == MAX_DEPTH + 1:
                    out.append(text[at:m.start()])
            elif c in "]}":
                depth -= 1
                if depth == MAX_DEPTH:
                    out.append('"[TOO DEEP]"')
                    at = m.end()
        if depth > MAX_DEPTH:
            raise ValueError("unbalanced brackets")
        if out:
            text = "".join(out) + text[at:]
    # NaN·무한대와 짝 없는 서로게이트는 JSON으로 다시 내보낼 수 없다. 그런 로그 한 줄이 상세 화면과 사건 내보내기를 멈춘다
    o = json.loads(text, parse_constant=lambda _: None, **({"parse_float": _finite} if _BIG.search(text) else {}))
    return json.loads(json.dumps(o, ensure_ascii=False).encode("utf-8", "replace")) if _HALF.search(text) else o


_BIG, _HALF = re.compile(r"\d[eE]\+?\d{3}"), re.compile(r"\\u[dD][89a-fA-F]|[\ud800-\udfff]")


def _finite(s):
    v = float(s)
    return v if abs(v) != float("inf") else None


def same_ip(v):
    """주소를 한 모양으로 적는다. 같은 상대가 "::ffff:10.0.0.1"과 "10.0.0.1", 또는 줄여 쓴 IPv6와 다 쓴 IPv6로 적히면 묶이지 않는다. 주소가 아니면 그대로."""
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return v
    return str(getattr(a, "ipv4_mapped", None) or a)


def _get(d, path):
    for k in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def _first(d, *paths):
    for p in paths:
        v = _get(d, p)
        if v not in (None, "", "-"):
            return str(v)
    return None


def parse_ts(s):
    """'2026-12-10T15:07:08.123+0900' → epoch ms (UTC)."""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return int(datetime.strptime(s, fmt).timestamp() * 1000)
        except (ValueError, TypeError):
            pass
    raise ValueError(f"bad timestamp: {s!r}")


def _syslog_device(j):
    """Manager가 Syslog로 직접 받은 장비 로그면 보낸 주소. Wazuh는 이런 로그를 agent 000, location=보낸 주소로 적는다.
    자산 이름을 Manager로 두면 "Manager에 로그인 실패"처럼 틀린 문장이 되므로 보낸 주소를 자산 이름으로 쓴다.
    Syslog 헤더의 호스트 이름은 보내는 쪽이 마음대로 적는 값이라 쓰지 않는다(등록된 자산 이름을 사칭할 수 있다. 원문에는 남는다).
    agent_id는 000 그대로다(수집한 것은 Manager이고, 에이전트가 없는 장비에는 Active Response를 보낼 수 없다)."""
    loc = j.get("location")
    if _get(j, "agent.id") != "000" or not isinstance(loc, str):
        return None
    try:
        ipaddress.ip_address(loc)
    except ValueError:
        return None
    return loc


# Wazuh의 su 디코더는 Ubuntu 22.04의 "FAILED SU (to root) guru on pts/2"에서 필드를 내지 않는다(실데이터, STEP 04).
# 대상 계정이 없으면 상관분석이 이 실패를 누구의 것으로도 묶지 못한다. su가 쓴 줄(Wazuh의 su 디코더)에만 적용한다:
# 다른 프로그램의 로그 본문에 같은 글자가 들어 있어도 계정으로 삼지 않는다.
_SU_FAIL = re.compile(r" su(?:\[\d+\])?: FAILED SU \(to ([\w.-]{1,64})\) ")


# sshd의 줄에는 접속자가 정한 글자(없는 계정의 이름, 종료 사유, 버전 문자열)가 그대로 섞이고, Wazuh의 디코더는 그 안의 주소도 출발지로 읽는다:
# 이름을 "x from 198.51.100.9"로 보내거나 종료 사유에 "rhost=198.51.100.9 user=root"를 적으면 된다(실제 sshd와 4.14.11의 엔진으로 확인).
# 그대로 쓰면 로그인도 못 한 사람이 사건의 출발지와 차단 대상을 정한다. 그래서 sshd가 스스로 주소를 적는 자리를 아는 줄에서만 그 자리의 값을 쓰고,
# 모르는 줄의 출발지는 비운다. 새 모양을 더할 때는 "이 자리 앞에 접속자가 정한 글자가 올 수 있는가"를 먼저 본다.
_SSHD_HEAD = re.compile(r"\bsshd(?:-session|-auth)?(?:\(pam_unix\))?(?:\[\d+\])?: ")
_SSHD_REPEAT = re.compile(r"message repeated \d+ times: \[ (.*)\]", re.S)
# 1) 없는 계정: 이름에 무엇이든 올 수 있고 그 뒤에 sshd가 주소를 적는다 → 이름을 가장 길게 잡아 마지막 주소만 주소로 읽는다. 그러려면 주소
#    뒤에 상대의 글자가 없어야 한다. 뒤에 무언가 붙을 수 있는 줄(종료 사유, 열쇠 정보)은 그 모양이 한 번만 나올 때만 읽는다
_KEY_PEER = r" from \S+ port \d+ ssh2"
_SSHD_FREE = [re.compile(p, re.S) for p in (
    r"(?:[Ii]nvalid|[Ii]llegal) user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?",
    r"error: PAM: [\w ]{1,80}? for (?:invalid|illegal) user (?P<user>.*) from (?P<ip>\S+)",
    r"(?:(?:Failed|Postponed) (?:password|none|keyboard-interactive(?:/\S+)?)|(?:error: )?maximum authentication attempts exceeded)"
    r" for (?:invalid|illegal) user (?P<user>.*) from (?P<ip>\S+) port \d+ ssh2",
    rf"(?:Failed|Postponed) \S+ for (?:invalid|illegal) user (?P<user>(?:(?!{_KEY_PEER}).)*) from (?P<ip>\S+) port \d+ ssh2(?:: (?:(?!{_KEY_PEER}).)*)?",
    r"(?:ssh_dispatch_run_fatal: )?(?:Connection (?:closed|reset) by|Disconnected from) invalid user (?P<user>.*) (?P<ip>\S+) port \d+",
    r"Disconnecting invalid user (?P<user>(?:(?! port \d+:).)*) (?P<ip>\S+) port \d+: Too many authentication failures",
    r"Bad protocol version identification '.*' from (?P<ip>\S+)(?: port \d+)?")]
_SSHD_CUT = 490      # sshd는 syslog로 보내는 한 줄을 500자에서 자른다. 그 길이에 가까우면 줄의 끝이 진짜 끝인지 알 수 없다
# 2) 주소가 접속자의 글자보다 앞에 오거나, 이름이 실제 있는 계정(공백 없음)인 줄
_SSHD_FIXED = [re.compile(p.replace("ADDR", r"(?P<ip>[^\s,]+)").replace("NAME", r"(?P<user>\S+)")) for p in (
    r"(?:Accepted|Failed|Postponed) \S+ for NAME from ADDR port \d",
    r"(?:error: )?maximum authentication attempts exceeded for NAME from ADDR port \d",
    r"error: PAM: (?:(?! for )[\w ]){1,80} for NAME from ADDR$",
    r"User NAME from ADDR not allowed", r"User NAME, coming from ADDR,",
    r"(?:ssh_dispatch_run_fatal: )?(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting|Connection from)(?:(?: authenticating)? user NAME)? ADDR port \d",
    r"(?:error: )?Received disconnect from ADDR(?: port \d+)?:",
    r"(?:Did not receive identification string|refused connect|scanned) from ADDR(?: |$)",
    r"(?:fatal: )?Unable to negotiate with ADDR(?: port \d+)?:",
    r"reverse mapping checking \w+ for \S+ \[ADDR\]", r"Address ADDR maps to ",
    r"(?:pam_\w+\(sshd:\w+\): authentication failure|PAM \d+ more authentication failures?);"
    r" logname=\S* uid=\d+ euid=\d+ tty=\S* ruser=\S* rhost=ADDR(?: +user=NAME)?")]


def _sshd_own(j):
    """sshd의 줄이면 {"src_ip", "user"}: sshd가 스스로 적은 자리의 값, 그 자리를 모르면 None. 디코더가 출발지를 뽑지 않은 줄이면 빈 dict."""
    log, got = j.get("full_log"), _first(j, "data.srcip")
    if _first(j, "decoder.name") != "sshd" or not got or not isinstance(log, str):
        return {}
    head = _SSHD_HEAD.search(log)
    msg = log[head.end():] if head else log
    if again := _SSHD_REPEAT.fullmatch(msg):
        msg = again[1]
    whole = len(msg) < _SSHD_CUT
    msg = msg.removesuffix(" [preauth]")
    m = whole and next(filter(None, (p.fullmatch(msg) for p in _SSHD_FREE)), None) or next(filter(None, (p.match(msg) for p in _SSHD_FIXED)), None)
    if m:
        try:
            ipaddress.ip_address(m["ip"])
        except ValueError:
            m = m if m["ip"] == got else None      # UseDNS를 켠 서버는 주소 대신 호스트 이름을 적는다
    return {"src_ip": m["ip"], "user": m.groupdict().get("user") or None} if m else {"src_ip": None, "user": None}


def fields(j):
    """Wazuh 이벤트(dict) → 출처별로 이름이 다른 값을 한 이름으로. 반입(normalize)과, 증거 스냅샷에서 값을 다시 뽑는
    화면·사건·AI 입력이 모두 이 매핑을 쓴다(Linux의 data.srcip, Windows의 data.win.eventdata.ipAddress, Suricata의 data.src_ip …)."""
    sysc = j.get("syscheck") if isinstance(j.get("syscheck"), dict) else {}
    dev = _syslog_device(j)
    own = _sshd_own(j)
    return {
        "orig_ts": _first(j, "predecoder.timestamp", "data.win.system.systemTime", "data.timestamp"),
        "agent_id": _first(j, "agent.id"), "agent_name": dev or _first(j, "agent.name"), "agent_ip": same_ip(dev or _first(j, "agent.ip")),
        "src_ip": same_ip(own["src_ip"] if "src_ip" in own else _first(j, "data.srcip", "data.src_ip", "data.win.eventdata.ipAddress")),
        "dst_ip": same_ip(_first(j, "data.dstip", "data.dest_ip", "data.win.eventdata.destinationIp")),
        # groupadd의 이름은 계정이 아니라 그룹이다
        "user": own["user"] if own else None if _first(j, "decoder.name") == "groupadd" else _first(j, "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName", "data.user", "syscheck.uname_after")
                or (m.group(1) if _first(j, "decoder.name") == "su" and (m := _SU_FAIL.search(str(j.get("full_log") or ""))) else None),
        "decoder": _first(j, "decoder.name"), "program": _first(j, "predecoder.program_name"), "location": j.get("location"),
        "message": (j.get("full_log") or _get(j, "data.win.system.message")
                    or (f"{sysc.get('event', 'fim')} {sysc.get('path')}" if sysc.get("path") else None)),
    }


def _column(v):
    """DB 칸에 넣을 수 있는 값으로. 로그 내용은 바깥에서 정하므로 뜻밖의 형(객체, 짝 없는 서로게이트)이 와도 반입이 멈추면 안 된다.
    원문은 raw에 그대로 남는다."""
    if v is None or isinstance(v, int) and -2 ** 63 <= v < 2 ** 63:   # SQLite 정수는 64비트다
        return v
    if not isinstance(v, str):
        v = json.dumps(v, ensure_ascii=False)
    return v if v.isascii() else v.encode("utf-8", "replace").decode("utf-8")


def normalize(line, kind, file_id, offset, now_ms, test_ok=False):
    """한 줄(str) → INSERT용 튜플. 파싱 실패 시 ValueError."""
    j = loads(line)
    if not isinstance(j, dict):
        raise ValueError("not a JSON object")
    ts = parse_ts(j.get("timestamp"))
    rule = j.get("rule") or {}
    wid = j.get("id")
    if kind == "alert" and wid:
        uid = f"a:{wid}"
    else:
        uid = f"{kind[0]}:{hashlib.sha256(line.encode()).hexdigest()[:32]}:{file_id}:{offset}"
    mitre = rule.get("mitre")
    groups = rule.get("groups")
    level = rule.get("level")
    if not isinstance(level, int) or not 0 <= level <= 99:
        level = None
    f = fields(j)
    return tuple(_column(v) for v in (
        uid, kind, ts, f["orig_ts"], now_ms,
        f["agent_id"], f["agent_name"], f["agent_ip"],
        _first(rule, "id"), level, rule.get("description"),
        "," + ",".join(map(str, groups)) + "," if groups and isinstance(groups, list) else None,
        json.dumps(mitre, ensure_ascii=False) if mitre else None,
        f["src_ip"], f["dst_ip"], f["user"], f["decoder"], f["program"], f["location"], f["message"],
        1 if test_ok and LOADTEST_MARK in line else 0,  # 로그 내용만으로는 test가 되지 않는다(탐지 우회 방지)
        line,
    ))


INSERT_SQL = ("INSERT OR IGNORE INTO events(uid,kind,ts,orig_ts,ingested_at,agent_id,agent_name,agent_ip,"
              "rule_id,rule_level,rule_desc,rule_groups,mitre,src_ip,dst_ip,user,decoder,program,location,"
              "message,test,raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
