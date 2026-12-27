"""마스킹 사본: UI 표시·내보내기·AI 전송용. 보호된 원본(evidence.snapshot, events.raw)은 바꾸지 않는다."""
import bisect
import re

# 비밀 이름: 본문(kv_secret)과 JSON 키(_SECRET_KEY)가 같은 목록을 쓴다. passed·bypass 같은 단어는 제외.
_KW = (r"pass(?:word|wd|phrase|code|key)|pass(?![a-z])|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
       r"|auth[_-]?(?:key|code|pass|string|data)|(?<![a-z])auth(?:orization)?(?![a-z])"
       # _PW로 끝나는 이름(sudo의 ENV=…_PW=값, STEP 05 실데이터)과 credential(s). 앞뒤가 글자면 다른 단어다(pwn, incredible)
       r"|(?<![a-z])pw(?![a-z])|(?<![a-z])cred(?:ential)?s?(?![a-z])")

_ARG = r"(?!\[MASKED:)(?:\"[^\"\n]{3,200}\"|'[^'\n]{3,200}'|[^\s\"']{3,})"      # 명령 인자 하나. 이미 가린 자리는 다시 보지 않는다: 두 번 가리면 뒤에 붙은 글까지 사라진다

_OPT = r"-(?:[A-Za-z0-9]{0,7}[Cr]\s{1,4}\d{1,9}|[A-Za-z0-9]{1,8})\s{1,4}"      # htpasswd의 옵션 하나. 숫자를 받는 것은 -C와 -r뿐이다: 아무 데나 붙이면 숫자로 된 계정(학번)이 옵션으로 읽혀 비밀번호가 남는다

# 식의 비용: 마스킹은 바깥에서 온 로그에 그대로 걸린다. 길이 제한 없는 반복 앞에 \b만 두면 "a-a-a-…"의 글자마다 새로 시작해 끝까지 읽으므로
# 비용이 길이의 제곱이 된다(64 KB 한 줄에 15초, 그동안 화면 전체가 멈췄다). 시작 자리를 하나로 묶거나(앞에 같은 글자가 없을 때만) 길이를 제한한다.
# 바깥 경계에 \b를 쓰지 않는다: 한글도 글자로 세어서 "kim@corp.com님이"의 주소가 가려지지 않는다
RULES = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S)),
    ("bearer", re.compile(r"(?i)(?<![A-Za-z0-9_])(bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}")),
    # 키 이름 앞뒤에 접두·접미가 붙어도(db_password, api_token_v2) 잡는다. 접두는 바꾸지 않으므로 식에 넣지 않고 비밀 이름부터 찾는다.
    ("kv_secret", re.compile(r"(?i)((?:" + _KW + r")[A-Za-z0-9_-]{0,20})"
                             r"(\\?[\"']?\s*[=:]\s*\\?[\"']?)"
                             r"(?!\[MASKED:)((?<=\")[^\"]{3,}(?=\")|(?<=')[^']{3,}(?=')|(?:[^\s\"'\\,;&}]|[,;&](?![\w.-]{0,40}\s?[=:])(?=[^\s\"'])){3,})")),
    # 명령줄에 적은 비밀(sudo·auditd 로그에 그대로 남는다). 앞부분(그룹 1)은 남기고 값만 가린다
    ("cli_secret", re.compile(r"(?i)((?<![\w-])--?(?!auth\s)(?:[a-z0-9]{1,15}-){0,3}(?:" + _KW + r")\s{1,8})(?![-\s])" + _ARG)),
    ("cli_secret", re.compile(r"(\bsshpass\s{1,8}-p\s{0,8}|(?<!lib/)(?<!log/)(?<!etc/)(?<!run/)(?<!share/)\b(?:mysql|mariadb)[\w-]{0,12}\s(?:[^\n;|&]{0,200}?\s)?-p)(?![\s-])" + _ARG)),
    ("cli_secret", re.compile(r"(\bcurl\s(?:[^\n;|&]{0,300}?\s)?(?:-[a-zA-Z]{0,8}[uU]\s{0,8}|--(?:proxy-)?user[\s=]{1,8})[\"']?[^\s:\"']{1,100}:)(?!//|\[MASKED:)(?:[^\"'\s]{3,}|[^\"'\n]{3,200}(?=[\"']))")),
    ("cli_secret", re.compile(r"(\b(?:docker\s{1,4}login|useradd|usermod)\s(?:[^\n;|&]{0,200}?\s)?-p\s{0,4}|\bredis-cli\s(?:[^\n;|&]{0,200}?\s)?-a\s{1,4}"
                              r"|\bpsexec(?:64)?(?:\.exe)?\s(?:[^\n;|&]{0,200}?\s)?-p\s{1,4}|\bmongo(?:sh|dump|restore)?\s(?:[^\n;|&]{0,200}?\s)?-p\s{1,4}"
                              r"|\bldap\w{3,8}\s(?:[^\n;|&]{0,200}?\s)?-w\s{0,4}|\bsmbclient\s(?:[^\n;|&]{0,200}?\s)?-U\s{0,4}[^\s%]{1,60}%)(?![\s-])" + _ARG)),
    ("cli_secret", re.compile(r"(?i)(\bnet1?(?:\.exe)?\s{1,4}user\s{1,4}(?!namespace)[^\s/]{1,60}\s{1,4}|\bnet1?(?:\.exe)?\s{1,4}use\s[^\n]{0,200}?/user:\S{1,60}\s{1,4}"
                              r"|\bnet1?(?:\.exe)?\s{1,4}use\s[^\n]{0,60}?\\\\\S{1,200}\s{1,4}|\bschtasks(?:\.exe)?\s[^\n]{0,300}?/rp\s{1,4}"
                              r"|\bConvertTo-SecureString\s{1,4}(?:-String\s{1,4})?|\b(?:USER|GRANT)\s[^\n]{1,200}?\sIDENTIFIED\s{1,4}(?:WITH\s{1,4}\S{1,40}\s{1,4}(?:BY|AS)|BY)\s{1,4}(?:PASSWORD\s{1,4})?)(?![-/\s])" + _ARG)),
    ("cli_secret", re.compile(r"(\becho\s{1,4}[\"']?[^\s:\"']{1,60}:)[^\s\"'|]{3,200}(?=[\"']?\s{0,4}\|\s{0,4}(?:sudo\s{1,4})?chpasswd)")),
    ("cli_secret", re.compile(r"(\becho\s{1,4})(?:\"[^\"\n]{3,200}\"|'[^'\n]{3,200}'|[^\s\"'|]{3,200})(?=\s{0,4}\|\s{0,4}(?:sudo\s{1,4})?passwd\s)")),
    ("cli_secret", re.compile(r"(\becho\s{1,4}(?:-n\s{1,4})?)(?:\"[^\"\n]{3,200}\"|'[^'\n]{3,200}'|[^\s\"'|]{3,200})(?=\s{0,4}\|\s{0,4}(?:sudo\s{1,4}(?:-[A-Za-z]\s{1,4}(?:[a-z_][\w-]{0,31}\s{1,4})?){0,3}-[A-Za-z]{0,4}S|"
                              r"(?:sudo\s{1,4})?(?:kinit|cryptsetup|docker\s{1,4}login|podman\s{1,4}login))\b)")),
    ("cli_secret", re.compile(r"((?<!\.)\b(?:zip|unzip|ipmitool|mosquitto_(?:pub|sub))\s(?:[^\n;|&]{0,200}?\s)?-P\s{0,4}|\b7z[ar]{0,2}\s(?:[^\n;|&]{0,200}?\s)?-p"
                              r"|\bsnmp(?:get|getnext|walk|bulkget|bulkwalk|set|trap|inform|table|status|df)\s(?:[^\n;|&]{0,200}?\s)?-c\s{0,4}"
                              r"|\b(?:evil-winrm|crackmapexec|netexec|nxc|smbmap|hydra)\s(?:[^\n;|&]{0,200}?\s)?-p\s{1,4}"
                              r"|\b\w?freerdp\d?\s(?:[^\n;|&]{0,200}?\s)?/p:|\blftp\s(?:[^\n;|&]{0,200}?\s)?-u\s{0,4}[^\s,]{1,60},"
                              r"|\bopenssl\s{1,4}enc\s(?:[^\n;|&]{0,200}?\s)?-k\s{1,4}|\bmysqladmin\s(?:[^\n;|&]{0,200}?\s)?password\s{1,4}|\bwpa_passphrase\s{1,4}\S{1,64}\s{1,4}"
                              r"|\bDefaultPassword\s[^\n]{0,60}?/d\s{1,4})(?![\s-]|\d{1,5}:\d{1,5}(?:\s|$))" + _ARG)),      # docker run -p 8080:80은 포트다
    # htpasswd -b [파일] 이름 비밀번호. -n이면 파일이 없다. -C는 숫자를 하나 받는다
    ("cli_secret", re.compile(r"(\bhtpasswd\s{1,4}(?=(?:" + _OPT + r"){0,4}-[A-Za-z0-9]{0,7}b)(?:(?=(?:" + _OPT + r"){0,4}-[A-Za-z0-9]{0,7}n)(?:" + _OPT + r"){1,5}|(?:" + _OPT + r"){1,5}[^\s-]\S{0,200}\s{1,4})"
                              r"[^\s-]\S{0,60}\s{1,4})(?!\s)" + _ARG)),
    # 한 명령에 비밀이 둘 들어간다(SNMPv3의 인증 비밀번호 -A와 암호화 비밀번호 -X). 식 하나는 명령마다 한 번만 맞으므로 따로 둔다
    ("cli_secret", re.compile(r"(\bsnmp(?:get|getnext|walk|bulkget|bulkwalk|set|trap|inform|table|status|df)\s(?:[^\n;|&]{0,300}?\s)?-A\s{0,4})(?![\s-])" + _ARG)),
    ("cli_secret", re.compile(r"(\bsnmp(?:get|getnext|walk|bulkget|bulkwalk|set|trap|inform|table|status|df)\s(?:[^\n;|&]{0,300}?\s)?-X\s{0,4})(?![\s-])" + _ARG)),
    ("cli_secret", re.compile(r"(\b(?:sqlplus|expdp|impdp|rman\s{1,4}target)\s{1,4}(?:-[A-Za-z]{1,8}\s{1,4}){0,3}[\"']?[^\s/@\"'-][^\s/@\"']{0,60}/)[^\s@\"'/]{3,100}(?=@|\s|[\"']|$)")),
    ("cli_secret", re.compile(r"(\b(?:psexec|wmiexec|smbexec|atexec|dcomexec|secretsdump|smbclient|mssqlclient|GetUserSPNs|GetNPUsers|lookupsid)\.py\s(?:[^\n;|&]{0,200}?\s)?[\"']?(?:[^\s:/@\"']{1,60}/)?[^\s:/@\"'-][^\s:/@\"']{0,60}:[\"']?)(?!\d{1,5}(?::\d{1,5})*(?:\s|$))[^\s\"'@]{3,100}(?=@|\s|[\"']|$)")),
    # 앞머리로 알아볼 수 있는 서비스 토큰
    ("api_token", re.compile(r"(?<![A-Za-z0-9_])(?:xox[abeoprs]-[A-Za-z0-9-]{10,250}|xapp-[A-Za-z0-9-]{20,250}|glpat-[A-Za-z0-9_.-]{20,250}|github_pat_[A-Za-z0-9_]{20,250}|AIza[A-Za-z0-9_-]{35}"
                             r"|ya29\.[A-Za-z0-9_-]{20,250}|npm_[A-Za-z0-9]{30,250}|hf_[A-Za-z0-9]{30,250}|pypi-AgE[A-Za-z0-9_-]{40,250}|dckr_pat_[A-Za-z0-9_-]{20,250}"
                             r"|SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,250})")),
    ("api_token", re.compile(r"(?i)(?<=hooks\.slack\.com/services/)[A-Z0-9]{5,20}/[A-Z0-9]{5,20}/[A-Z0-9]{10,40}")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{20,}")),
    ("url_cred", re.compile(r"(?i)(?<![A-Za-z0-9_])([a-z][a-z0-9+.-]{0,30}://[^\s:/@]*):([^\s@/]+)@")),
    ("aws_key", re.compile(r"(?<![A-Za-z0-9_])(AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9_])")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,64}?eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("anthropic_key", re.compile(r"(?<![A-Za-z0-9_])sk-[A-Za-z0-9_-]{20,}")),
    ("kr_rrn", re.compile(r"(?<![A-Za-z0-9_])\d{6}-[1-4]\d{6}(?![A-Za-z0-9_])")),
    ("card", re.compile(r"(?<![A-Za-z0-9_])(?:\d{4}[- ]){3}\d{4}(?![A-Za-z0-9_])")),
    ("email", re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9_])")),
]


# 따옴표, 역슬래시, 닫는 괄호가 든 비밀번호의 나머지. 위의 식은 그런 글자에서 값이 끝난 것으로 본다. 뒤에 글자가 바로 붙어 있고 그것이 다음 이름(user=, "token":)이 아니면 값이 이어진 것이다.
# 위의 식을 넓히지 않고 다 가린 뒤에 덧붙여 돈다: 식 하나로 합쳤더니 값이 다음 이름까지 삼켜, 전에는 가려지던 그 이름의 비밀이 드러났다. 이 순서에서는 전보다 덜 가릴 수 없다.
_MORE = r"(?:\\{0,2}[\"'}]|\\)(?=\w)(?![\w.-]{0,40}\\{0,2}[\"']?\s{0,2}[=:])[^\s\"'\\,;&}\[]*"
_TAIL = re.compile(r"(?<=\[MASKED:secret\])(?:" + _MORE + r")(?:" + _MORE + r"|[,;&](?=\w)(?![\w.-]{0,40}\s?[=:])[^\s\"'\\,;&}\[]*)*")
_SHORT = re.compile(r"(?i)((?:" + _KW + r")[A-Za-z0-9_-]{0,20})(\\?[\"']?\s{0,4}[=:]\s{0,4}\\?[\"']?)(?!\[MASKED:)([^\s\"'\\,;&{}()\[\]]{1,2}(?:" + _MORE + r")+)")      # 그런 글자 앞이 두 글자뿐이라 위의 식(세 글자부터)이 지나친 값
_SHORT_ARG = re.compile(r"(?i)((?<![\w-])--?(?!auth\s)(?:[a-z0-9]{1,15}-){0,3}(?:" + _KW + r"))(\s{1,8})(?!\[MASKED:|-)([^\s\"'\\,;&{}()\[\]]{1,2}(?:" + _MORE + r")+)")


_PATH = re.compile(r"/[\w./+-]*")


def _work_dir(key, val):
    """sudo 로그의 PWD=/작업 폴더(Wazuh 디코더의 data.pwd)는 비밀번호가 아니다. 실데이터의 모든 sudo 줄에서 경로가 가려졌다(STEP 04).
    경로 글자만으로 된 값만 예외다: '=', ':', '?', '@'가 섞이면(/x?token=…) 뒤에 붙은 비밀값이 함께 빠져나가므로 가린다.
    shortcut: 비밀번호가 /로 시작하고 경로 글자만이면 가려지지 않는다, 그런 사례가 나오면 sudo 줄(USER=…COMMAND=)에서만 예외로 좁힐 것."""
    return key.lower() == "pwd" and isinstance(val, str) and bool(_PATH.fullmatch(val))


def _kv(m, hits):
    alone = not re.match(r"[A-Za-z0-9_.-]", m.string[m.start() - 1:m.start()])      # oldpwd=… 처럼 앞에 글자가 붙으면 작업 폴더가 아니다
    if alone and _work_dir(m.group(1), m.group(3)):
        return m.group(0)
    hits.append(1)
    return f"{m.group(1)}{m.group(2)}[MASKED:secret]"


# 규칙마다 '이 글자가 하나도 없으면 맞을 수 없다'는 조각(소문자). 대부분의 줄은 여기서 끝난다(sshd 한 줄 46 → 20 µs)
_NAMES = ("pass", "pwd", "secret", "token", "key", "auth", "pw", "cred")
_HINTS = [("-----begin",), ("bearer", "basic"), _NAMES, _NAMES, ("sshpass", "mysql", "mariadb"), ("curl",), ("docker", "usera", "usermod", "redis-cli", "ldap", "smbclient", "psexec", "mongo"),
          ("net", "securestring", "identified", "schtasks"), ("chpasswd",), ("passwd",),
          ("echo",), ("zip", "7z", "ipmitool", "mosquitto", "snmp", "winrm", "crackmap", "netexec", "nxc", "smbmap", "hydra", "freerdp", "lftp", "openssl", "mysqladmin", "wpa_pass", "defaultpassword"),
          ("htpasswd",), ("snmp",), ("snmp",), ("sqlplus", "expdp", "impdp", "rman"), (".py",),
          ("xox", "xapp-", "glpat-", "github_pat_", "aiza", "ya29.", "npm_", "hf_", "pypi-", "dckr_pat_", "sg.", "k_live_", "k_test_"), ("hooks.slack",), ("gh",), ("://",), ("akia", "asia"), ("eyj",), ("sk-",), ("-",), None, ("@",)]
assert len(_HINTS) == len(RULES)


_AUDIT_ARG = re.compile(r'(?<!\w)(a\d{1,3}=)(?:"([^"\n]*)"|((?:[0-9A-F]{2}){2,})(?!\S))')
_DB = re.compile(r"(?:^|/)(?:mysql|mariadb|sshpass)[\w-]*$")
_WRAPPER = re.compile(r"(?:^|/)(?:sudo|env|nohup|nice|ionice|timeout|setsid|strace)$|^-|^[A-Za-z_]\w*=|^\d+[smhd]?$")      # 앞에서 다른 명령을 부르는 것과 그 옵션
_ASSIGN = re.compile(r"(?i)-{0,2}[\w-]{0,40}?(?:" + _KW + r")[\w-]{0,20}=(?!/[\w./+-]*$)")
_SHELL = re.compile(r"-[a-z]*c|eval")


def _plain(value):
    """auditd 인자의 글자. 빈칸이나 따옴표가 든 인자는 16진수로 적힌다."""
    if not re.fullmatch(r"(?:[0-9A-F]{2}){2,}", value):
        return value
    try:
        text = bytes.fromhex(value).decode()
    except ValueError:
        return value
    return value if "\0" in text else re.sub(r"[\x01-\x1f\x7f]", " ", text.replace("\n", "␤"))


_CLI = [rx for name, rx in RULES if name == "cli_secret"]


def _argv(args):
    """명령 인자 목록에서 비밀을 가린 목록과 건수. auditd는 인자를 하나씩 따로 적어(a0="mysql" a1="-pPW") 한 칸만 봐서는 비밀인지 알 수 없으므로
    한 줄로 이어 명령줄 규칙을 대 보고, 비밀값이 시작한 칸을 그 자리부터 끝까지 가린다.
    한 칸 안에서 끝나는 명령(bash -c "mysql -pPW db; 다음 명령")은 건드리지 않는다. 그 칸을 따로 가릴 때 비밀값만 가리고 뒤의 명령은 남긴다."""
    line, starts, at = " ".join(re.sub(r"[\n;|&]", "_", a) for a in args), [], 0      # 칸 안의 ;는 명령의 끝이 아니다
    for a in args:
        starts.append(at)
        at += len(a) + 1
    cut = {i: 0 for i, a in enumerate(args) if i and a and not a.startswith("-") and _SECRET_FLAG.fullmatch(args[i - 1])}
    # --password=빈칸이 든 값. 셸에 넘긴 명령(-c "password=x; 다음 명령")이면 뒤의 명령까지 사라지므로 빼 둔다
    cut.update({i: m.end() for i, a in enumerate(args) if i and " " in a and not _SHELL.fullmatch(args[i - 1]) and (m := _ASSIGN.match(a))})
    prog = next((i for i, a in enumerate(args) if not _WRAPPER.search(a[-200:])), 0)
    if args and _DB.search(args[prog][-60:]):
        cut.update({i: 2 for i, a in enumerate(args) if i > prog and re.match(r"-p\S{3}", a)})
    for rx in _CLI:
        for m in rx.finditer(line):
            i = bisect.bisect_right(starts, m.end(1)) - 1
            if m.start() >= starts[i]:
                continue
            cut[i] = min(cut.get(i, len(args[i])), m.end(1) - starts[i])
    return [a[:cut[i]] + "[MASKED:secret]" if i in cut else a for i, a in enumerate(args)], len(cut)


def _args(values):
    """auditd 인자들(16진수 포함)을 가린 목록과 건수. 가릴 것이 없는 인자는 적힌 그대로 둔다."""
    plain = [_plain(v) for v in values]
    masked, n = _argv(plain)
    for i, (v, p) in enumerate(zip(values, plain)):
        if masked[i] == p:
            masked[i], k = mask(p) if v != p else (v, 0)      # 16진수로 적힌 명령 안의 비밀은 줄 전체의 규칙이 알아보지 못한다
            masked[i], n = masked[i] if k else v, n + k
    return masked, n


def mask(text):
    """반환: (마스킹된 문자열, 마스킹 건수)."""
    if not text:
        return text, 0
    n, low = 0, text.lower()
    if "a0=" in low:
        args = [m.group(3) or m.group(2) for m in _AUDIT_ARG.finditer(text)]
        masked, n = _args(args)
        if n:
            it = iter(zip(args, masked))
            text = _AUDIT_ARG.sub(lambda m: m.group(0) if (p := next(it))[0] == p[1] else f'{m.group(1)}"{p[1]}"', text)
            low = text.lower()
    for (name, rx), hints in zip(RULES, _HINTS):
        if hints and not any(h in low for h in hints):
            continue
        if name == "kv_secret":
            hits = []
            text, k = rx.sub(lambda m: _kv(m, hits), text), len(hits)
        elif name == "cli_secret":
            text, k = rx.subn(lambda m: f"{m.group(1)}[MASKED:secret]", text)
        elif name == "url_cred":
            text, k = rx.subn(lambda m: f"{m.group(1)}:[MASKED:secret]@", text)
        else:
            text, k = rx.subn(f"[MASKED:{name}]", text)
        n += k
    if any(h in low for h in _NAMES):
        hits = []
        text = _SHORT_ARG.sub(lambda m: _kv(m, hits), _SHORT.sub(lambda m: _kv(m, hits), text))
        n += len(hits)
    if "[MASKED:secret]" in text:
        text = _TAIL.sub("", text)
    return text, n


_SECRET_KEY = re.compile(r"(?i)" + _KW)


_SECRET_FLAG = re.compile(r"(?i)--?(?!auth$)(?:[a-z0-9]{1,15}-){0,3}(?:" + _KW + r")")


def mask_obj(o):
    """JSON 객체를 구조를 유지한 채 마스킹. 비밀 이름의 키는 값을 통째로 가린다. 반환: (사본, 건수)."""
    n = 0
    if isinstance(o, dict):
        out, args = {}, sorted((k for k, v in o.items() if isinstance(v, str) and re.fullmatch(r"a\d{1,3}", str(k))), key=lambda k: int(k[1:]))
        if len(args) > 1:
            masked, n = _args([o[k] for k in args])
            o = {**o, **dict(zip(args, masked))}
        for k, v in o.items():
            if _SECRET_KEY.search(str(k)) and v not in ("", None, [], {}) and not _work_dir(str(k), v):  # 목록·객체 값도 통째로 가린다
                out[k], k_n = "[MASKED:secret]", 1
            else:
                out[k], k_n = mask_obj(v)
            n += k_n
        return out, n
    if isinstance(o, list):
        out = []
        if len(o) > 1 and all(isinstance(v, str) for v in o):
            o, n = _argv(o)
        for v in o:
            m, k_n = mask_obj(v)
            out.append(m)
            n += k_n
        return out, n
    if isinstance(o, str):
        return mask(o)
    return o, 0
