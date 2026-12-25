"""로컬 계정·세션·역할·감사. 비밀번호는 argon2id, 세션 토큰은 해시만 저장한다."""
import hashlib
import json
import secrets
import threading
import time

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error, InvalidHashError

from .db import now_ms

ph = PasswordHasher(memory_cost=19456, time_cost=2, parallelism=1)  # OWASP 최소 권장, 4 GiB VM 고려
SESSION_HOURS = 12
ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}
# 권한 → 필요한 최소 역할. 'approve'는 역할이 아니라 responder 플래그로 검사한다.
PERMS = {"read": "viewer", "triage": "analyst", "respond": "analyst", "admin": "admin"}

_fails = {}  # shortcut: 로그인 실패 카운터는 프로세스 메모리(단일 워커), 다중 워커로 가면 DB로 옮길 것
MAX_FAILS, LOCK_SECONDS = 5, 300


MAX_PASSWORD = 256


def can(user, perm):
    if not user:
        return False
    if perm == "approve":
        return bool(user["responder"]) and ROLE_RANK[user["role"]] >= 1
    return ROLE_RANK[user["role"]] >= ROLE_RANK[PERMS[perm]]


SELF_APPROVAL = "본인이 요청한 것은 본인이 승인할 수 없습니다. 승인 권한이 있는 다른 사람이 승인해야 합니다"


def self_approval(c, username, admins=False):
    """자기 요청을 자기가 승인해도 되는가. 반환: None(안 됨) 또는 되는 까닭('only' = 다른 승인자가 없음, 'setting' = 관리자가 허용함).
    대응은 두 사람이 보아야 한다: 한 계정이 털리거나 한 사람이 착각해도 다른 사람의 눈을 거친다. 다만 혼자 운영하는 곳에서는 막으면 아무것도 할 수 없으므로 허용하고 기록에 남긴다.
    임시 비밀번호를 아직 바꾸지 않은 계정은 세지 않는다: 그 사람은 아직 아무것도 승인할 수 없어서, 계정을 만든 순간 혼자 일하던 사람이 막힌다.
    admins: 관리자도 승인할 수 있는 일(경보 억제)인가. 부르는 쪽이 승인과 같은 트랜잭션 안에서 물어야 그 사이 승인자가 바뀌지 않는다."""
    if setting(c, "self_approval") is True:
        return "setting"
    who = "(responder=1 AND role IN ('analyst','admin'))" + (" OR role='admin'" if admins else "")
    return None if c.execute(f"SELECT 1 FROM users WHERE disabled=0 AND must_change=0 AND username!=? AND ({who}) LIMIT 1", (username,)).fetchone() else "only"


def check_password_policy(pw):
    if len(pw) > MAX_PASSWORD:
        return f"비밀번호는 {MAX_PASSWORD}자까지 쓸 수 있습니다."
    if len(pw) < 10 or pw.isalpha() or pw.isdigit():
        return "비밀번호는 10자 이상이며 문자와 숫자/기호를 함께 써야 합니다."
    return None


def create_user(c, username, password, role="viewer", responder=0, must_change=0):
    c.execute("INSERT INTO users(username,pw_hash,role,responder,must_change,created) VALUES (?,?,?,?,?,?)",
              (username, ph.hash(password), role, int(responder), int(must_change), now_ms()))


def set_password(c, user_id, password, must_change=0):
    c.execute("UPDATE users SET pw_hash=?, must_change=? WHERE id=?", (ph.hash(password), must_change, user_id))
    c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


def reset_password(c, username, password):
    """서버에서 하는 재설정(soc-ctl passwd). 콘솔에 들어갈 수 없을 때의 유일한 복구 경로라 root만 부를 수 있게 둔다."""
    u = c.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    err = "사용자가 없습니다." if not u else check_password_policy(password)
    if err:
        raise ValueError(err)
    set_password(c, u["id"], password)
    audit(c, "soc-ctl", "user.password_reset", username, {"via": "server"}, actor_type="system")


def locked(key):
    f = _fails.get(key)
    return bool(f and f[0] >= MAX_FAILS and time.time() - f[1] < LOCK_SECONDS)


def _fail(key):
    now = time.time()
    for k in [k for k, (_, t) in list(_fails.items()) if now - t > LOCK_SECONDS]:  # 기한이 지난 것을 지워 사전이 끝없이 늘지 않게
        _fails.pop(k, None)
        if k.startswith("ip:"):
            _by_ip.pop(k[3:], None)
    n, t = _fails.get(key, (0, 0))
    _fails[key] = (n + 1, now)


LOCKED = "로그인 시도가 너무 많습니다. 5분 뒤 다시 시도하세요."
_by_ip = {}        # {주소: {아이디: 실패 수}}: 성공한 계정의 실패만 용서하기 위한 내역
_locked_seen = {}  # {(아이디, 주소): 마지막으로 기록한 시각}


def _familiar(c, username, ip):
    return c.execute("SELECT 1 FROM audit WHERE action='login.ok' AND actor=? AND ip=? AND ts>? LIMIT 1",
                     (username, ip, now_ms() - 30 * 86400_000)).fetchone() is not None


def _audit_locked(c, username, ip):
    """잠긴 동안의 시도는 잠금마다 한 번만 적는다. 감사 기록은 지울 수 없어서, 로그인도 안 한 사람이 요청마다 한 줄씩 끝없이 늘릴 수 있었다."""
    now, key = time.time(), ip      # 아이디는 상대가 마음대로 바꾸므로 주소로만 센다
    for k in [k for k, t in _locked_seen.items() if now - t > LOCK_SECONDS]:
        del _locked_seen[k]
    if key not in _locked_seen:
        _locked_seen[key] = now
        audit(c, username or "?", "login.locked", ip=ip)


def _forgive(username, ip):
    """성공하면 그 계정의 실패만 지운다. 주소의 실패를 모두 지우면, 자기 계정으로 한 번씩 성공해 가며 남의 비밀번호를 끝없이 시험할 수 있다."""
    mine = _by_ip.get(ip, {}).pop(username, 0)
    _fails.pop(f"u:{username}", None)
    n, t = _fails.get(f"ip:{ip}", (0, 0))
    if n > mine:
        _fails[f"ip:{ip}"] = (n - mine, t)
    else:
        _fails.pop(f"ip:{ip}", None)


_checking = threading.Lock()


def check_current(c, user, password, ip):
    """로그인한 사람의 현재 비밀번호 확인(비밀번호 변경). 자리를 비운 화면에서 맞혀 보지 못하게 로그인과 같은 잠금을 쓴다. 반환: 오류 문구 또는 None."""
    key = f"cur:{user['id']}"
    with _checking:      # 이 요청은 여러 스레드에서 온다. 한꺼번에 보내 횟수를 세기 전에 통과하지 못하게 한 건씩 본다
        if locked(key):
            return LOCKED
        try:
            ph.verify(user["pw_hash"], password)
        except (Argon2Error, InvalidHashError):
            _fail(key)
            audit(c, user["username"], "password.fail", ip=ip)
            return "현재 비밀번호가 올바르지 않습니다."
        _fails.pop(key, None)
    return None


_once = {}         # {(사용자, 경로 …): 마지막으로 기록한 시각}


def audit_once(c, actor, action, target, detail, ip, seconds=60, key=None):
    """같은 거부를 되풀이하면 1분에 한 번만 적는다(감사 기록은 지울 수 없다). key: 번호만 바꾼 주소처럼 같은 것으로 볼 이름."""
    now, key = time.time(), (actor, action, str(key or target))
    if now - _once.get(key, 0) < seconds:
        return
    if len(_once) > 5000:
        _once.clear()
    _once[key] = now
    audit(c, actor, action, target, detail, ip)


def login(c, username, password, ip):
    """성공 시 (token, None), 실패 시 (None, 사유)."""
    keys = (f"u:{username}", f"ip:{ip}")
    # 계정 잠금은 처음 보는 주소에만 건다: 아이디만 아는 사람이 계속 틀려서 관리자가 못 들어오게 만들 수 없어야 한다. 주소 잠금은 늘 적용한다
    if locked(keys[1]) or locked(keys[0]) and not _familiar(c, username, ip):
        if not locked(keys[1]):
            _fail(keys[1])
        _audit_locked(c, username, ip)
        return None, LOCKED
    u = c.execute("SELECT * FROM users WHERE username=? AND disabled=0", (username,)).fetchone()
    ok = False
    try:
        # 없는 계정도 같은 비용으로 검증(계정 존재 여부 노출 방지)
        ok = ph.verify(u["pw_hash"] if u else _DUMMY, password) and bool(u)
    except (Argon2Error, InvalidHashError):
        ok = False
    if not ok:
        for k in keys:
            _fail(k)
        mine = _by_ip.setdefault(ip, {})
        mine[username] = mine.get(username, 0) + 1
        audit(c, username or "?", "login.fail", ip=ip)
        return None, "아이디 또는 비밀번호가 올바르지 않습니다."
    _forgive(username, ip)
    token = secrets.token_urlsafe(32)
    c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
              (hashlib.sha256(token.encode()).hexdigest(), u["id"], secrets.token_urlsafe(24), now_ms(),
               now_ms() + SESSION_HOURS * 3600_000, ip))
    c.execute("DELETE FROM sessions WHERE expires<?", (now_ms(),))
    audit(c, username, "login.ok", ip=ip)
    return token, None


_DUMMY = ph.hash("not-a-real-password")


def session_user(c, token):
    if not token:
        return None
    return c.execute(
        "SELECT u.*, s.csrf, s.token_hash FROM sessions s JOIN users u ON u.id=s.user_id"
        " WHERE s.token_hash=? AND s.expires>? AND u.disabled=0",
        (hashlib.sha256(token.encode()).hexdigest(), now_ms())).fetchone()


def logout(c, token):
    c.execute("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256((token or "").encode()).hexdigest(),))


def audit(c, actor, action, target=None, detail=None, ip=None, actor_type="human"):
    c.execute("INSERT INTO audit(ts,actor,actor_type,action,target,detail,ip) VALUES (?,?,?,?,?,?,?)",
              (now_ms(), actor, actor_type, action, None if target is None else str(target),
               json.dumps(detail, ensure_ascii=False) if detail is not None else None, ip))


def setting(c, key, default=None):
    r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return json.loads(r[0]) if r else default


def set_setting(c, key, value):
    c.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, json.dumps(value, ensure_ascii=False)))


if __name__ == "__main__":      # soc-ctl passwd <아이디>: 새 비밀번호는 표준 입력으로만 받는다(명령 인자·환경에 남지 않게)
    import sys
    from . import config, db
    try:
        reset_password(db.open_soc(config.load()["soc_db"]), sys.argv[2], sys.stdin.readline().rstrip("\n"))
    except ValueError as e:
        sys.exit(str(e))
    print(f"{sys.argv[2]}: 비밀번호를 바꿨습니다. 열려 있던 세션은 모두 종료됐습니다.")
