"""웹 공통: 스레드별 DB 연결, 세션·CSRF·권한 의존성, 템플릿 렌더링."""
import hashlib
import json
import re
import secrets
import threading
from datetime import datetime, timezone
from urllib.parse import urlencode, urlsplit
from zoneinfo import ZoneInfo

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context
from jinja2.filters import do_urlencode
from markupsafe import Markup

from . import auth, config, db, humanize, i18n, masking, store

cfg = config.load()
_local = threading.local()
templates = Jinja2Templates(directory=str(config.ROOT / "web" / "templates"))
templates.env.autoescape = True  # 확장자와 무관하게(.j2 보고서 포함) 항상 이스케이프
COOKIE = "hnsoc_session"
state = {"wazuh": None, "executor": None}  # 백그라운드 구성요소(web.py에서 채움)

# 좌측 메뉴: (경로, 이름, 권한). 화면이 아직 없는 기능(FEATURE_INVENTORY의 PLANNED)도 숨기지 않고 '준비 중'으로 보여 준다.
NAV = [
    ("관제", [("/", "보안 개요", "read"), ("/live", "실시간 이벤트", "read"), ("/agents", "자산·에이전트", "read"),
            ("/metrics", "SOC 지표", "read"), ("/health", "엔진 상태", "read")]),
    ("탐지·검색", [("/explorer", "로그 탐색", "read"), ("/sources", "데이터 소스", "read"), ("/rules", "탐지 규칙", "read"),
               ("/correlation", "상관분석", "read"), ("/hunting", "위협 헌팅", "read"),
               ("/suppressions", "경보 튜닝·억제", "read"), ("/mitre", "MITRE ATT&CK", "read"),
               ("/sigma", "Sigma 규칙 변환", "read")]),
    ("조사", [("/alerts", "경보 센터", "read"), ("/incidents", "사건 센터", "read"), ("/cve", "취약점 (CVE)", "read"), ("/entities", "엔터티 관계", "read"),
            ("/watchlist", "워치리스트", "read"), ("/intel", "위협 인텔 피드", "triage"),
            ("/feed-sync", "외부 피드 자동 갱신", "admin")]),
    ("AI 분석", [("/ai", "AI 분석 센터", "read"), ("/ai/provider", "AI Provider", "read"),
              ("/ai/evaluation", "분석 평가", "read")]),
    ("대응", [("/playbooks", "플레이북", "read"), ("/runs", "대응 작업", "read"), ("/integrations", "제품 연동", "read"),
            ("/playbook-designer", "드래그 편집기", "triage")]),
    ("학습·시스템", [("/learn", "학습 센터", "read"), ("/lab", "실습 랩", "read"), ("/reports", "보고서", "read"),
                ("/trust", "검증 상태", "read"), ("/settings", "시스템 설정", "admin"), ("/audit", "감사 로그", "admin")]),
]
# 화면 디자인(HSF 1.3.0): 쿠키 값 → (틀, 스킨, 이름, 설명). 틀은 둘이고 dense는 classic 위에, arena는 ember 위에 얹는다.
# 첫 항목이 기본이다: 지금까지의 화면과 가장 가까운 classic. 예전 쿠키(classic, ember)는 뜻이 그대로다
LOOKS = {
    "classic": ("classic", None, "클래식", "이름이 보이는 메뉴로 작업하기"),
    "ember": ("ember", None, "Ember", "아이콘 레일로 넓게 보기"),
    "arena": ("ember", "arena", "아레나", "게임 화면처럼 전황으로 보기"),
    "dense": ("classic", "dense", "한 화면", "스크롤을 줄여 한꺼번에 보기"),
}
ROUTES = set()  # 실제 등록된 GET 경로(web.py에서 채움) — 여기에 없는 메뉴는 링크 없이 '준비 중'으로 표시한다


def get_db():
    c = getattr(_local, "c", None)
    paths = cfg["soc_db"], cfg["events_db"]
    if c is None or getattr(_local, "paths", None) != paths:
        if c is not None:
            c.close()
            _local.c = None
        c = _local.c = db.open_soc(*paths)
        _local.paths = paths
        c.execute("PRAGMA cache_size=-8192")  # 웹 스레드당 8 MiB
    return c


class Redirect(Exception):
    def __init__(self, url):
        self.url = url


class Ctx:
    def __init__(self, request, user, form):
        self.request, self.user, self.form = request, user, form
        self.lang = request.cookies.get("lang", "ko")
        self._ = i18n.translator(self.lang)
        self.ip = request.client.host if request.client else None

    @property
    def db(self):
        return get_db()

    @property
    def name(self):
        return self.user["username"]

    def can(self, perm):
        return auth.can(self.user, perm)

    def audit(self, action, target=None, detail=None):
        auth.audit(self.db, self.name, action, target, detail, self.ip)

    def denied(self, target, detail, key=None):
        auth.audit_once(self.db, self.name, "denied", target, detail, self.ip, key=key)

    def f(self, key, default=""):
        v = self.form.get(key, default)
        if isinstance(v, (list, dict)):      # JSON으로 보낸 이상한 모양
            raise HTTPException(400, f"{key}: 글자 하나가 필요합니다")
        return v.strip() if isinstance(v, str) else v

    def back(self, default="/"):
        """저장 뒤 돌아갈 주소: Referer가 이 콘솔의 화면일 때만 그 경로로, 아니면 default(바깥 주소로 보내지 않는다)."""
        u = urlsplit(self.request.headers.get("referer") or "")
        if u.scheme != "https" or u.netloc != self.request.headers.get("host") or not u.path.startswith("/") or u.path.startswith("//") or "\\" in u.path or "%5c" in u.path.lower():  # 브라우저는 \\를 /로 읽는다
            return default
        return u.path + ("?" + u.query if u.query else "")

    def qint(self, key, default, lo, hi):
        """주소의 숫자 값. 숫자가 아니면 기본값, 범위 밖이면 가장 가까운 끝."""
        try:
            return max(lo, min(int(self.request.query_params.get(key, default)), hi))
        except ValueError:
            return default


def need(perm="read"):
    """세션 + (POST면) CSRF + 서버 측 권한 검사. 모든 라우트가 이 의존성을 거친다."""
    async def dep(request: Request):
        c = get_db()
        user = auth.session_user(c, request.cookies.get(COOKIE))
        api = request.url.path.startswith("/api/")
        if not user:
            if api:
                raise HTTPException(401, "login required")
            raise Redirect("/login")
        form = {}
        if request.method != "GET":
            ctype = request.headers.get("content-type", "")
            if ctype.startswith("application/json"):
                try:
                    form = await request.json()
                except (ValueError, RecursionError):
                    raise HTTPException(400, "JSON 형식이 올바르지 않습니다")
                if not isinstance(form, dict):
                    raise HTTPException(400, "JSON 객체가 필요합니다")
                token = request.headers.get("x-csrf-token", "")
            else:
                if re.search(r"(?i)charset\s*=(?!\s*\"?utf-?8\"?\s*(?:;|$))", ctype):      # 글자표를 상대가 고르게 두면 punycode처럼 길이의 제곱으로 느린 것을 고른다
                    raise HTTPException(400, "utf-8만 받습니다")
                form = dict(await request.form())
                token = form.pop("_csrf", "") or request.headers.get("x-csrf-token", "")
            if not secrets.compare_digest(str(token).encode("utf-8", "replace"), user["csrf"].encode()):
                raise HTTPException(403, "CSRF token mismatch")
        ctx = Ctx(request, user, form)
        if user["must_change"] and request.url.path not in ("/account/password", "/logout"):
            raise Redirect("/account/password")
        if not auth.can(user, perm):
            ctx.denied(request.url.path, {"need": perm, "method": request.method}, key=getattr(request.scope.get("route"), "path", None))
            raise HTTPException(403, f"권한이 없습니다 ({perm})")
        return ctx
    return dep


# ---- 템플릿 도우미 --------------------------------------------------------
def tz():
    return ZoneInfo(cfg["timezone"])


def fmt_ts(ms, fmt="%Y-%m-%d %H:%M:%S"):
    if not ms:
        return "-"
    return datetime.fromtimestamp(ms / 1000, timezone.utc).astimezone(tz()).strftime(fmt)


def fmt_iso(s):
    """Wazuh API의 ISO 시각(UTC) → 설정한 시간대. Manager 자신의 keepalive는 9999년 표식이라 '-'로 둔다."""
    try:
        return "-" if not s or s.startswith("9999") else fmt_ts(int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp() * 1000))
    except (ValueError, AttributeError):
        return str(s)


def ago(ms):
    if not ms:
        return "-"
    s = max(0, int(datetime.now(timezone.utc).timestamp() - ms / 1000))
    for n, unit in ((86400, "일"), (3600, "시간"), (60, "분")):
        if s >= n:
            return f"{s // n}{unit} 전"
    return f"{s}초 전"


def dur(ms):
    if ms is None:
        return "-"
    s = int(ms / 1000)
    return f"{s // 3600}시간 {s % 3600 // 60}분" if s >= 3600 else f"{s // 60}분 {s % 60}초" if s >= 60 else f"{s}초"


def sev_of_level(level):
    """Wazuh rule.level(0~15) → 심각도."""
    if level is None:
        return "none"
    return "critical" if level >= 15 else "high" if level >= 12 else "medium" if level >= 7 else "low"


def _hides(jctx):
    """이 화면을 보는 사람이 가린 사본만 보는가. 누가 보는지 모르면(보고서 파일) 가린다."""
    can = jctx.get("can")
    return not (can and can("triage"))


@pass_context
def _show(jctx, v):
    """템플릿이 내보내는 모든 값이 지나는 곳(finalize). 칸마다 |masked를 붙이는 방식은 붙이지 않은 칸 하나로 샜다(위험 점수의 까닭, 메모, IOC, 억제 사유)."""
    return masking.mask(v)[0] if isinstance(v, str) and not isinstance(v, Markup) and _hides(jctx) else v


@pass_context
def _urlencode(jctx, v):
    """주소에 넣는 값. 주소로 바꾼 뒤에는 '@'나 '='가 없어 가릴 수 없으므로 먼저 가린다."""
    return do_urlencode(masking.mask(v)[0] if isinstance(v, str) and _hides(jctx) else v)


@pass_context
def qs(jctx, base=None, **over):
    hide = _hides(jctx)
    base, over = ({k: masking.mask(v)[0] if hide and isinstance(v, str) else v for k, v in (d or {}).items()} for d in (base, over))
    d = {k: v for k, v in base.items() if v not in (None, "") and k != "masked_only"}
    for k, v in over.items():
        if v in (None, ""):
            d.pop(k, None)
        else:
            d[k] = v
    return urlencode(d)


@pass_context
def _ago(jctx, ms):
    return jctx["_"](ago(ms))


@pass_context
def _dur(jctx, ms):
    return jctx["_"](dur(ms))


_MD = re.compile(r"([\\`*\[\]!|~])")


def md_text(v):
    """마크다운 보고서에 넣는 로그의 글자(마스킹 사본). 줄바꿈과 기호를 그대로 두면 로그 한 줄이 가짜 제목·표·링크·바깥 그림(열면 접속한다)을 보고서에 만들어 넣는다.
    HTML 기호는 템플릿의 자동 이스케이프가 맡는다."""
    s = _MD.sub(r"\\\1", " ".join(masking.mask(str("" if v is None else v))[0].split()))
    return re.sub(r"(?i)\bwww\.", "www\\.", s.replace("://", "\\://"))      # 맨 주소도 렌더러가 링크로 만든다


templates.env.finalize = _show
templates.env.filters.update(md=md_text, urlencode=_urlencode, masked=lambda s: masking.mask(s or '')[0], ts=fmt_ts, iso=fmt_iso, ago=_ago, dur=_dur, sev=sev_of_level,
                             fromjson=lambda s: json.loads(s) if s else None,
                             pretty=lambda o: json.dumps(o, ensure_ascii=False, indent=2),
                             size=lambda n: "-" if n is None else next(
                                 f"{n / 1024 ** i:.1f} {u}" for i, u in ((3, "GiB"), (2, "MiB"), (1, "KiB"), (0, "B"))
                                 if n >= 1024 ** i or i == 0))
STATIC = config.ROOT / "web" / "static"


def asset_version(root):
    """정적 파일 주소의 ?v= 값. 내용이 바뀌면 바뀌므로 업데이트 뒤 브라우저가 옛 CSS·JS를 새 화면에 섞어 쓰지 않는다."""
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.suffix in (".css", ".js", ".svg", ".png"):
            h.update(p.name.encode() + p.read_bytes())
    return h.hexdigest()[:10]


@pass_context
def event_ref(jctx, r):
    return store.public_uid(r, not _hides(jctx))


templates.env.globals.update(qs=qs, event_ref=event_ref, ranges=list(store.RANGES), asset=asset_version(STATIC))

# 상태·심각도 값의 화면 이름. 저장·필터·CSS 클래스는 원래 값을 그대로 쓴다.
NAMES = {"critical": "치명", "high": "높음", "medium": "중간", "low": "낮음", "new": "신규", "ack": "확인", "investigating": "조사 중",
         "contained": "차단됨", "closed": "종료됨", "false_positive": "오탐", "waiting_approval": "승인 대기", "running": "실행 중",
         "verifying": "검증 중", "succeeded": "성공", "failed": "실패", "interrupted": "중단됨", "cancelled": "취소", "skipped": "건너뜀",
         "rolled_back": "되돌림", "active": "연결됨", "disconnected": "끊김", "never_connected": "연결 이력 없음", "unknown": "확인 불가", "pending": "대기",
         "ok": "정상", "down": "중지"}
templates.env.globals.update(names=NAMES)


# 경보 문장은 한국어 틀이다. 영어 화면에서는 Wazuh 규칙 설명(원래 영어)을 보여 준다. 사건 문장은 사전의 {} 틀로 옮긴다.
@pass_context
def _say(jctx, row, group=False):
    return masking.mask(jctx["_"](row["rule_desc"]) if jctx.get("lang") == "en" and row["rule_desc"] else humanize.say(row, group))[0]


@pass_context
def _isay(jctx, inc):
    return masking.mask(jctx["_"](humanize.incident_say(inc)))[0]


def _target(v):
    """대응 대상(JSON 문자열이나 dict)을 'agent_id=001 · src_ip=…'로 보여 준다. 형식이 다르면 저장된 그대로."""
    try:
        d = json.loads(v) if isinstance(v, str) else v
        return " · ".join(f"{k}={x}" for k, x in d.items()) or "-"
    except (ValueError, AttributeError, TypeError):
        return v or "-"


templates.env.filters.update(say=_say, isay=_isay, target=_target)


def _nice(n):
    """차트 눈금의 최댓값: n 이상인 1·2·4·6·8·10 × 10^k (37 → 40, 1234 → 2000, 100 → 100). 절반 눈금도 깔끔한 수가 된다."""
    n = max(n, 2)
    k = 10 ** (len(str(int(n))) - 1)
    return next(c * k for c in (1, 2, 4, 6, 8, 10) if c * k >= n)


templates.env.filters.update(nice=_nice, comma=lambda n: f"{n:,}" if isinstance(n, (int, float)) else n)


LAG_LIMIT, QUIET_MS, CORR_LATE_MS = 1_000_000, 3600_000, 60_000      # 반입 밀림(바이트), 새 로그 없음(소스별 기준과 같은 1시간), 경보를 보지 못한 시간


def topbar_health(c, rows=None):
    """모든 화면이 쓰는 상태. trouble은 지금 '아무것도 없음'을 '공격 없음'으로 읽으면 안 되는 까닭들이다: 비어 있는 화면마다 함께 보인다."""
    if rows is None:
        rows = store.ingest_status(c)
    now, trouble = db.now_ms(), []
    ingest = "down"
    if rows:
        stale = any(not 0 <= now - (r["updated"] or 0) < 15_000 for r in rows)
        lag = sum(r["lag_bytes"] or 0 for r in rows)
        ingest = "down" if stale else "warn" if lag > LAG_LIMIT or any(r["state"] != "ok" for r in rows) else "ok"
        if lag > LAG_LIMIT and not stale:
            trouble.append("lag")
        if now - max(r["last_ingest_at"] or 0 for r in rows) > QUIET_MS:
            trouble.append("quiet")
            ingest = "warn" if ingest == "ok" else ingest
    gaps = unread = 0
    if rows:
        gaps, unread = store.ingest_gaps(c, now - 86400_000)
        if gaps:
            trouble.append("gaps")
            ingest = "warn" if ingest == "ok" else ingest
    cursor = auth.setting(c, "corr_cursor")
    waiting = store.waiting_for_correlation(c, cursor) if cursor is not None and rows else None
    detect = "down" if waiting and now - waiting > CORR_LATE_MS else "ok"
    w = state["wazuh"]
    manager = w.status if w else "down"
    trouble += [k for k, v in (("ingest", ingest), ("manager", manager), ("detect", detect)) if v != "ok"]
    return {"ingest": ingest, "manager": manager, "detect": detect, "trouble": trouble, "gaps": gaps, "unread": unread,
            "ai": auth.setting(c, "ai", cfg["ai"]).get("provider", "none")}


def look_of(request):
    """쿠키가 고른 디자인과 밝기. 모르는 값(손댄 쿠키, 앞으로의 판에서 온 값)은 기본으로 연다."""
    name = request.cookies.get("design")
    name = name if name in LOOKS else next(iter(LOOKS))
    return {"look": {"name": name, "layout": LOOKS[name][0], "skin": LOOKS[name][1]},
            "theme": "dark" if request.cookies.get("theme") == "dark" else "light"}


def render(ctx, name, status_code=200, **kw):
    c = ctx.db
    health = kw.get("health") or topbar_health(c)
    # 메뉴 옆 상태 라벨: 화면은 열리지만 그 뒤의 기능이 지금 동작하지 않는 것을 사실대로 적는다
    tags = {}
    if health["ai"] == "none":
        tags.update({p: "미연결" for p in ("/ai", "/ai/provider", "/ai/evaluation")})
    if not c.execute("SELECT 1 FROM connectors WHERE status!='NOT CONNECTED' LIMIT 1").fetchone():
        tags["/integrations"] = "외부 미연결"
    nav = [(g, [(p, l, tags.get(p) if p in ROUTES else "준비 중") for p, l, perm in items if ctx.can(perm)]) for g, items in NAV]
    path = ctx.request.url.path
    active = max((p for _, items in nav for p, _, _ in items if path == p or (p != "/" and path.startswith(p + "/"))),
                 key=len, default=path)
    base = dict(ctx=ctx, user=ctx.user, _=ctx._, lang=ctx.lang, csrf=ctx.user["csrf"], can=ctx.can,
                nav=[(g, i) for g, i in nav if i], active=active, health=health, routes=ROUTES,
                **look_of(ctx.request), looks=[(k, v[2], v[3]) for k, v in LOOKS.items()],
                folded=ctx.request.cookies.get("nav") == "folded", flash=ctx.request.query_params.get("m"),
                version=config.VERSION, tzname=cfg["timezone"], now=db.now_ms(),
                csrf_field=Markup(f'<input type="hidden" name="_csrf" value="{ctx.user["csrf"]}">'),
                js_i18n=i18n.js_dict(ctx.lang))
    base.update(kw)
    return templates.TemplateResponse(ctx.request, name, base, status_code=status_code)
