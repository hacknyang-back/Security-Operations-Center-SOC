"""hnsoc-web: 웹 콘솔 + API + 백그라운드(상관분석·SOAR·Wazuh API 폴링). 단일 워커."""
import asyncio
import importlib
import logging
import math
import os
import pkgutil
import secrets
import threading
import time

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import auth, config, db, i18n, routes, slowguard
from .webcore import COOKIE, LOOKS, ROUTES, Ctx, Redirect, cfg, get_db, look_of, need, render, state, templates

log = logging.getLogger("hnsoc.web")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, title="HackNyang SOC Sentinel")
app.mount("/static", StaticFiles(directory=str(config.ROOT / "web" / "static")), name="static")


MAX_BODY = 2 << 20  # 가장 큰 정상 요청은 워치리스트 CSV 파일(1 MB에서 자른다)이다


@app.middleware("http")
async def body_limit(request: Request, call_next):
    """본문을 읽기 전에 크기로 거른다(STEP 05 실데이터: 로그인 전에도 32 MiB 첨부를 끝까지 읽었다).
    길이를 밝히지 않은(chunked) 본문은 얼마나 올지 알 수 없어 받지 않는다. 밝힌 길이를 넘는 본문은 서버(h11)가 끊는다."""
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        n = request.headers.get("content-length")
        if n is None:
            return PlainTextResponse("Length Required", 411)
        if not (n.isascii() and n.isdigit()) or int(n) > MAX_BODY:
            return PlainTextResponse("Payload Too Large", 413)
    return await call_next(request)


EVEN_STEP = .25


@app.middleware("http")
async def even_time(request: Request, call_next):
    """가린 사본만 보는 역할의 전문 검색은 답하는 시간을 0.25초 칸으로 맞춘다. 검색 색인은 원문으로 만들어서, 가려진 단어를 맞혔을 때와 틀렸을 때의
    시간이 아주 조금 다르다. 되풀이해 재면 드러나므로 드문 단어의 검색이 모두 같은 칸에 들게 한다. 기다리는 동안 작업 스레드를 쓰지 않는다."""
    t0 = time.monotonic()
    resp = await call_next(request)
    if getattr(request.state, "even_time", False):
        spent = time.monotonic() - t0
        await asyncio.sleep(math.ceil(spent / EVEN_STEP) * EVEN_STEP - spent)
    return resp


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; object-src 'none'; "
                                               "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    if not request.url.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.exception_handler(Redirect)
async def on_redirect(request, exc):
    return RedirectResponse(exc.url, 303)


def login_form(request, error=None, status=200):
    lang = "en" if request.cookies.get("lang") == "en" else "ko"
    return templates.TemplateResponse(request, "login.html", {"error": error, "_": i18n.translator(lang), "lang": lang,
                                                              **look_of(request), "version": config.VERSION}, status_code=status)


@app.exception_handler(HTTPException)
async def on_http_error(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": exc.detail}, exc.status_code)
    user = auth.session_user(get_db(), request.cookies.get(COOKIE))
    if not user:
        return login_form(request, str(exc.detail), exc.status_code)
    return render(Ctx(request, user, {}), "error.html", exc.status_code, code=exc.status_code, detail=exc.detail)


@app.exception_handler(OverflowError)
async def on_overflow(request: Request, exc: OverflowError):
    # SQLite 정수(64비트)에 담지 못하는 수가 주소에 들어온 경우다(STEP 05 실데이터: 500이 났다)
    return await on_http_error(request, HTTPException(400, "숫자가 너무 큽니다"))


# ---- 로그인·계정 ----------------------------------------------------------
@app.get("/login")
def login_page(request: Request):
    return login_form(request)


@app.post("/login")
async def login_post(request: Request):
    # 로그인 폼은 세션이 없으므로 CSRF 토큰 대신 SameSite=Strict + Origin 검사로 보호한다
    origin = request.headers.get("origin")
    if origin and origin.split("//", 1)[-1] != request.headers.get("host"):
        raise HTTPException(403, "cross-origin login rejected")
    # 아직 누군지 모르는 상대다. 글자표를 고를 수 있는 multipart와 큰 본문은 해석하지 않는다: 1 MB 하나가 콘솔 전체를 1분 가까이 세웠다
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
        raise HTTPException(415, "form only")
    if len(await request.body()) > 8192:
        raise HTTPException(413, "too large")
    form = await request.form()
    ip = request.client.host if request.client else "?"
    token, err = auth.login(get_db(), str(form.get("username", ""))[:64], str(form.get("password", ""))[:auth.MAX_PASSWORD + 1], ip)
    if err:
        return login_form(request, err, 401)
    resp = RedirectResponse("/", 303)
    resp.set_cookie(COOKIE, token, httponly=True, secure=True, samesite="strict", max_age=auth.SESSION_HOURS * 3600)
    return resp


@app.post("/logout")
def logout(ctx: Ctx = Depends(need())):
    auth.logout(ctx.db, ctx.request.cookies.get(COOKIE))
    ctx.audit("logout")
    resp = RedirectResponse("/login", 303)
    resp.delete_cookie(COOKIE)
    return resp


@app.get("/account/password")
def password_page(ctx: Ctx = Depends(need())):
    return render(ctx, "password.html", error=None)


@app.post("/account/password")
def password_post(ctx: Ctx = Depends(need())):
    # ctx.f는 앞뒤 공백을 지운다. 로그인은 지우지 않으므로 그대로 쓰면 공백이 붙은 새 비밀번호로는 다시 들어올 수 없다
    cur, new, again = (str(ctx.form.get(k, "")) for k in ("current", "new", "again"))
    err = auth.check_current(ctx.db, ctx.user, cur[:auth.MAX_PASSWORD + 1], ctx.ip)
    err = err or ("새 비밀번호가 서로 다릅니다." if new != again else None) or auth.check_password_policy(new) \
        or ("현재 비밀번호와 다른 비밀번호를 사용하세요." if new == cur else None)
    if err:
        return render(ctx, "password.html", 400, error=err)
    auth.set_password(ctx.db, ctx.user["id"], new)
    ctx.audit("password.change")
    forget_initial_admin(ctx.db)
    resp = RedirectResponse("/login", 303)
    resp.delete_cookie(COOKIE)
    return resp


@app.post("/prefs")
def prefs(ctx: Ctx = Depends(need())):
    resp = RedirectResponse(ctx.back("/"), 303)
    if ctx.f("lang") in ("ko", "en"):
        resp.set_cookie("lang", ctx.f("lang"), max_age=31536000, samesite="strict", secure=True)
    if ctx.f("design") in LOOKS:
        resp.set_cookie("design", ctx.f("design"), max_age=31536000, samesite="strict", secure=True)
    if ctx.f("theme") in ("light", "dark"):
        resp.set_cookie("theme", ctx.f("theme"), max_age=31536000, samesite="strict", secure=True)
    return resp


# ---- 라우트 모듈 등록 ------------------------------------------------------
for m in pkgutil.iter_modules(routes.__path__):
    mod = importlib.import_module(f"{routes.__name__}.{m.name}")
    app.include_router(mod.router)
    ROUTES.update(r.path for r in mod.router.routes if "GET" in getattr(r, "methods", ()))


def bootstrap_admin(c):
    """계정이 하나도 없으면 초기 관리자 생성. 비밀번호는 서비스 계정만 읽는 파일(0600)에 기록하고 최초 로그인 시 변경을 강제한다."""
    if c.execute("SELECT count(*) FROM users").fetchone()[0]:
        return
    pw = secrets.token_urlsafe(12) + "!1"
    auth.create_user(c, "admin", pw, "admin", responder=1, must_change=1)
    path = os.environ.get("HNSOC_INITIAL_ADMIN_FILE", os.path.join(cfg["data_dir"], "initial-admin-password"))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"admin {pw}\n")
    auth.audit(c, "system", "bootstrap.admin", "admin", actor_type="system")
    log.warning("initial admin created; password written to %s", path)


def forget_initial_admin(c):
    """초기 관리자가 비밀번호를 바꿨으면 초기 비밀번호 파일을 지운다(값은 이미 무효지만 남길 이유가 없다)."""
    r = c.execute("SELECT must_change FROM users WHERE username='admin'").fetchone()
    if r and not r[0]:
        try:
            os.unlink(os.environ.get("HNSOC_INITIAL_ADMIN_FILE", os.path.join(cfg["data_dir"], "initial-admin-password")))
        except FileNotFoundError:
            pass
        except OSError as e:  # 지우지 못해도 서비스는 뜬다(값은 이미 무효)
            log.warning("initial admin password file not removed: %s", e)


@app.on_event("startup")
def startup():
    import anyio.to_thread
    anyio.to_thread.current_default_thread_limiter().total_tokens = 8  # 스레드·연결·메모리 상한
    os.makedirs(cfg["data_dir"], exist_ok=True)
    if not os.path.exists(cfg["events_db"]):
        db.init_events(cfg["events_db"], cfg["ingest"]["fts_tokenizer"]).close()
    c = get_db()
    bootstrap_admin(c)
    forget_initial_admin(c)
    for name in ("wazuh", "correlate", "soar", "ai"):  # 있는 구성요소만 시작
        try:
            mod = importlib.import_module(f"soc.{name}")
        except ModuleNotFoundError:
            continue
        if hasattr(mod, "start"):
            mod.start(state)
    auth.audit(c, "system", "web.start", config.VERSION, actor_type="system")
    if cfg.get("product_inboxes"):
        from . import product_inbox
        state["product_worker"] = product_inbox.start(cfg)


@app.on_event("shutdown")
def stop_product_inbox():
    running = state.pop("product_worker", None)
    if running:
        stop, thread = running
        stop.set()
        thread.join(timeout=5)


def main():
    import uvicorn
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # 15초마다의 API 폴링이 요청마다 한 줄씩 남기지 않게
    w = cfg["web"]
    if not (w["tls_cert"] and w["tls_key"]):
        raise SystemExit("web.tls_cert / web.tls_key가 설정되지 않았습니다. 세션 쿠키는 HTTPS에서만 전송되므로 "
                         "평문 HTTP로는 시작하지 않습니다 (scripts/gen-tls.sh).")
    slowguard.raise_open_files()
    server = uvicorn.Server(uvicorn.Config(app, host=w["host"], port=w["port"], ssl_certfile=w["tls_cert"] or None,
                                           ssl_keyfile=w["tls_key"] or None, workers=1, access_log=False, server_header=False,
                                           proxy_headers=False,
                                           http="soc.slowguard:GuardedProtocol", loop="soc.slowguard:GuardedLoop",
                                           timeout_graceful_shutdown=5))  # 열어 둔 브라우저 연결을 끝없이 기다리면 재시작이 늦어진다(실측: 유휴 연결 하나로 30초 넘게 안 꺼짐)
    sockets = slowguard.listen(w["host"], w["port"])
    log.info("https://%s:%s", w["host"], w["port"])
    try:
        server.run(sockets=sockets)
    except KeyboardInterrupt:
        pass
    if not server.started:
        raise SystemExit(3)      # systemd가 실패로 알게 한다(uvicorn.run과 같은 값)


if __name__ == "__main__":
    main()
