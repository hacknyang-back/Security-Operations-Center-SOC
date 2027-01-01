"""SIEM: 로그 탐색, 이벤트 상세 API."""
import contextlib
import json
import re
import time

from fastapi import APIRouter, Depends, HTTPException

from .. import store
from ..webcore import Ctx, need, render

router = APIRouter()
FILTER_KEYS = ("q", "kind", "range", "from", "to", "agent", "agent_name", "rule", "user", "ip", "level", "group",
               "decoder", "location", "test")


def filters(ctx):
    q = ctx.request.query_params
    f = {k: q[k].strip() for k in FILTER_KEYS if q.get(k, "").strip()}
    return f if ctx.can("triage") else masked_view(ctx, f)


def masked_view(ctx, f):
    """가린 사본만 보는 역할의 검색 조건. 검색어가 있으면 답하는 시간도 고르게 한다(web.even_time)."""
    if f.get("q"):
        ctx.request.state.even_time = True
    return {**f, "masked_only": "1"}


def spent_ms(ctx, t0):
    """조회에 걸린 시간. 시간을 고르게 맞춘 답(masked_view)에는 싣지 않는다: 맞춘 까닭이 없어진다."""
    return None if getattr(ctx.request.state, "even_time", False) else round((time.perf_counter() - t0) * 1000, 1)


@router.get("/explorer")
def explorer(ctx: Ctx = Depends(need())):
    f = filters(ctx)
    f.setdefault("range", "24h")
    err, rows, nxt, hist, tops, total, sampled = None, [], None, None, {}, None, False
    t0 = time.perf_counter()
    try:
        if cursor := ctx.request.query_params.get("cursor"):
            rows, nxt = store.search_page(ctx.db, f, 100, cursor)
        else:
            with store.matched(ctx.db, f) as g:
                rows, nxt = store.search(ctx.db, g, 100)
                hist = store.histogram(ctx.db, g)
                total = sum(b["alert"] + b["event"] for b in hist["buckets"])
                tops, sampled = store.facets(ctx.db, g, ("agent_name", "rule_id", "src_ip", "user"))
    except store.QueryError as e:
        err = str(e)
    return render(ctx, "explorer.html", f=f, rows=rows, nxt=nxt, hist=hist, tops=tops, total=total, err=err, sampled=sampled,
                  took=spent_ms(ctx, t0), window=store.time_window(f) if not err else None)


@router.get("/api/search")
def api_search(ctx: Ctx = Depends(need())):
    """JSON 검색 API (벤치·외부 도구용). 응답시간 took_ms 포함."""
    f = filters(ctx)
    t0 = time.perf_counter()
    try:
        rows, nxt = store.search_page(ctx.db, f, int(ctx.request.query_params.get("limit", 100)), ctx.request.query_params.get("cursor"))
    except (store.QueryError, ValueError) as e:
        raise HTTPException(400, str(e))
    return {"took_ms": spent_ms(ctx, t0), "next": nxt,
            "rows": [{**store.masked_columns(dict(r)), "uid": store.public_uid(r, ctx.can("triage"))} for r in rows]}  # 원본은 /api/events/{uid}?original=1


@router.get("/api/events/{uid}")
def api_event(uid: str, ctx: Ctx = Depends(need())):
    full = ctx.can("triage")
    if ctx.request.query_params.get("original") == "1" and not full:
        ctx.denied(uid, {"need": "triage", "what": "original"})
        raise HTTPException(403, "원본 보기는 분석가 이상만 가능합니다")
    # 가린 사본만 보는 사람에게는 있다 없다도 답이다: 원문의 해시가 든 uid로는 찾아 주지 않는다
    r = store.get(ctx.db, uid) if full else store.by_id(ctx.db, int(uid[2:])) if re.fullmatch(r"n:[0-9]{1,18}", uid) else None
    if full and (ref := re.fullmatch(r"m:([0-9]{1,18}):([0-9a-f]{64})", uid)):
        import hashlib
        r = store.by_id(ctx.db, int(ref[1]))
        if not r or hashlib.sha256(r["raw"].encode()).hexdigest() != ref[2]:
            raise HTTPException(404, "event changed")
        uid = r["uid"]
    if not r:
        raise HTTPException(404, "이벤트가 없습니다(보존 기간이 지나 삭제되었을 수 있음)")
    d = {**dict(r), "uid": store.public_uid(r, full)}
    original = ctx.request.query_params.get("original") == "1"
    if original:
        ctx.audit("event.view_original", uid)
        d["masked"] = 0
    else:
        d["raw"], n1 = mask_obj(loads(d["raw"]))
        d["message"], n2 = mask(d["message"])
        store.masked_columns(d)
        d["masked"] = n1 + n2
    if isinstance(d["raw"], str):
        d["raw"] = loads(d["raw"])
    d["mitre"] = json.loads(d["mitre"]) if d["mitre"] else None
    d["say"] = mask(humanize.observation(r,ctx.lang))[0]
    if r["kind"] == "alert":
        rel = store.related_event(ctx.db, r)
        d["related_event"] = store.public_uid(rel, full) if rel else None
    return d


# ---- 데이터 소스 -----------------------------------------------------------
from fastapi.responses import RedirectResponse  # noqa: E402

from .. import auth, correlate, humanize, incidents  # noqa: E402
from ..db import now_ms  # noqa: E402
from ..masking import mask, mask_obj  # noqa: E402
from ..normalize import loads  # noqa: E402
from ..wazuh import WazuhError  # noqa: E402
from ..webcore import cfg, state  # noqa: E402

DAY = 86400_000


def go(url, msg=None):
    from urllib.parse import quote
    return RedirectResponse(url + (("&" if "?" in url else "?") + "m=" + quote(msg) if msg else ""), 303)


@router.get("/sources")
def sources(ctx: Ctx = Depends(need())):
    w = state["wazuh"]
    agents = {a["id"]: a for a in (w.agents if w else [])}
    rows = store.sources(ctx.db)
    by_agent = {}
    for r in rows:
        by_agent.setdefault(r["agent_id"], []).append(r)
    # 조용한 노드와 수집 장애를 구분: 에이전트는 active인데 24시간 로그가 없으면 '조용함', 연결이 끊겼으면 '수집 장애'
    quiet = [a for i, a in agents.items() if i not in by_agent]
    connectors = ctx.db.execute("SELECT * FROM connectors ORDER BY name").fetchall()
    return render(ctx, "sources.html", by_agent=by_agent, agents=agents, quiet=quiet, connectors=connectors,
                  ingest=store.ingest_status(ctx.db))


# ---- 탐지 규칙 -------------------------------------------------------------
@router.get("/rules")
def rules(ctx: Ctx = Depends(need())):
    q = ctx.request.query_params
    w = state["wazuh"]
    hist = {r["rule_id"]: r for r in store.rule_history(ctx.db, now_ms() - 7 * DAY)}
    items, total, err, missing = [], 0, None, []
    view, offset = q.get("view", "fired"), ctx.qint("offset", 0, 0, 1_000_000)
    if view == "fired" and not q.get("search"):
        ids = ",".join(list(hist)[:100])
        params = {"rule_ids": ids, "limit": 100} if ids else None
    else:
        params = {"search": q.get("search") or None, "limit": 100, "offset": offset,
                  "relative_dirname": "etc/rules" if view == "custom" else None, "sort": "id"}
    if params and w:
        try:
            d = w.get("/rules", **params)
            items, total = d.get("affected_items", []), d.get("total_affected_items", 0)
        except WazuhError as e:
            d = e.partial or {}
            if d.get("affected_items"):
                # 탐지 이력에는 있지만 지금 Manager에 없는 규칙(지운 사용자 규칙 등)이 섞이면 Wazuh는 나머지만 준다. 받은 것을 보여 주고 없는 번호를 적는다.
                items, total = d["affected_items"], d.get("total_affected_items", 0)
                missing = [str(i) for f in d.get("failed_items", []) for i in f.get("id", [])]
            else:
                err = str(e)
    if view == "fired":
        items.sort(key=lambda r: -(hist.get(str(r["id"]), {"n": 0})["n"]))
    return render(ctx, "rules.html", items=items, total=total, err=err, hist=hist, view=view, search=q.get("search", ""),
                  offset=offset, test=None, missing=missing)


@router.post("/rules/logtest")
def rules_logtest(ctx: Ctx = Depends(need("triage"))):
    """wazuh-logtest: 샘플 로그가 어떤 디코더·규칙에 걸리는지 실제 엔진으로 확인한다(규칙을 바꾸지 않음)."""
    w = state["wazuh"]
    log_line = ctx.f("event")[:8000]
    try:
        d = w.request("PUT", "/logtest", json={"event": log_line, "log_format": ctx.f("log_format") or "syslog",
                                               "location": ctx.f("location") or "hnsoc-logtest"})
        test = {"ok": True, "output": d.get("output", d), "event": log_line}
    except (WazuhError, AttributeError) as e:
        test = {"ok": False, "error": str(e), "event": log_line}
    ctx.audit("rules.logtest", None, {"ok": test["ok"]})
    return render(ctx, "rules.html", items=[], total=0, err=None, hist={}, view="logtest", search="", offset=0, test=test)


# ---- 상관분석 --------------------------------------------------------------
@router.get("/correlation")
def correlation(ctx: Ctx = Depends(need())):
    c = ctx.db
    stats = {r["corr_rule"]: r for r in c.execute(
        "SELECT corr_rule, count(*) n, sum(status!='closed') open, max(created) last FROM incidents"
        " WHERE corr_rule IS NOT NULL GROUP BY corr_rule")}
    recent = c.execute("SELECT * FROM incidents WHERE source='correlation' ORDER BY id DESC LIMIT 30").fetchall()
    return render(ctx, "correlation.html", rules=correlate.RULES, stats=stats, recent=recent,
                  cursor=__import__("soc.auth", fromlist=["x"]).setting(c, "corr_cursor"), max_id=store.max_id(c))


# ---- 위협 헌팅(저장된 검색) ------------------------------------------------
@router.get("/hunting")
def hunting(ctx: Ctx = Depends(need())):
    rows = ctx.db.execute("SELECT * FROM saved_searches ORDER BY id DESC").fetchall()
    return render(ctx, "hunting.html", rows=[dict(r, q=json.loads(r["query"])) for r in rows])


@router.post("/hunting/save")
def hunting_save(ctx: Ctx = Depends(need("triage"))):
    q = {k: ctx.f(k) for k in FILTER_KEYS if ctx.f(k)}
    name = ctx.f("name")[:100]
    if not name or not q:
        raise HTTPException(400, "이름과 검색 조건이 필요합니다")
    ctx.db.execute("INSERT INTO saved_searches(name,query,owner,ts) VALUES (?,?,?,?)",
                   (name, json.dumps(q, ensure_ascii=False), ctx.name, now_ms()))
    ctx.audit("hunt.save", name, q)
    return go("/hunting", "검색을 저장했습니다")


@router.post("/hunting/{sid}/delete")
def hunting_delete(sid: int, ctx: Ctx = Depends(need("triage"))):
    if not ctx.db.execute("DELETE FROM saved_searches WHERE id=? AND (owner=? OR ?)", (sid, ctx.name, ctx.can("admin"))).rowcount:
        raise HTTPException(404, "검색이 없거나, 만든 사람이나 관리자가 아니라 지울 수 없습니다")   # 지우지 않은 것을 지웠다고 기록하지 않는다
    ctx.audit("hunt.delete", sid)
    return go("/hunting")


@router.post("/explorer/promote")
async def promote(ctx: Ctx = Depends(need("triage"))):
    """검색 결과(선택한 이벤트)를 새 사건으로 승격하거나 기존 사건에 증거로 추가한다."""
    form = await ctx.request.form()
    uids = [u for u in form.getlist("uid") if u][:200]
    if not uids:
        raise HTTPException(400, "이벤트를 하나 이상 선택하세요")
    iid = ctx.f("incident_id")
    if iid:
        # Keep the existing "no such case" response for names and zero.
        digits = (iid.lstrip("0") or "0") if isinstance(iid, str) and iid.isascii() and iid.isdigit() else "0"
        if len(digits) > 19 or int(digits) >= 1 << 63:
            raise HTTPException(400, "incident_id")
        iid = int(digits)
        if not ctx.db.execute("SELECT 1 FROM incidents WHERE id=?", (iid,)).fetchone():
            raise HTTPException(404, "사건이 없습니다")
    else:
        iid = incidents.create(ctx.db, ctx.f("title")[:200] or "헌팅에서 승격한 사건", "hunt", ctx.name)
        ctx.audit("incident.create", iid, {"source": "hunt"})
    added, missing = incidents.add_evidence(ctx.db, iid, uids, ctx.name)
    ctx.audit("evidence.add", iid, {"added": added, "missing": len(missing)})
    return go(f"/incidents/{iid}", f"증거 {added}건 연결" + (f", {len(missing)}건은 이미 삭제되어 연결하지 못함" if missing else ""))


# ---- 경보 튜닝·억제 --------------------------------------------------------
@router.get("/suppressions")
def suppressions(ctx: Ctx = Depends(need())):
    rows = ctx.db.execute("SELECT * FROM suppressions ORDER BY id DESC").fetchall()
    q = ctx.request.query_params
    return render(ctx, "suppressions.html", rows=rows, own_ok=auth.self_approval(ctx.db, ctx.name, admins=True), pre={k: q.get(k, "") for k in ("rule_id", "agent_id", "src_ip", "user")})


@contextlib.contextmanager
def _write(c):
    """누가 승인할 수 있는지 묻는 것과 쓰는 것을 한 트랜잭션으로 묶는다."""
    c.execute("BEGIN IMMEDIATE")
    try:
        yield
        c.execute("COMMIT")
    except BaseException:
        rollback(c)
        raise


@router.post("/suppressions")
def suppression_create(ctx: Ctx = Depends(need("triage"))):
    cond = {k: ctx.f(k) or None for k in ("rule_id", "agent_id", "src_ip", "user")}
    try:
        days = max(1, min(int(ctx.f("days") or 7), 90))
    except ValueError:
        raise HTTPException(400, "기간(일)은 숫자여야 합니다")
    if not any(cond.values()) or not ctx.f("reason") or not ctx.f("name"):
        raise HTTPException(400, "이름, 사유, 그리고 조건(규칙·자산·IP·사용자) 중 하나 이상이 필요합니다")
    # 만든 사람이 혼자뿐인 승인 권한자면 바로 적용하고, 아니면 다른 승인 권한자의 승인을 기다린다(그동안 억제되지 않음)
    with _write(ctx.db):
        own = auth.self_approval(ctx.db, ctx.name, admins=True) if ctx.can("approve") or ctx.can("admin") else None
        approver = ctx.name if own else None
        cur = ctx.db.execute(
            "INSERT INTO suppressions(name,rule_id,agent_id,src_ip,user,reason,created_by,approved_by,created,expires)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)", (ctx.f("name")[:100], cond["rule_id"], cond["agent_id"], cond["src_ip"], cond["user"],
                                             ctx.f("reason")[:500], ctx.name, approver, now_ms(), now_ms() + days * DAY))
    ctx.audit("suppression.create", cur.lastrowid, {**cond, "days": days, "approved": bool(approver), **({"self": own} if own else {})})
    return go("/suppressions", "억제 규칙을 만들었습니다" + ("" if approver else " — 승인 권한자의 승인 후 적용됩니다"))


@router.post("/suppressions/{sid}/{op}")
def suppression_op(sid: int, op: str, ctx: Ctx = Depends(need("triage"))):
    own = None
    if op == "approve":
        if not (ctx.can("approve") or ctx.can("admin")):
            ctx.denied(f"suppression:{sid}", {"need": "approve"})
            raise HTTPException(403, "승인 권한(responder)이 필요합니다")
        with _write(ctx.db):
            made = ctx.db.execute("SELECT created_by FROM suppressions WHERE id=?", (sid,)).fetchone()
            mine = bool(made and made["created_by"] == ctx.name)
            own = auth.self_approval(ctx.db, ctx.name, admins=True) if mine else None
            cur = None if mine and not own else ctx.db.execute("UPDATE suppressions SET approved_by=? WHERE id=? AND approved_by IS NULL", (ctx.name, sid))
        if cur is None:
            ctx.denied(f"suppression:{sid}", {"need": "another approver"})
            raise HTTPException(403, auth.SELF_APPROVAL)
    elif op == "disable":
        cur = ctx.db.execute("UPDATE suppressions SET enabled=0 WHERE id=? AND enabled=1", (sid,))
    else:
        raise HTTPException(404, "unknown operation")
    if not cur.rowcount:
        raise HTTPException(409, "규칙이 없거나 다른 사람이 먼저 처리했습니다")
    ctx.audit(f"suppression.{op}", sid, {"self": own} if own else None)
    return go("/suppressions")


# ---- MITRE ATT&CK ----------------------------------------------------------
@router.get("/mitre")
def mitre(ctx: Ctx = Depends(need())):
    days = ctx.qint("days", 7, 1, 3650)
    w = state["wazuh"]
    owner = w.technique_tactics() if w else {}
    return render(ctx, "mitre.html", tactics=store.mitre_counts(ctx.db, now_ms() - days * DAY, owner), days=days, owner=bool(owner))
