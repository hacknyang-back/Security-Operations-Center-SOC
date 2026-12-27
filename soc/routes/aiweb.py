"""AI: 분석 센터, Provider 설정·연결 테스트, 분석 평가(사람 vs AI)."""
import json

from fastapi import APIRouter, Depends, HTTPException

from .. import ai, auth, config
from ..db import now_ms
from ..masking import mask
from ..webcore import Ctx, cfg, need, render
from .siem import go

router = APIRouter()


@router.get("/ai")
def ai_center(ctx: Ctx = Depends(need())):
    rows = ctx.db.execute("SELECT a.*, i.title, (SELECT verdict FROM ai_evaluations e WHERE e.analysis_id=a.id ORDER BY e.id DESC LIMIT 1) ev"
                          " FROM ai_analyses a LEFT JOIN incidents i ON i.id=a.incident_id ORDER BY a.id DESC LIMIT 100").fetchall()
    return render(ctx, "ai.html", s=ai.settings(ctx.db), providers=ai.PROVIDERS,
                  rows=[dict(r, res=json.loads(r["result"]) if r["result"] else None, bad=json.loads(r["invalid_refs"] or "[]")) for r in rows])


@router.post("/incidents/{iid}/analyze")
def analyze(iid: int, ctx: Ctx = Depends(need("triage"))):
    try:
        ai.request(ctx.db, iid, ctx.name)
    except ai.AIError as e:
        raise HTTPException(400, str(e))
    return go(f"/incidents/{iid}?tab=ai", "AI 분석을 요청했습니다. 끝나면 이 화면에 결과가 나타납니다.")


@router.get("/api/analyses/{aid}")
def api_analysis(aid: int, ctx: Ctx = Depends(need())):
    r = ctx.db.execute("SELECT id, status, error FROM ai_analyses WHERE id=?", (aid,)).fetchone()
    if not r:
        raise HTTPException(404, "분석이 없습니다")
    return {**dict(r), "error": mask(r["error"] or "")[0] or None}


@router.post("/ai/analyses/{aid}/evaluate")
def evaluate(aid: int, ctx: Ctx = Depends(need("triage"))):
    a = ctx.db.execute("SELECT * FROM ai_analyses WHERE id=?", (aid,)).fetchone()
    if not a or ctx.f("verdict") not in ("adopt", "modify", "reject"):
        raise HTTPException(400, "분석과 평가(채택/수정/거부)가 필요합니다")
    fit = ctx.f("evidence_fit")
    ctx.db.execute("INSERT INTO ai_evaluations(analysis_id,analyst,verdict,human_classification,evidence_fit,notes,ts)"
                   " VALUES (?,?,?,?,?,?,?)", (aid, ctx.name, ctx.f("verdict"), ctx.f("human_classification") or None,
                                               int(fit) if fit.isdigit() else None, ctx.f("notes")[:2000], now_ms()))
    ctx.audit("ai.evaluate", f"analysis:{aid}", {"verdict": ctx.f("verdict")})
    return go(f"/incidents/{a['incident_id']}?tab=ai", "평가를 기록했습니다")


@router.get("/ai/provider")
def provider(ctx: Ctx = Depends(need())):
    c = ctx.db
    usage = c.execute("SELECT provider, model, count(*) n, sum(status='done') ok, sum(status='failed') failed,"
                      " sum(tokens_in) tin, sum(tokens_out) tout, avg(duration_ms) avg_ms, max(created) last"
                      " FROM ai_analyses GROUP BY provider, model").fetchall()
    errors = c.execute("SELECT id, created, provider, error FROM ai_analyses WHERE status='failed' ORDER BY id DESC LIMIT 10").fetchall()
    return render(ctx, "ai_provider.html", s=ai.settings(c), providers=ai.PROVIDERS, usage=usage, errors=errors,
                  has_secret={k: bool(config.secret(p["secret"])) for k, p in ai.PROVIDERS.items()},
                  last_test=auth.setting(c, "ai_last_test"))


@router.post("/ai/provider")
def provider_save(ctx: Ctx = Depends(need("admin"))):
    p = ctx.f("provider")
    if p != "none" and p not in ai.PROVIDERS:
        raise HTTPException(400, "알 수 없는 Provider")
    try:
        s = {"provider": p, "model": ctx.f("model")[:80], "base_url": ctx.f("base_url")[:200],
             "timeout_seconds": max(10, min(int(ctx.f("timeout_seconds") or 120), 600)),
             "max_events": max(1, min(int(ctx.f("max_events") or 50), 200)),
             "monitoring": bool(ctx.f("monitoring")), "monitoring_min_level": max(1, min(int(ctx.f("monitoring_min_level") or 10), 15))}
    except ValueError:
        raise HTTPException(400, "숫자 항목을 확인하세요")
    if p == "openai_compat" or any(x in s["base_url"] for x in "@?#"):   # 쓰지 않는 주소라도 비밀번호가 든 채로 저장하지 않는다
        err = ai.base_url_error(s["base_url"], cfg["ai"].get("allowed_hosts"), bool(config.secret("HNSOC_OPENAI_API_KEY")))
        if err:
            return go("/ai/provider", err)
    auth.set_setting(ctx.db, "ai", s)
    ctx.audit("settings.ai", None, s)
    return go("/ai/provider", "AI 설정을 저장했습니다")


@router.post("/ai/provider/test")
def provider_test(ctx: Ctx = Depends(need("admin"))):
    ok, msg = ai.test_connection(ctx.db)
    auth.set_setting(ctx.db, "ai_last_test", {"ok": ok, "msg": msg, "ts": now_ms()})
    ctx.audit("ai.test", None, {"ok": ok, "msg": msg[:200]})
    return go("/ai/provider", ("연결 성공: " if ok else "연결 실패: ") + msg)


@router.get("/ai/evaluation")
def evaluation(ctx: Ctx = Depends(need())):
    c = ctx.db
    rows = c.execute(
        "SELECT e.*, a.incident_id, a.model, a.result, a.invalid_refs, i.classification final_cls, i.title FROM ai_evaluations e"
        " JOIN ai_analyses a ON a.id=e.analysis_id LEFT JOIN incidents i ON i.id=a.incident_id ORDER BY e.id DESC LIMIT 200").fetchall()
    out, agree, comparable = [], 0, 0
    for r in rows:
        res = json.loads(r["result"]) if r["result"] else {}
        human = r["human_classification"] or r["final_cls"]
        same = None
        if human and res.get("verdict") and res["verdict"] != "needs_more_info":
            same = human == res["verdict"]
            comparable += 1
            agree += same
        out.append(dict(r, ai_verdict=res.get("verdict"), human=human, same=same, bad=len(json.loads(r["invalid_refs"] or "[]"))))
    summary = {r["verdict"]: r["n"] for r in c.execute("SELECT verdict, count(*) n FROM ai_evaluations GROUP BY verdict")}
    return render(ctx, "ai_evaluation.html", rows=out, summary=summary, agree=agree, comparable=comparable)
