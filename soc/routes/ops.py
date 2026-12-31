"""관제: 대시보드, 실시간 모니터, 자산·에이전트, SOC 지표, 엔진 상태."""
import os
import shutil
import time

from fastapi import APIRouter, Depends, HTTPException

from .. import humanize, incidents, soar, store
from ..db import now_ms
from ..wazuh import WazuhError
from ..masking import mask
from .siem import masked_view
from ..webcore import Ctx, QUIET_MS, ago, cfg, fmt_iso, need, render, sev_of_level, state, topbar_health, tz

router = APIRouter()
DAY = 86400_000


def wz():
    return state["wazuh"]


@router.get("/")
def dashboard(ctx: Ctx = Depends(need())):
    c, now = ctx.db, now_ms()
    f = {"range": "24h"}
    hist = store.histogram(c, f)
    tot = {"alert": sum(b["alert"] for b in hist["buckets"]), "event": sum(b["event"] for b in hist["buckets"])}
    inc = c.execute("SELECT sum(status!='closed') open, sum(status='new') new, sum(severity IN ('high','critical') AND status!='closed') hot"
                    " FROM incidents WHERE is_test=0").fetchone()
    runs = {r["status"]: r["n"] for r in c.execute(  # 열린 사건 수와 같은 기준: 테스트 사건의 실행은 세지 않는다
        "SELECT status, count(*) n FROM playbook_runs WHERE created>=? AND ifnull(incident_id,0) NOT IN"
        " (SELECT id FROM incidents WHERE is_test=1) GROUP BY status", (now - 7 * DAY,))}
    w, top = wz(), store.alert_summary(c, now - DAY)
    agents = {}
    for a in (w.agents if w else []):
        if a["status"] != "unknown":  # Manager에 물어볼 수 없으면 '연결 없음'이 아니라 '모름'이다
            agents[a["status"]] = agents.get(a["status"], 0) + 1
    delay, ingest, sources = store.ingest_delay(c), store.ingest_status(c), store.sources(c, now)
    todo = c.execute("SELECT (SELECT count(*) FROM playbook_runs WHERE status='waiting_approval') approvals,"
                     " sum(status!='closed' AND assignee IS NULL) unassigned,"
                     " sum(severity='critical' AND status='investigating') critical FROM incidents WHERE is_test=0").fetchone()
    return render(ctx, "dashboard.html", hist=hist, tot=tot, inc=inc, runs=runs, agents=agents, todo=todo, n_sources=len(sources),
                  anomalies=collection_anomalies(w, sources, ingest, delay, (h := topbar_health(c, ingest))["ingest"], h, soar.unreleased(c, now), store.silent_nodes(c, now)),
                  open_inc=c.execute(f"SELECT i.*, {incidents.HOST_SQL} FROM incidents i WHERE is_test=0 AND status!='closed'"
                                     " ORDER BY risk_score DESC, id DESC LIMIT 6").fetchall(),
                  sev=top["sev"], f=f, top_rules=top["rules"], rule_names=top["names"], top_agents=top["agents"],
                  recent=c.execute("SELECT * FROM incidents WHERE is_test=0 ORDER BY id DESC LIMIT 8").fetchall(),
                  ingest=ingest, delay=delay, health=h)


DELAY_LIMIT_MS = 10_000  # 반입 지연 기준(제품 목표 p95 10초)


def collection_anomalies(w, sources, ingest, delay, ingest_state, health=None, stuck=(), silent=()):
    """수집 이상: 끊긴 에이전트, 0건 소스, 반입 지연. 전부 Manager 상태와 실제 수신 기록에서 나온 사실만 싣는다.
    반환: [(등급 bad|warn, 제목, 설명, 링크)]"""
    out, agents = [], (w.agents if w else [])
    if not w or w.status == "down":
        out.append(("bad", "Wazuh Manager API 응답 없음", "에이전트 연결 상태를 확인할 수 없습니다.", "/health"))
    if ingest_state == "down":
        out.append(("bad", "반입기(hnsoc-ingest)가 멈춰 있습니다", "새 로그가 화면에 들어오지 않습니다.", "/health"))
    if w and w.status == "warn":
        out.append(("bad", "Wazuh Manager의 필수 데몬이 멈춰 있습니다", w.error or "", "/health"))
    trouble = (health or {}).get("trouble", ())
    if "detect" in trouble:
        out.append(("bad", "상관분석이 멈췄거나 밀려 있습니다", "들어온 경보를 아직 사건으로 판단하지 못했습니다.", "/correlation"))
    if stuck:
        out.append(("bad", "풀렸는지 확인하지 못한 차단이 있습니다", "대상에서 방화벽 상태를 직접 확인하세요.", f"/runs/{stuck[-1]}"))
    if "gaps" in trouble:
        out.append(("bad", "로그가 빠졌을 수 있는 구간이 있습니다", f"최근 24시간에 {health['gaps']}번. 그동안의 공격은 이 화면에 없을 수 있습니다.", "/health"))
    if "quiet" in trouble and ingest_state != "down":
        newest = max((r["last_ingest_at"] or 0 for r in ingest), default=0)
        out.append(("warn", "새로 들어오는 로그가 없습니다", f"마지막 반입 {ago(newest or None)}", "/sources"))
    if "lag" in trouble:
        out.append(("warn", "아직 읽지 못한 로그가 쌓여 있습니다", f"{sum(r['lag_bytes'] or 0 for r in ingest) / 1e6:.0f} MB", "/health"))
    for r in ingest:
        if r["state"] != "ok":
            out.append(("bad", f"{r['path'].split('/')[-1]} 반입 실패", f"마지막 반입 {ago(r['last_ingest_at'])}", "/health"))
    active = set()
    for a in agents:
        if a["status"] == "active":
            active.add(a["id"])
        elif a["status"] == "unknown" and w.status != "down":
            out.append(("warn", f"{a['name']} 연결 상태 확인 불가", "에이전트 연결 상태를 확인할 수 없습니다.", f"/agents/{a['id']}"))
        elif a["id"] != "000" and a["status"] != "unknown":  # 모르는 이유(API 응답 없음)는 위에서 한 번만 알린다
            seen = fmt_iso(a.get("lastKeepAlive"))
            out.append(("bad", f"{a['name']} 에이전트 응답 없음",
                        f"마지막 연결 {seen}" if seen != "-" else "연결된 적이 없습니다", f"/agents/{a['id']}"))
    got = {s["agent_id"] for s in sources}
    for a in agents:
        if a["id"] in active and a["id"] not in got:
            out.append(("warn", f"{a['name']} 로그 0건", "에이전트는 연결돼 있지만 24시간 동안 받은 로그가 없습니다.", f"/agents/{a['id']}"))
    for s in sources:  # 계속 들어오던 소스(24시간 중 18시간 이상 수신)가 최근 1시간 0건. 하루 몇 번 도는 점검(SCA 등)은 걸리지 않는다
        if s["agent_id"] in active and s["n1h"] == 0 and s["hours"] >= 18:
            out.append(("warn", f"{s['agent_name']} {s['location']} 로그 0건",
                        f"지난 24시간 중 {s['hours']}시간 동안 들어오던 소스가 최근 1시간 동안 조용합니다.", "/sources"))
    told = {o[1].split(" ", 1)[0] for o in out if o[1].endswith("로그 0건")}
    for aid, name, last in silent:
        if aid in active and name not in told:
            out.append(("warn", f"{name} 로그가 끊겼습니다", f"마지막 반입 {ago(last)}", "/sources"))
    if (health or {}).get("unread"):
        out.append(("warn", "읽지 못한 줄이 있습니다", f"최근 24시간에 {health['unread']}줄. 원문은 엔진 상태 화면에 있습니다.", "/health"))
    if delay and delay["p95"] > DELAY_LIMIT_MS:
        out.append(("warn", f"반입 지연 {delay['p95'] / 1000:.1f}초", f"최근 15분 p95, 기준 {DELAY_LIMIT_MS // 1000}초", "/health"))
    return out


@router.get("/live")
def live_page(ctx: Ctx = Depends(need())):
    return render(ctx, "live.html", agents=wz().agents if wz() else [])


@router.get("/api/live")
def api_live(ctx: Ctx = Depends(need())):
    q = ctx.request.query_params
    try:
        after = int(q.get("after") or 0)
        if after == 0:  # 첫 조회는 최근 50건만
            after = max(0, store.max_id(ctx.db) - 50)
        rows, skipped = store.live(ctx.db, after, dict(q) if ctx.can("triage") else masked_view(ctx, dict(q)))
    except (store.QueryError, ValueError) as e:
        raise HTTPException(400, str(e))
    st = store.ingest_status(ctx.db)
    now = now_ms()
    lagb = sum(r["lag_bytes"] or 0 for r in st)
    # 밀리지 않은 경로의 최신 시각으로 다른 경로의 지연을 덮지 않는다.
    queued = [r["last_event_ts"] for r in st if r["lag_bytes"]]
    valid = all(r["state"] == "ok" and 0 <= now - (r["updated"] or 0) < 15000 for r in st)
    recent = valid and any(0 <= now - (r["last_ingest_at"] or 0) <= QUIET_MS for r in st)
    lag_s = None
    if recent and all(ts and ts <= now for ts in queued):
        lag_s = round((now - min(queued)) / 1000) if queued else 0
    return {"last": rows[-1]["id"] if rows else after, "skipped": skipped, "lag_bytes": lagb,
            "lag_s": lag_s,
            "rows": [dict(uid=store.public_uid(r, ctx.can("triage")), ts=r["ts"], kind=r["kind"], rule_id=r["rule_id"], rule_level=r["rule_level"],
                          rule_desc=mask(r["rule_desc"] or "")[0], agent_name=r["agent_name"], message=mask(r["message"] or "")[0][:300],
                          sev=sev_of_level(r["rule_level"]),
                          # 규칙이 붙은 행은 사람 말 한 줄(영어 화면은 Wazuh 규칙 설명)
                          say=mask(ctx._(r["rule_desc"] or "") if ctx.lang == "en" else humanize.say(r))[0] if r["rule_id"] and r["rule_level"] else "")
                     for r in rows]}


@router.get("/agents")
def agents(ctx: Ctx = Depends(need())):
    w = wz()
    return render(ctx, "agents.html", w=w, agents=w.agents if w else [], seen=store.agent_last_seen(ctx.db),
                  manager_ip=cfg["web"].get("advertise_ip", ""))


@router.get("/agents/{agent_id}")
def agent_detail(agent_id: str, ctx: Ctx = Depends(need())):
    w = wz()
    a = w.agent(agent_id) if w else None
    if not a:
        raise HTTPException(404, "에이전트가 없습니다")
    info, errors = {}, {}
    for key, path, params in (("os", f"/syscollector/{agent_id}/os", {}), ("hardware", f"/syscollector/{agent_id}/hardware", {}),
                              ("packages", f"/syscollector/{agent_id}/packages", {"limit": 1}),
                              ("ports", f"/syscollector/{agent_id}/ports", {"limit": 30}),
                              ("fim", f"/syscheck/{agent_id}", {"limit": 15, "sort": "-mtime", "select": "file,mtime,size,uname,perm,type"}),
                              ("sca", f"/sca/{agent_id}", {})):
        try:
            d = w.get(path, **params)
            info[key] = {"items": d.get("affected_items", []), "total": d.get("total_affected_items")}
        except WazuhError as e:
            errors[key] = str(e)
    return render(ctx, "agent.html", a=a, info=info, errors=errors,
                  sources=[s for s in store.sources(ctx.db) if s["agent_id"] == agent_id])


@router.get("/metrics")
def metrics(ctx: Ctx = Depends(need())):
    days = ctx.qint("days", 30, 1, 3650)
    m, by = incidents.metrics(ctx.db, now_ms() - days * DAY)
    daily = incidents.daily(ctx.db, now_ms() - days * DAY, tz())
    cls = ctx.db.execute("SELECT ifnull(classification,'(미분류)') k, count(*) n FROM incidents WHERE created>=? AND " + incidents.REAL +
                         " AND status='closed' GROUP BY k", (now_ms() - days * DAY,)).fetchall()
    return render(ctx, "metrics.html", mx=m, by=by, days=days, daily=daily, cls=cls)


def meminfo():
    out = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":")
            out[k] = int(v.split()[0]) * 1024
    return out


def fsize(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return None


def dir_size(path):
    total = 0
    try:
        for root, _, files in os.walk(path):
            for n in files:
                try:
                    total += os.path.getsize(os.path.join(root, n))
                except OSError:
                    pass
    except OSError:
        return None
    return total


def health_data(c):
    w = wz()
    logs = cfg["wazuh"]["logs_dir"]
    du = shutil.disk_usage(cfg["data_dir"])
    pct = round(du.used / du.total * 100, 1)
    summary, errs, wz_err = {}, [], None
    if w and w.status != "down":
        try:
            for item in w.items("/manager/logs/summary"):
                summary.update(item)
            errs = w.items("/manager/logs", level="error", limit=30, sort="-timestamp")
        except WazuhError as e:
            wz_err = str(e)
    # Indexer 의존 기능 관련 오류는 숨기지 않고 "미지원(Lab Edition)"으로 분류해 보여 준다
    indexer = [e for e in errs if "indexer" in (e.get("tag", "") + e.get("description", "")).lower()]
    return dict(w=w, summary=summary, errs=[e for e in errs if e not in indexer], indexer=indexer, wz_err=wz_err,
                ingest=store.ingest_status(c), ingest_errors=store.ingest_errors(c, 20), delay=store.ingest_delay(c),
                totals=store.totals(c), mem=meminfo(), disk=dict(pct=pct, free=du.free, total=du.total,
                level="bad" if pct >= 90 else "warn" if pct >= 80 else "ok"),
                sizes={"events.db": fsize(cfg["events_db"]), "events.db-wal": fsize(cfg["events_db"] + "-wal"),
                       "soc.db": fsize(cfg["soc_db"]), "alerts.json": fsize(os.path.join(logs, "alerts", "alerts.json")),
                       "archives.json": fsize(os.path.join(logs, "archives", "archives.json")),
                       "logs/alerts (회전 포함)": dir_size(os.path.join(logs, "alerts")),
                       "logs/archives (회전 포함)": dir_size(os.path.join(logs, "archives"))})


@router.get("/health")
def health(ctx: Ctx = Depends(need())):
    return render(ctx, "health.html", **health_data(ctx.db))


@router.get("/api/health")
def api_health(ctx: Ctx = Depends(need())):
    d = health_data(ctx.db)
    w = d["w"]
    return {"manager": {"status": w.status if w else "down", "error": w.error if w else None, "daemons": w.daemons if w else {},
                        "version": (w.info or {}).get("version") if w else None},
            "ingest": [dict(r) for r in d["ingest"]], "ingest_delay_ms": d["delay"], "totals": d["totals"],
            "sizes": d["sizes"], "disk": d["disk"], "mem_available": d["mem"]["MemAvailable"],
            "swap_free": d["mem"]["SwapFree"], "time": time.time()}
