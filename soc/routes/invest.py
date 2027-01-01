"""조사: 경보 센터, 사건 센터·상세(타임라인·증거·엔터티·IOC), 엔터티 관계, 워치리스트, 보고서 내보내기."""
import base64
import csv
import io
import json
import re

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse, Response

from .. import ai, config, detection, humanize, incidents, soar, store
from ..db import now_ms, rollback
from ..masking import mask, mask_obj
from ..webcore import Ctx, cfg, fmt_ts, need, render, state, templates
from .siem import FILTER_KEYS, filters, go
from ..normalize import fields, loads

router = APIRouter()
ALERT_STATUS = ("new", "ack", "closed", "false_positive")
BULK_LIMIT, EVIDENCE_LIMIT = 5000, 200   # 한 번에 바꾸는 경보 수, 한 번에 사건에 붙이는 경보 수. 넘친 만큼은 결과 문구로 알린다


# ---- 경보 센터 -------------------------------------------------------------
@router.get("/alerts")
def alerts(ctx: Ctx = Depends(need())):
    q = ctx.request.query_params
    f = filters(ctx)
    f.setdefault("range", "24h")
    f["status"] = q.get("status") or "open"
    if q.get("assignee"):
        f["assignee"] = q["assignee"]
    grouped = q.get("view", "group") == "group" and not (f.get("rule") or f.get("q"))
    err, rows, groups, nxt, window = None, [], [], None, None
    seen = store.max_id(ctx.db)   # 목록보다 먼저 읽는다: 그 사이 들어온 경보는 화면에 보여도 일괄 처리에서 빠질 뿐이다
    try:
        window = store.time_window(f)
        with store.matched(ctx.db, f) as g:
            if grouped:
                groups = store.alert_groups(ctx.db, g)
            else:
                rows, nxt = store.alerts(ctx.db, g, 100, q.get("cursor"))
    except store.QueryError as e:
        err = str(e)
    open_inc = ctx.db.execute("SELECT id, title FROM incidents WHERE status!='closed' ORDER BY id DESC LIMIT 50").fetchall()
    return render(ctx, "alerts.html", f=f, rows=rows, groups=groups, grouped=grouped, nxt=nxt, err=err, open_inc=open_inc,
                  # 묶음을 일괄 처리할 때 쓸 조건: 화면과 똑같은 필터에, 기간과 마지막 반입 번호를 화면을 연 때로 못박는다(그 뒤에 온 경보는 아직 아무도 보지 않았다)
                  bulk={**{k: v for k, v in f.items() if k != "range"}, "from": window[0], "to": window[1], "max_id": seen} if window else {})


def _many(c, sql, rows):
    """여러 행을 한 트랜잭션으로. 자동 커밋이면 행마다 디스크에 기록해 수천 건에서 오래 걸리고, 중간에 끊기면 일부만 바뀐다."""
    c.execute("BEGIN IMMEDIATE")
    try:
        c.executemany(sql, rows)
        c.execute("COMMIT")
    except BaseException:
        rollback(c)
        raise


@router.post("/alerts/bulk")
async def alerts_bulk(ctx: Ctx = Depends(need("triage"))):
    """선택한 경보(또는 묶음 조건 전체)의 상태 변경·담당자 지정·사건 연결."""
    form = await ctx.request.form()
    uids, left = [u for u in form.getlist("uid") if u], 0
    f = {k: ctx.f("f_" + k) for k in FILTER_KEYS + ("status", "assignee", "max_id") if ctx.f("f_" + k)}
    op, iid = ctx.f("op"), ctx.f("incident_id")
    # 이미 된 것은 빼고 고른다: 그러지 않으면 한도를 넘은 묶음은 되풀이해도 늘 같은 경보만 다시 고른다
    done = ("status", op) if op in ALERT_STATUS else ("assignee", ctx.name) if op == "assign" else ("incident_id", int(iid)) if op == "incident" and iid.isdigit() else None
    if form.getlist("group") and not (f.get("from") and f.get("to") and f.get("max_id")):
        # 화면을 열 때의 범위가 없다(업데이트 전에 열어 둔 화면 등). 그대로 하면 보지 않은 경보까지 바뀐다
        raise HTTPException(400, "이 화면은 오래됐습니다. 경보 화면을 새로 연 뒤 다시 선택하세요")
    groups = form.getlist("group")  # 묶음: "rule_id|agent_id|자산 이름" → 화면의 필터 안에 있는 해당 경보 전체
    try:
        for g in groups:
            rule, agent, name = (g.split("|", 2) + ["", ""])[:3]
            gf = {**f, "rule": rule, "agent": agent, **({"agent_name": name} if name else {})}
            got = store.alert_uids(ctx.db, gf, max(0, BULK_LIMIT - len(uids)), done)
            left += store.alert_count(ctx.db, gf, done) - len(got)
            uids += got
    except store.QueryError as e:
        raise HTTPException(400, str(e))
    uids = list(dict.fromkeys(uids))[:BULK_LIMIT]
    what = {"count": len(uids), **({"groups": groups[:20], "filter": f} if groups else {"uids": uids[:20]})}
    if not uids and not groups:
        raise HTTPException(400, "경보를 하나 이상 선택하세요")
    c, now = ctx.db, now_ms()
    if op in ALERT_STATUS:
        _many(c, "INSERT INTO alert_state(uid,status,updated) VALUES (?,?,?) ON CONFLICT(uid) DO UPDATE SET"
                      " status=excluded.status, updated=excluded.updated", [(u, op, now) for u in uids])
    elif op == "assign":
        _many(c, "INSERT INTO alert_state(uid,assignee,updated) VALUES (?,?,?) ON CONFLICT(uid) DO UPDATE SET"
                      " assignee=excluded.assignee, updated=excluded.updated", [(u, ctx.name, now) for u in uids])
    elif op == "incident":
        if iid:
            if not iid.isdigit() or not c.execute("SELECT 1 FROM incidents WHERE id=?", (iid,)).fetchone():
                raise HTTPException(404, "사건이 없습니다")
            iid = int(iid)
        elif not uids:
            raise HTTPException(400, "경보를 하나 이상 선택하세요")
        else:
            first = store.get(c, uids[0])
            iid = incidents.create(c, ctx.f("title")[:200] or (first["rule_desc"] if first else "수동 생성 사건"), "manual", ctx.name)
            ctx.audit("incident.create", iid, {"source": "alerts"})
        added, missing = incidents.add_evidence(c, iid, uids[:EVIDENCE_LIMIT], ctx.name)
        left += len(uids[EVIDENCE_LIMIT:])
        ctx.audit("evidence.add", iid, {**what, "added": added, "missing": len(missing), "left": left})
        return go(f"/incidents/{iid}", f"경보 {added}건을 사건에 연결했습니다" + (f". 한도({EVIDENCE_LIMIT}건)를 넘은 {left}건은 연결하지 않았습니다" if left else ""))
    else:
        raise HTTPException(400, "알 수 없는 작업")
    ctx.audit(f"alert.{op}", None, {**what, **({"left": left} if left else {})})
    return go(ctx.back("/alerts"), f"경보 {len(uids)}건 처리: {op}" + (f". 조건에 맞는 {left}건은 남아 있습니다" if left else ""))


# ---- 사건 센터 -------------------------------------------------------------
@router.get("/incidents")
def incident_list(ctx: Ctx = Depends(need())):
    q = ctx.request.query_params
    status = q.get("status", "open")
    w, p = ["1"], []
    if status == "open":
        w.append("status!='closed'")
    elif status in incidents.STATUSES:
        w.append("status=?"); p.append(status)
    if q.get("severity"):
        w.append("severity=?"); p.append(q["severity"])
    if q.get("assignee") == "none":
        w.append("assignee IS NULL")
    elif q.get("assignee"):
        w.append("assignee=?"); p.append(q["assignee"])
    if not q.get("test"):
        w.append("is_test=0")
    if q.get("q"):
        w.append("hn_mask(title) LIKE ?"); p.append(f"%{q['q']}%")
    rows = ctx.db.execute(f"SELECT i.*, (SELECT count(*) FROM evidence e WHERE e.incident_id=i.id) ev, {incidents.HOST_SQL} FROM incidents i"
                          f" WHERE {' AND '.join(w)} ORDER BY (status='closed'), risk_score DESC, id DESC LIMIT 300", p).fetchall()
    counts = {r["status"]: r["n"] for r in ctx.db.execute("SELECT status, count(*) n FROM incidents WHERE is_test=0 GROUP BY status")}
    return render(ctx, "incidents.html", rows=rows, status=status, counts=counts, q=q)


@router.post("/incidents")
def incident_create(ctx: Ctx = Depends(need("triage"))):
    title = ctx.f("title")[:200]
    if not title:
        raise HTTPException(400, "제목이 필요합니다")
    iid = incidents.create(ctx.db, title, "manual", ctx.name, is_test=1 if ctx.f("is_test") else 0)
    ctx.audit("incident.create", iid, {"source": "manual"})
    return go(f"/incidents/{iid}")


def masked_entities(c, iid):
    """화면과 보고서에 보일 엔터티. 계정 칸에 비밀번호를 친 로그처럼 값 자체에 비밀이 들어 있을 수 있다."""
    return [(t, mask(v)[0], n) for t, v, n in incidents.entities(c, iid)]


def _incident(ctx, iid):
    inc = ctx.db.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
    if not inc:
        raise HTTPException(404, "사건이 없습니다")
    return inc


EV_PAGE = 500   # 로그가 한꺼번에 몰리면 한 사건의 증거가 수천 건이 된다(3,000건이면 한 화면이 1.8 MiB였다)


def _page(rows, asked, last=False):
    """(이 쪽의 행, 쪽 번호, 전체 쪽 수). 번호가 이상하면 처음(last면 마지막) 쪽."""
    pages = max(1, -(-len(rows) // EV_PAGE))
    n = min(max(int(asked), 1), pages) if re.fullmatch(r"[0-9]{1,9}", asked or "") else pages if last else 1
    return rows[(n - 1) * EV_PAGE:n * EV_PAGE], n, pages


@router.get("/incidents/{iid}")
def incident_detail(iid: int, ctx: Ctx = Depends(need())):
    c, inc = ctx.db, _incident(ctx, iid)
    tab = ctx.request.query_params.get("tab", "overview")
    ev = c.execute("SELECT id,event_uid,kind,event_ts,summary,sha256,added_by,actor_type,added_at,note FROM evidence"
                   " WHERE incident_id=? ORDER BY event_ts", (iid,)).fetchall()
    first = c.execute("SELECT snapshot FROM evidence WHERE incident_id=? ORDER BY id LIMIT 1", (iid,)).fetchone()
    first = fields(loads(first["snapshot"])) if first else {}
    host, aid = first.get("agent_name"), first.get("agent_id")
    books = {p["id"]: p.get("name") or p["id"] for p in soar.load_playbooks(cfg).values() if not p["_errors"]}
    risk = json.loads(inc["risk_detail"] or "[]")
    data = dict(inc=inc, tab=tab, ev=ev, risk=risk, cards=humanize.risk_cards(risk), host=host,
                steps=humanize.recommend(inc, host, aid, books, hide=not ctx.can("triage")), pre=ctx.request.query_params,
                say=mask(ctx._(humanize.incident_say(inc, host)))[0],
                ents=masked_entities(c, iid), users=[r["username"] for r in c.execute(
                    "SELECT username FROM users WHERE disabled=0 AND role!='viewer' ORDER BY username")],
                classifications=incidents.CLASSIFICATIONS, statuses=incidents.STATUSES)
    if tab == "overview":
        if ctx.can("triage"):
            last = c.execute("SELECT event_ts,snapshot,sha256 FROM evidence WHERE incident_id=? AND kind='alert' "
                             "ORDER BY event_ts DESC,id DESC LIMIT 1",(iid,)).fetchone()
            if last and incidents.evidence_ok(last):
                raw = loads(last["snapshot"])
                rule = raw.get("rule") or {}
                data["observed_at"] = last["event_ts"]
                data["observation"] = mask(humanize.observation(
                    dict(fields(raw),rule_id=rule.get("id"),rule_desc=str(rule.get("description") or "")),
                    ctx.lang))[0]
            data["initial"]=c.execute("SELECT * FROM first_risk WHERE iid=?",(iid,)).fetchone()
            data["present"]=incidents.score(c,iid,persist=False)
            data["signals"]=detection.evidence_matches(c,iid)
        r = c.execute("SELECT * FROM ai_analyses WHERE incident_id=? ORDER BY id DESC LIMIT 1", (iid,)).fetchone()
        data["last_ai"] = dict(r, res=json.loads(r["result"]) if r["result"] else None) if r else None
        data["ai"] = ai.settings(c)
    elif tab == "timeline":
        timeline = incidents.timeline(c, iid)
        # 보존 기간이 지나 원본이 사라졌거나 UID가 재사용됐으면 반입 시각을 추정하지 않는다.
        arrivals = dict(c.execute("""SELECT v.id,e.ingested_at FROM evidence v JOIN ev.events e
                              ON e.uid=v.event_uid AND e.ts=v.event_ts AND e.raw=v.snapshot
                              WHERE v.incident_id=?""", (iid,)))
        for item in timeline:
            if item["type"] == "observed":
                item["collected"] = arrivals.get(item["evidence_id"])
        timeline.extend(dict(ts=r["occurred"], collected=r["collected"], type="external",
                             actor=r["product"], eid=r["id"], installation=(r["source_key"] or "")[:8],
                             body=f"{r['node']} · {r['detail']} · {r['result']}") for r in c.execute(
            "SELECT occurred,collected,product,id,node,source_key,detail,result FROM product_events WHERE incident_id=?", (iid,)))
        data["by_receipt"] = ctx.request.query_params.get("order") == "collected"
        if data["by_receipt"]:
            timeline.sort(key=lambda t: (t.get("collected",t["ts"]) is None, t.get("collected",t["ts"])))
        else:
            timeline.sort(key=lambda t: t["ts"])
        data["timeline"], data["page"], data["pages"] = _page(timeline, ctx.request.query_params.get("page"), last=True)
    elif tab == "evidence":
        data["products"] = c.execute("SELECT id,product FROM product_events WHERE incident_id=? ORDER BY occurred", (iid,)).fetchall()
        data["ev_rows"], data["page"], data["pages"] = _page(ev, ctx.request.query_params.get("page"))
        data["iocs"] = c.execute("SELECT * FROM iocs WHERE incident_id=? ORDER BY id", (iid,)).fetchall()
    elif tab == "ai":
        rows = c.execute("SELECT * FROM ai_analyses WHERE incident_id=? ORDER BY id DESC", (iid,)).fetchall()
        data["analyses"] = [dict(r, res=json.loads(r["result"]) if r["result"] else None, bad=json.loads(r["invalid_refs"] or "[]"),
                                 sent=json.loads(r["sent_evidence"] or "[]"),
                                 evals=c.execute("SELECT * FROM ai_evaluations WHERE analysis_id=? ORDER BY id", (r["id"],)).fetchall())
                            for r in rows]
        data["ai"] = ai.settings(c)
        data["evmap"] = {f"E{e['id']}": e for e in ev}
    elif tab == "response":
        data["runs"] = c.execute("SELECT * FROM playbook_runs WHERE incident_id=? ORDER BY id DESC", (iid,)).fetchall()
        data["playbooks"] = [p for p in soar.load_playbooks(cfg).values() if not p["_errors"]]
        w = state["wazuh"]
        data["agents"] = [a for a in (w.agents if w else []) if a["id"] != "000"]
    return render(ctx, "incident.html", **data)


@router.post("/incidents/{iid}/update")
def incident_update(iid: int, ctx: Ctx = Depends(need("triage"))):
    c, inc = ctx.db, _incident(ctx, iid)
    op = ctx.f("op")
    try:
        if op == "status":
            incidents.set_status(c, iid, ctx.f("status"), ctx.name, ctx.f("classification") or None, ctx.f("reason") or None)
            ctx.audit("incident.status", iid, {"to": ctx.f("status"), "classification": ctx.f("classification")})
        elif op == "assign":
            who = ctx.f("assignee") or None
            if who and not c.execute("SELECT 1 FROM users WHERE username=? AND disabled=0 AND role!='viewer'", (who,)).fetchone():
                raise ValueError("담당자는 사용 중인 분석가 이상 계정이어야 합니다")
            c.execute("UPDATE incidents SET assignee=?, updated=? WHERE id=?", (who, now_ms(), iid))
            incidents.tl(c, iid, "status", ctx.name, f"담당자: {inc['assignee'] or '없음'} → {who or '없음'}")
            ctx.audit("incident.assign", iid, {"assignee": who})
        elif op == "note":
            if not ctx.f("body"):
                raise ValueError("메모 내용이 필요합니다")
            # 사람이 쓴 메모: '분석 의견'과 '기록'을 구분해 타임라인에 남긴다
            review = ctx.f("review")
            ref = "assessment:" + review if review in ("unknown","counter") else None
            opinion = ref or review == "opinion" or ctx.f("opinion")
            incidents.tl(c, iid, "analysis" if opinion else "note", ctx.name, ctx.f("body")[:4000], ref=ref)
            ctx.audit("incident.note", iid)
        elif op == "title":
            if not ctx.f("title"):
                raise ValueError("제목이 필요합니다")
            c.execute("UPDATE incidents SET title=?, updated=? WHERE id=?", (mask(ctx.f("title"))[0][:200], now_ms(), iid))
            ctx.audit("incident.title", iid)
        elif op == "ioc":
            if ctx.f("type") not in ("ip", "domain", "hash", "user", "file", "url") or not ctx.f("value"):
                raise ValueError("IOC 유형과 값이 필요합니다")
            c.execute("INSERT OR IGNORE INTO iocs(incident_id,type,value,note,added_by,ts) VALUES (?,?,?,?,?,?)",
                      (iid, ctx.f("type"), ctx.f("value")[:500], ctx.f("note")[:500], ctx.name, now_ms()))
            ctx.audit("ioc.add", iid, {"type": ctx.f("type")})
        elif op == "rescore":
            incidents.score(c, iid)
        else:
            raise ValueError("알 수 없는 작업")
    except ValueError as e:
        raise HTTPException(400, str(e))
    return go(ctx.back(f"/incidents/{iid}"))


@router.get("/api/evidence/{eid}")
def api_evidence(eid: int, ctx: Ctx = Depends(need())):
    """증거 스냅샷. 기본은 마스킹 사본, original=1은 분석가 이상(감사 기록). 해시로 무결성을 확인해 함께 돌려준다."""
    e = ctx.db.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
    if not e:
        raise HTTPException(404, "증거가 없습니다")
    raw = loads(e["snapshot"])
    original = ctx.request.query_params.get("original") == "1"
    if original:
        if not ctx.can("triage"):
            ctx.denied(f"evidence:{eid}", {"need": "triage", "what": "original"})
            raise HTTPException(403, "원본 보기는 분석가 이상만 가능합니다")
        ctx.audit("evidence.view_original", eid)
        masked = 0
    else:
        raw, masked = mask_obj(raw)
    rule = raw.get("rule") or {}
    f = fields(raw)
    full = ctx.can("triage")      # uid와 SHA-256은 원문의 해시다: 가린 사본만 보는 사람에게 주면 가려진 값을 짐작해 맞춰 볼 수 있다
    d = {"uid": e["event_uid"] if full else f"E{e['id']}", "kind": e["kind"], "ts": e["event_ts"], "ingested_at": e["added_at"], "evidence_id": e["id"],
            "sha256": e["sha256"] if full else None, "integrity_ok": incidents.evidence_ok(e), "masked": masked, "raw": raw,
            "rule_id": rule.get("id"), "rule_level": rule.get("level"), "rule_desc": str(rule.get("description") or ""),
            **{k: f[k] for k in ("agent_id", "agent_name", "src_ip", "dst_ip", "user", "decoder", "program", "location",
                                 "message", "orig_ts")},
            "mitre": rule.get("mitre"), "note": e["note"] if full else mask(e["note"] or "")[0], "added_by": e["added_by"]}
    d["say"] = humanize.observation(
        {**d, "rule_groups": "," + ",".join(g for g in rule.get("groups") or [] if isinstance(g, str)) + ","},ctx.lang)
    return d


def report_data(c, iid):
    inc = c.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
    if not inc:
        raise HTTPException(404, "사건이 없습니다")
    ev = c.execute("SELECT * FROM evidence WHERE incident_id=? ORDER BY event_ts", (iid,)).fetchall()
    an = c.execute("SELECT * FROM ai_analyses WHERE incident_id=? AND status='done' ORDER BY id DESC LIMIT 1", (iid,)).fetchone()
    return dict(inc=inc, ev=[dict(e, masked_summary=mask(e["summary"])[0], ok=incidents.evidence_ok(e)) for e in ev],
                risk=json.loads(inc["risk_detail"] or "[]"), ents=masked_entities(c, iid),
                timeline=[dict(t, body=mask(t["body"])[0]) for t in incidents.timeline(c, iid)],
                iocs=c.execute("SELECT * FROM iocs WHERE incident_id=?", (iid,)).fetchall(),
                runs=c.execute("SELECT * FROM playbook_runs WHERE incident_id=? ORDER BY id", (iid,)).fetchall(),
                analysis=dict(an, res=json.loads(an["result"]), bad=json.loads(an["invalid_refs"] or "[]")) if an else None,
                generated=now_ms())


# 내려받은 보고서 파일은 서버 없이 열리므로 브랜드 마크를 문서 안에 담는다
BRAND_MARK = base64.b64encode((config.ROOT / "web" / "static" / "brand" / "sentinel-96.png").read_bytes()).decode()


@router.get("/incidents/{iid}/report.{fmt}")
def incident_report(iid: int, fmt: str, ctx: Ctx = Depends(need())):
    """사건 보고서 내보내기(HTML/Markdown). 마스킹 사본만 사용한다."""
    if fmt not in ("html", "md"):
        raise HTTPException(404, "html 또는 md")
    d = report_data(ctx.db, iid)
    ctx.audit("report.export", iid, {"format": fmt})
    body = templates.get_template(f"report.{fmt}.j2").render(**d, hashes=ctx.can("triage"), _=ctx._, tzname=cfg["timezone"], brand_mark=BRAND_MARK)
    if fmt == "md":
        # 자동 이스케이프는 유지하되(렌더러가 HTML을 실행하지 못하게 < > &는 그대로 엔티티), 본문에서 무해한 따옴표만 되돌린다
        body = body.replace("&#39;", "'").replace("&#34;", '"')
    name = f"hnsoc-incident-{iid}.{fmt}"
    return Response(body, media_type="text/html; charset=utf-8" if fmt == "html" else "text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/incidents/{iid}/evidence.json")
def evidence_export(iid: int, ctx: Ctx = Depends(need("triage"))):
    """증거 원본 내보내기(분석가 이상, 감사 기록): 스냅샷과 해시."""
    _incident(ctx, iid)
    rows = ctx.db.execute("SELECT id,event_uid,kind,event_ts,sha256,snapshot,added_by,added_at FROM evidence WHERE incident_id=?"
                          " ORDER BY event_ts", (iid,)).fetchall()
    ctx.audit("evidence.export", iid, {"count": len(rows)})
    out = [dict(r, snapshot=loads(r["snapshot"])) for r in rows]
    for d, r in zip(out, rows):
        if "[TOO DEEP]" in json.dumps(d["snapshot"]) and "[TOO DEEP]" not in r["snapshot"]:
            d["snapshot_text"] = r["snapshot"]      # 깊은 곳을 줄여 읽은 증거는 원문 글자도 함께 준다(해시는 원문의 것이다)
    return Response(json.dumps({"incident": iid, "exported_at": now_ms(), "evidence": out}, ensure_ascii=False, indent=1),
                    media_type="application/json", headers={"Content-Disposition": f'attachment; filename="hnsoc-incident-{iid}-evidence.json"'})


# ---- 엔터티 관계 -----------------------------------------------------------
@router.get("/cve")
def cve_page(ctx: Ctx = Depends(need())):
    rng = ctx.request.query_params.get("range")
    rng = rng if rng in ("7d", "30d") else "30d"
    w = state["wazuh"]
    rows = store.cves(ctx.db, now_ms() - store.RANGES[rng] * 1000)
    return render(ctx, "cve.html", rows=rows, rng=rng, total_agents=len(w.agents) if w else 0,
                  registered={a["id"] for a in w.agents} if w else set(),
                  hosts=sorted({h for r in rows for h in r["affected"]}))


ENTITY_LIMIT = 24   # 관계도에 유형마다 그리는 수


@router.get("/entities")
def entity_graph(ctx: Ctx = Depends(need())):
    """열린 사건들의 엔터티를 유형별 열로 놓고 사건과 선으로 잇는다(동시 발생 ≠ 인과)."""
    c = ctx.db
    iid = ctx.request.query_params.get("incident")
    incs = c.execute("SELECT id, title, severity FROM incidents WHERE " + ("id=?" if iid else "status!='closed' AND is_test=0")
                     + " ORDER BY risk_score DESC LIMIT 12", (iid,) if iid else ()).fetchall()
    cols = {"incident": [], "host": [], "user": [], "ip": []}
    edges, found, left_out = [], {"host": {}, "user": {}, "ip": {}}, {}
    for i in incs:
        cols["incident"].append((f"incident:{i['id']}", f"#{i['id']} {mask(i['title'])[0][:28]}", i["severity"]))
        for typ, val, n in masked_entities(c, i["id"]):
            if typ in found:
                e = found[typ].setdefault(val, [0, 0]); e[0] += 1; e[1] += n
                edges.append((f"incident:{i['id']}", f"{typ}:{val}", n))
    for typ, vals in found.items():   # 다 그릴 수 없으면 여러 사건에 걸친 것, 많이 나온 것부터. 뺀 수는 화면에 적는다
        top = sorted(vals, key=lambda v: (-vals[v][0], -vals[v][1], v))
        cols[typ] = [(f"{typ}:{v}", v, "") for v in top[:ENTITY_LIMIT]]
        if len(top) > ENTITY_LIMIT:
            left_out[typ] = len(top) - ENTITY_LIMIT
    pos, x = {}, {"incident": 20, "host": 330, "user": 560, "ip": 790}
    for typ, items in cols.items():
        for idx, (key, label, sev) in enumerate(items):
            pos[key] = (x[typ], 40 + idx * 34)
    height = 60 + 34 * max((len(v) for v in cols.values()), default=1)
    edges = [(pos[a], pos[b], n) for a, b, n in edges if a in pos and b in pos]
    return render(ctx, "entities.html", cols=cols, pos=pos, edges=edges, height=height, single=iid, left_out=left_out)


# ---- 워치리스트 ------------------------------------------------------------
@router.get("/watchlist")
def watchlist(ctx: Ctx = Depends(need())):
    return render(ctx, "watchlist.html", rows=ctx.db.execute("SELECT * FROM watchlist ORDER BY type, value").fetchall())


@router.post("/watchlist")
async def watchlist_add(ctx: Ctx = Depends(need("triage"))):
    """한 건 추가 또는 오프라인 CSV 가져오기(type,value,label,weight)."""
    form = await ctx.request.form()
    text = ctx.f("csv")
    up = form.get("file")
    if up is not None and getattr(up, "filename", ""):
        text = (await up.read())[:1_000_000].decode("utf-8", "replace")
    try:
        rows = list(csv.reader(io.StringIO(text))) if text else [[ctx.f("type"), ctx.f("value"), ctx.f("label"), ctx.f("weight") or "10"]]
    except csv.Error as e:
        raise HTTPException(400, f"CSV 오류: {e}")
    n = 0
    for r in rows:
        r = [x.strip() for x in r] + ["", "", ""]
        if r[0] in ("asset", "user", "ip", "domain") and r[1]:
            try:
                weight = max(0, min(int(r[3] or 10), 50))
            except ValueError:
                continue
            ctx.db.execute("INSERT INTO watchlist(type,value,label,weight,added_by,ts) VALUES (?,?,?,?,?,?)"
                           " ON CONFLICT(type,value) DO UPDATE SET label=excluded.label, weight=excluded.weight",
                           (r[0], r[1][:200], r[2][:200], weight, ctx.name, now_ms()))
            n += 1
    ctx.audit("watchlist.add", None, {"count": n})
    return go("/watchlist", f"{n}건 반영" if n else "반영된 항목이 없습니다 — 형식: type,value,label,weight")


@router.post("/watchlist/{wid}/delete")
def watchlist_delete(wid: int, ctx: Ctx = Depends(need("triage"))):
    row = ctx.db.execute("SELECT type, value FROM watchlist WHERE id=?", (wid,)).fetchone()
    if not row or not ctx.db.execute("DELETE FROM watchlist WHERE id=?", (wid,)).rowcount:
        raise HTTPException(404, "항목이 없습니다")
    ctx.audit("watchlist.delete", wid, dict(row))
    return go("/watchlist")
