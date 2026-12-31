"""대응: 플레이북(정의·시각화), 실행 요청·승인·중지, 대응 작업·이력, 제품 연동."""
import json
import os
from urllib.parse import urlparse

import httpx
import yaml
from fastapi import APIRouter, Depends, HTTPException

from .. import auth, outbound, soar
from ..db import now_ms
from ..wazuh import WazuhError
from ..webcore import Ctx, cfg, need, render, state
from .siem import go

router = APIRouter()


@router.get("/playbooks")
def playbooks(ctx: Ctx = Depends(need())):
    pbs = soar.load_playbooks(cfg)
    sel = pbs.get(ctx.request.query_params.get("id") or next(iter(pbs), ""))
    src = ""
    if sel:
        with open(sel["_path"], encoding="utf-8") as f:
            src = f.read()
    return render(ctx, "playbooks.html", pbs=pbs, sel=sel, src=src, actions=soar.ACTIONS, forbidden=soar.FORBIDDEN)


@router.post("/playbooks/save")
def playbook_save(ctx: Ctx = Depends(need("admin"))):
    """사용자 플레이북 저장(관리자). 검증에 실패하면 저장하지 않는다. 기본 제공 플레이북은 덮어쓰지 않는다."""
    try:
        pb = yaml.safe_load(ctx.f("source"))
    except (yaml.YAMLError, RecursionError, ValueError) as e:
        raise HTTPException(400, f"YAML 오류: {e}")
    errs = soar.validate(pb)
    if errs:
        raise HTTPException(400, "검증 실패: " + " / ".join(errs))
    if soar.load_playbooks(cfg).get(pb["id"], {}).get("_builtin"):
        raise HTTPException(400, "기본 제공 플레이북과 같은 id는 쓸 수 없습니다. 다른 id로 저장하세요.")
    d = soar.playbook_dirs(cfg)[1]
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, pb["id"] + ".yaml"), "w", encoding="utf-8") as f:
        f.write(ctx.f("source"))
    ctx.audit("playbook.save", pb["id"])
    return go(f"/playbooks?id={pb['id']}", "플레이북을 저장했습니다")


@router.post("/runs")
def run_request(ctx: Ctx = Depends(need("respond"))):
    try:
        rid = soar.request_run(ctx.db, cfg, ctx.f("playbook"), int(ctx.f("incident_id")),
                               {"agent_id": ctx.f("agent_id"), "src_ip": ctx.f("src_ip")}, ctx.name)
    except (soar.ActionError, ValueError) as e:
        raise HTTPException(400, str(e))
    return go(f"/runs/{rid}", "실행을 요청했습니다")


@router.get("/runs")
def runs(ctx: Ctx = Depends(need())):
    status = ctx.request.query_params.get("status", "")
    rows = ctx.db.execute("SELECT r.*, i.title FROM playbook_runs r LEFT JOIN incidents i ON i.id=r.incident_id"
                          + (" WHERE r.status=?" if status else "") + " ORDER BY r.id DESC LIMIT 200",
                          (status,) if status else ()).fetchall()
    counts = {r["status"]: r["n"] for r in ctx.db.execute("SELECT status, count(*) n FROM playbook_runs GROUP BY status")}
    return render(ctx, "runs.html", rows=rows, status=status, counts=counts)


@router.get("/runs/{rid}")
def run_detail(rid: int, ctx: Ctx = Depends(need())):
    run = ctx.db.execute("SELECT * FROM playbook_runs WHERE id=?", (rid,)).fetchone()
    if not run:
        raise HTTPException(404, "실행이 없습니다")
    steps = ctx.db.execute("SELECT * FROM run_steps WHERE run_id=? ORDER BY idx", (rid,)).fetchall()
    definition = json.loads(run["definition"])
    own = run["status"] == "waiting_approval" and run["actor_type"] == "human" and run["requested_by"] == ctx.name
    return render(ctx, "run.html", own=own, own_ok=own and auth.self_approval(ctx.db, ctx.name), run=run, steps=steps, definition=definition, target=json.loads(run["params"]),
                  actions=soar.ACTIONS, sdef={s["id"]: s for s in definition["steps"]}, will=soar.preview(definition, json.loads(run["params"])))


@router.post("/runs/{rid}/{op}")
def run_op(rid: int, op: str, ctx: Ctx = Depends(need("respond"))):
    try:
        if op in ("approve", "reject"):
            if not ctx.can("approve"):
                ctx.denied(f"run:{rid}", {"need": "approve"})
                raise HTTPException(403, "대응 승인 권한(responder)이 필요합니다")
            soar.approve(ctx.db, rid, ctx.name, ctx.f("hash"), op == "approve", ctx.f("reason")[:500])
        elif op == "cancel":
            soar.cancel(ctx.db, rid, ctx.name)
        else:
            raise HTTPException(404, "unknown operation")
    except soar.ActionError as e:
        if isinstance(e, soar.SelfApproval):
            ctx.denied(f"run:{rid}", {"need": "another approver"})
        raise HTTPException(400, str(e))
    return go(f"/runs/{rid}")


# ---- 제품 연동 -------------------------------------------------------------
def url_allowed(url):
    """Connector URL 허용 목록(SSRF 방지): https만, 호스트는 설정의 connectors.allowed_hosts에 있어야 하고
    해석된 주소가 루프백·링크로컬이면 거부. 거부하는 까닭을 돌려준다(괜찮으면 None)."""
    return _checked(url)[0]


def _checked(url):
    """(거부하는 까닭, 검사한 주소들). 연결할 때는 이름이 아니라 여기서 받은 주소를 쓴다."""
    try:
        u = urlparse(url)
        u.port
    except ValueError:
        return "URL 형식이 올바르지 않습니다", []
    allowed = cfg.get("connectors", {}).get("allowed_hosts", [])
    if u.scheme != "https" or not u.hostname:
        return "https URL만 등록할 수 있습니다", []
    if "@" in u.netloc or u.query or u.fragment:
        return "URL에 아이디, 비밀번호, 물음표(?) 뒤의 값을 넣을 수 없습니다. 모든 사용자의 화면과 감사 기록에 그대로 남습니다", []
    if u.hostname not in allowed:
        return f"호스트 {u.hostname}가 허용 목록(soc.yaml connectors.allowed_hosts)에 없습니다", []
    ips = []
    try:
        for ip, a in outbound.resolve(u.hostname, u.port or 443):
            if a.is_loopback or a.is_link_local or a.is_unspecified:
                return f"{a}는 연결할 수 없는 주소입니다", []
            ips.append(ip)
    except (OSError, UnicodeError) as e:
        return f"호스트 해석 실패: {e}", []
    return None, ips[:4]


TEST_SECONDS = 8      # 연결 테스트 전체(연결, 인증서, 머리글). 화면이 이만큼 기다린다


def _reach(url, ips):
    """검사한 주소로 연결해 상태 코드만 읽는다. 본문은 받지 않는다: 끝없이 보내는 상대가 있을 수 있다."""
    with outbound.client(ips, TEST_SECONDS) as c, c.stream("GET", url) as r:
        return r.status_code


@router.get("/integrations")
def integrations(ctx: Ctx = Depends(need())):
    w = state["wazuh"]
    return render(ctx, "integrations.html", w=w, actions=soar.ACTIONS, forbidden=soar.FORBIDDEN,
                  connectors=ctx.db.execute("SELECT * FROM connectors ORDER BY name").fetchall(),
                  allowed=cfg.get("connectors", {}).get("allowed_hosts", []), protected=cfg["protected"],
                  ar_command=cfg.get("soar", {}).get("firewall_drop_command", "firewall-drop180"))


@router.post("/integrations/wazuh-test")
def wazuh_test(ctx: Ctx = Depends(need("admin"))):
    """대응 전용 계정 연결 테스트: 인증만 확인한다(대응을 실행하지 않음)."""
    w = state["wazuh"]
    try:
        w._tok.pop("ar", None)
        w._token("ar")
        me = w.request("GET", "/security/users/me/policies", kind="ar")
        msg = "대응 계정 인증 성공 — 권한: " + ", ".join(sorted(me.keys()))[:300]
    except WazuhError as e:
        msg = f"대응 계정 연결 실패: {e}"
    ctx.audit("integration.test", "wazuh-ar", {"result": msg[:200]})
    return go("/integrations", msg)


@router.post("/integrations/connectors")
def connector_add(ctx: Ctx = Depends(need("admin"))):
    name, typ, url = ctx.f("name")[:60], ctx.f("type")[:40], ctx.f("base_url")[:300]
    why = url_allowed(url) if url else None
    if not name or not typ or why:
        raise HTTPException(400, why or "이름과 유형이 필요합니다")
    key = ctx.f("source_key")
    c = ctx.db
    c.execute("BEGIN IMMEDIATE")
    try:
        values = (name,typ,url,int(bool(ctx.f("collect"))))
        if key:
            if not isinstance(key, str) or c.execute(
                    "SELECT 1 FROM connectors WHERE name=? AND source_key!=?", (name,key)).fetchone():
                raise HTTPException(409)
            if not c.execute("""UPDATE connectors SET name=?, type=?, base_url=?, collect=?,
                    status=CASE WHEN base_url IS ? THEN status ELSE 'NOT CONNECTED' END,
                    detail=CASE WHEN base_url IS ? THEN detail END,
                    last_test=CASE WHEN base_url IS ? THEN last_test END
                    WHERE source_key=? AND revision=?""", (*values,url,url,url,key,ctx.f("revision"))).rowcount:
                raise HTTPException(409)
        else:
            if ctx.f("create_only") and c.execute("SELECT 1 FROM connectors WHERE name=?",(name,)).fetchone():
                raise HTTPException(409)
            c.execute("""INSERT INTO connectors(name,type,base_url,collect,respond) VALUES (?,?,?,?,0)
                      ON CONFLICT(name) DO UPDATE SET type=excluded.type, collect=excluded.collect,
                      status=CASE WHEN base_url IS excluded.base_url THEN status ELSE 'NOT CONNECTED' END,
                      detail=CASE WHEN base_url IS excluded.base_url THEN detail END,
                      last_test=CASE WHEN base_url IS excluded.base_url THEN last_test END,
                      base_url=excluded.base_url""",values)
            key = c.execute("SELECT source_key FROM connectors WHERE name=?", (name,)).fetchone()[0]
        ctx.audit("connector.save", name, {"type":typ, "source_key":key})
        c.execute("COMMIT")
    finally:
        if c.in_transaction:
            c.execute("ROLLBACK")
    return go("/integrations", "Connector를 등록했습니다 (연결 테스트 전까지 NOT CONNECTED)")


@router.post("/integrations/connectors/{cid}/{op}")
def connector_op(cid: int, op: str, ctx: Ctx = Depends(need("admin"))):
    row = ctx.db.execute("SELECT * FROM connectors WHERE id=?", (cid,)).fetchone()
    if not row:
        raise HTTPException(404, "Connector가 없습니다")
    if ctx.f("source_key") and ctx.f("source_key") != row["source_key"]:
        raise HTTPException(409)
    if op == "delete":
        if not ctx.db.execute("DELETE FROM connectors WHERE source_key=? AND revision=?",
                              (row["source_key"], row["revision"])).rowcount:
            raise HTTPException(409)
    elif op == "test":
        why, ips = _checked(row["base_url"] or "")
        status, detail = "NOT CONNECTED", why
        if not why:
            try:  # 도달성만 확인한다. 대응 권한은 실제 API·권한·작업 범위를 검증하기 전에는 켜지 않는다.
                status, detail = "PARTIAL", f"HTTPS 도달 확인 (HTTP {_reach(row['base_url'], ips)}). 수집·대응 계약은 미검증"
            except (httpx.HTTPError, httpx.InvalidURL) as e:
                detail = f"{type(e).__name__}: {e}"
        ctx.db.execute("UPDATE connectors SET status=?, detail=?, last_test=? WHERE source_key=? AND revision=?", (status, detail, now_ms(), row["source_key"],row["revision"]))
    else:
        raise HTTPException(404, "unknown operation")
    ctx.audit(f"connector.{op}", row["name"], {"source_key":row["source_key"]})
    return go("/integrations")
