"""시스템: 설정(계정·역할·보존·백업), 감사 로그, 학습 센터, 실습 랩, 보고서, 검증 상태."""
import glob
import os
import re
import secrets
import sqlite3

from fastapi import APIRouter, Depends, HTTPException

from .. import auth, config, store
from ..db import now_ms
from ..webcore import Ctx, QUIET_MS, cfg, need, render, state
from .siem import go

router = APIRouter()


def backup_dir():
    return os.path.join(cfg["data_dir"], "backups")


def do_backup(c, include_events=False):
    """일관 백업: sqlite 온라인 백업 API. soc.db는 항상, events.db는 선택(크기 큼)."""
    d = backup_dir()
    os.makedirs(d, mode=0o750, exist_ok=True)
    stamp = __import__("time").strftime("%Y%m%d-%H%M%S")
    out = []
    for name, path in (("soc", cfg["soc_db"]),) + ((("events", cfg["events_db"]),) if include_events else ()):
        dst = os.path.join(d, f"{name}-{stamp}.db")
        src = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        with sqlite3.connect(dst) as dest:
            src.backup(dest)
        src.close()
        ok = sqlite3.connect(dst).execute("PRAGMA integrity_check").fetchone()[0]
        os.chmod(dst, 0o640)
        out.append((dst, ok))
    return out


def _approvers(c):
    return {"self_approval": auth.setting(c, "self_approval") is True,
            "approvers": [r[0] for r in c.execute("SELECT username FROM users WHERE disabled=0 AND responder=1 AND role IN ('analyst','admin') ORDER BY id")]}


@router.get("/settings")
def settings(ctx: Ctx = Depends(need("admin"))):
    c = ctx.db
    backups = sorted(glob.glob(os.path.join(backup_dir(), "*.db")), reverse=True)[:20]
    return render(ctx, "settings.html", users=c.execute("SELECT * FROM users ORDER BY id").fetchall(),
                  retention={**cfg["retention"], **auth.setting(c, "retention", {})}, cfg=cfg,
                  backups=[(os.path.basename(b), os.path.getsize(b), int(os.path.getmtime(b) * 1000)) for b in backups],
                  w=state["wazuh"], totals=store.totals(c), new_pw=None, **_approvers(c))


@router.post("/settings/users")
def user_save(ctx: Ctx = Depends(need("admin"))):
    c, op = ctx.db, ctx.f("op")
    username = ctx.f("username")[:64]
    new_pw = None
    if op == "create":
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{2,31}", username) or ctx.f("role") not in auth.ROLE_RANK:
            raise HTTPException(400, "아이디는 영문 소문자로 시작하는 3~32자, 역할은 admin/analyst/viewer")
        new_pw = secrets.token_urlsafe(10) + "!1"
        try:
            auth.create_user(c, username, new_pw, ctx.f("role"), bool(ctx.f("responder")) and ctx.f("role") != "viewer", must_change=1)
        except sqlite3.IntegrityError:
            raise HTTPException(400, "이미 있는 아이디입니다")
    else:
        uid = str(ctx.f("id"))
        u = c.execute("SELECT * FROM users WHERE id=?", (int(uid) if uid.isascii() and uid.isdigit() else 0,)).fetchone()
        if not u:
            raise HTTPException(404, "사용자가 없습니다")
        username = u["username"]
        last_admin = u["role"] == "admin" and c.execute("SELECT count(*) FROM users WHERE role='admin' AND disabled=0").fetchone()[0] <= 1
        if op == "update":
            role = ctx.f("role")
            if role not in auth.ROLE_RANK or (last_admin and role != "admin"):
                raise HTTPException(400, "마지막 관리자의 역할은 바꿀 수 없습니다")
            c.execute("UPDATE users SET role=?, responder=? WHERE id=?", (role, 1 if ctx.f("responder") and role != "viewer" else 0, u["id"]))
        elif op == "disable":
            if last_admin or u["id"] == ctx.user["id"]:
                raise HTTPException(400, "자기 자신이나 마지막 관리자는 비활성화할 수 없습니다")
            c.execute("UPDATE users SET disabled=1-disabled WHERE id=?", (u["id"],))
            c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
        elif op == "delete":
            # 감사 기록·사건은 이름을 글자로 담고 있어 계정을 지워도 남는다. 실수로 쓰던 계정을 지우지 않게 비활성 계정만.
            if not u["disabled"] or u["id"] == ctx.user["id"]:
                raise HTTPException(400, "비활성화한 계정만 삭제할 수 있습니다")
            c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
            c.execute("DELETE FROM users WHERE id=?", (u["id"],))
        elif op == "reset":
            new_pw = secrets.token_urlsafe(10) + "!1"
            auth.set_password(c, u["id"], new_pw, must_change=1)
        else:
            raise HTTPException(400, "알 수 없는 작업")
    ctx.audit(f"user.{op}", username, {"role": ctx.f("role"), "responder": bool(ctx.f("responder"))})
    if new_pw:  # 임시 비밀번호는 이 응답에서 한 번만 보여 준다(저장·로그 없음)
        backups = []
        return render(ctx, "settings.html", users=c.execute("SELECT * FROM users ORDER BY id").fetchall(),
                      retention={**cfg["retention"], **auth.setting(c, "retention", {})}, cfg=cfg, backups=backups,
                      w=state["wazuh"], totals=store.totals(c), new_pw=(username, new_pw), **_approvers(c))
    return go("/settings", "사용자를 삭제했습니다" if op == "delete" else "사용자 정보를 저장했습니다")


@router.post("/settings/retention")
def retention_save(ctx: Ctx = Depends(need("admin"))):
    try:
        r = {"event_days": max(1, min(int(ctx.f("event_days")), 365)), "alert_days": max(1, min(int(ctx.f("alert_days")), 730))}
    except ValueError:
        raise HTTPException(400, "보존 기간은 숫자(일)여야 합니다")
    auth.set_setting(ctx.db, "retention", r)
    ctx.audit("settings.retention", None, r)
    return go("/settings", "보존 정책을 저장했습니다. 반입기가 10분 안에 적용합니다(사건 증거 스냅샷은 삭제되지 않음).")


@router.post("/settings/approval")
def approval_save(ctx: Ctx = Depends(need("admin"))):
    """급할 때의 예외: 다른 승인자가 있어도 자기 요청을 승인할 수 있게 한다. 바꾼 사실과 그렇게 한 승인이 모두 감사 기록에 남는다."""
    on = ctx.f("self_approval") == "1"
    auth.set_setting(ctx.db, "self_approval", on)
    ctx.audit("settings.self_approval", None, {"allowed": on})
    return go("/settings", "승인 정책을 저장했습니다")


@router.post("/settings/backup")
def backup(ctx: Ctx = Depends(need("admin"))):
    res = do_backup(ctx.db, include_events=bool(ctx.f("events")))
    ctx.audit("backup.create", None, {"files": [os.path.basename(p) for p, _ in res], "integrity": [ok for _, ok in res]})
    return go("/settings", "백업 완료: " + ", ".join(f"{os.path.basename(p)} ({ok})" for p, ok in res))


@router.get("/audit")
def audit_log(ctx: Ctx = Depends(need("admin"))):
    q = ctx.request.query_params
    w, p = ["1"], []
    for key in ("actor", "actor_type"):
        if q.get(key):
            w.append(f"{key}=?"); p.append(q[key])
    if q.get("action"):
        w.append("action LIKE ?"); p.append(q["action"] + "%")
    if q.get("before"):
        w.append("id<?"); p.append(ctx.qint("before", 0, 0, 1 << 62))
    rows = ctx.db.execute(f"SELECT * FROM audit WHERE {' AND '.join(w)} ORDER BY id DESC LIMIT 200", p).fetchall()
    return render(ctx, "audit.html", rows=rows, q=q)


# ---- 검증 상태(FEATURE_INVENTORY 반영) --------------------------------------
LABELS = ("VERIFIED", "IMPLEMENTED", "PARTIAL", "BLOCKED", "NOT TESTED", "PLANNED", "NOT CONNECTED")


SEC_LABELS = ("PASS", "수정함", "FAIL", "미확인")  # docs/SECURITY_CHECKS.md의 결과 열: 통과 / 결함을 찾아 고치고 다시 통과 / 지금도 실패 / 확인하지 못함


def feature_inventory(path=None):
    """'## 제목' 아래의 표를 읽는다(기능 목록과 보안 검사 문서가 같은 모양)."""
    path = path or config.ROOT / "docs" / "FEATURE_INVENTORY.md"
    sections, cur = [], None
    if not path.exists():
        return sections
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            cur = {"title": line[3:].strip(), "rows": []}
            sections.append(cur)
        elif cur is not None and re.fullmatch(r"\|(\s*:?-{3,}:?\s*\|)+\s*", line):
            del cur["rows"][-1:]        # 구분선 바로 위의 줄이 머리글이다
        elif cur is not None and line.startswith("|"):
            cells = [x.strip() for x in line.strip("|").split("|")]
            if len(cells) >= 4:
                cur["rows"].append(cells)
    return [s for s in sections if s["rows"]]


def tally(inv, labels, col):
    """라벨별 행 수. 라벨로 시작하지 않는 칸은 그 글자 그대로 따로 센다(통과에 섞이지 않게)."""
    counts = {}
    for s in inv:
        for r in s["rows"]:
            lab = next((l for l in labels if r[col].startswith(l)), r[col])
            counts[lab] = counts.get(lab, 0) + 1
    return counts


def tested_version():
    """보안 검사 문서가 어느 판의 결과인지(문서 머리의 '시험한 판: v…'). 없으면 None."""
    path = config.ROOT / "docs" / "SECURITY_CHECKS.md"
    m = re.search(r"시험한 판: v([\w.+-]*\w)", path.read_text(encoding="utf-8")) if path.exists() else None
    return m and m[1]


@router.get("/trust")
def trust(ctx: Ctx = Depends(need())):
    inv, sec = feature_inventory(), feature_inventory(config.ROOT / "docs" / "SECURITY_CHECKS.md")
    return render(ctx, "trust.html", inv=inv, counts=tally(inv, LABELS, 2), labels=LABELS,
                  sec=sec, sec_counts=tally(sec, SEC_LABELS, 1), sec_labels=SEC_LABELS, tested=tested_version())


# ---- 학습 센터·실습 랩·보고서 ----------------------------------------------
def lab_checks(c):
    """실습 전제 조건을 실제 상태로 확인한다."""
    w = state["wazuh"]
    st = store.ingest_status(c)
    active = [a for a in (w.agents if w and w.status != "down" else []) if a["status"] == "active"]
    remote = [a for a in active if a["id"] != "000"]
    return {
        "manager": (bool(w and w.status == "ok"), "Wazuh Manager 데몬이 실행 중이고 SOC가 API로 조회할 수 있음"),
        "ingest": ({r["kind"] for r in st} >= {"alert", "event"} and
                   all(r["state"] == "ok" and 0 <= now_ms() - (r["updated"] or 0) < 15000 for r in st)
                   and all(0 <= now_ms() - (r["last_ingest_at"] or 0) <= QUIET_MS for r in st),
                   "hnsoc-ingest가 alerts.json·archives.json을 반입 중"),
        "agent": (bool(remote), f"별도 에이전트 연결됨 ({len(remote)}대 active)" if remote else "별도 에이전트 없음 — agent 000(Manager 로컬 로그)으로 01A만 가능"),
        "ar": (bool(w and w.configured("ar")), "대응 전용 Wazuh API 계정이 설정됨"),
        "ai": (__import__("soc.ai", fromlist=["x"]).settings(c)["provider"] != "none", "AI Provider 연결됨(없어도 수동 분석으로 진행 가능)"),
        "windows": (any((a.get("os") or {}).get("platform") == "windows" for a in active), "Windows 에이전트 연결됨"),
    }


@router.get("/learn")
def learn(ctx: Ctx = Depends(need())):
    return render(ctx, "learn.html")


@router.get("/lab")
def lab(ctx: Ctx = Depends(need())):
    done = auth.setting(ctx.db, f"lab:{ctx.name}", [])
    return render(ctx, "lab.html", checks=lab_checks(ctx.db), done=done, manager_ip=cfg["web"].get("advertise_ip") or "<SOC VM IP>")


@router.post("/lab/progress")
async def lab_progress(ctx: Ctx = Depends(need())):
    form = await ctx.request.form()
    auth.set_setting(ctx.db, f"lab:{ctx.name}", [s for s in form.getlist("step") if re.fullmatch(r"[a-z0-9.-]{1,20}", s)])
    return go("/lab", "진행 상태를 저장했습니다")


@router.get("/reports")
def reports(ctx: Ctx = Depends(need())):
    rows = ctx.db.execute("SELECT i.*, (SELECT count(*) FROM evidence e WHERE e.incident_id=i.id) ev FROM incidents i"
                          " ORDER BY id DESC LIMIT 200").fetchall()
    return render(ctx, "reports.html", rows=rows)
