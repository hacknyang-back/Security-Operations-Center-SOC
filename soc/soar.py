"""SOAR: 등록된 Action만 실행하는 플레이북 실행기(상태 머신). 범용 원격 셸이 아니다.

pending → running → waiting_approval → running → verifying → succeeded | failed | cancelled
서비스 재시작 시 진행 중이던 실행은 interrupted로 표시하고 자동 재실행하지 않는다.
API 성공 ≠ 대응 성공: verify가 독립 관측(차단은 대상이 명령을 받은 기록)을 찾은 경우에만 succeeded.
"""
import collections
import glob
import hashlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import yaml

from . import auth, config, incidents, related, store
from .db import now_ms, rollback
from .normalize import loads
from .wazuh import WazuhError

log = logging.getLogger("hnsoc.soar")
ACTIVE = ("pending", "running", "waiting_approval", "verifying")


def new_pool():
    """해제 확인은 한 건에 몇 분씩 기다린다. 스레드는 필요할 때만 생기므로 상한을 넉넉히 두어 승인된 다른 차단이 밀리지 않게 한다."""
    return ThreadPoolExecutor(max_workers=8, thread_name_prefix="soar")


_pool = new_pool()
_state = {}
_live, _live_lock = collections.Counter(), threading.Lock()      # 이 프로세스가 맡고 있는 실행. 여기 없는데 '실행 중'이면 끝맺지 못하고 죽은 것이다


def _take(run_id, n=1):
    with _live_lock:
        _live[run_id] += n
        if _live[run_id] <= 0:
            del _live[run_id]


def _submit(run_id):
    """맡았다고 먼저 적은 다음(부르는 쪽의 커밋 전) 줄에 세운다."""
    try:
        _pool.submit(_safe_execute, run_id)
    except BaseException:
        _take(run_id, -1)
        raise


class ActionError(Exception):
    pass


class SelfApproval(ActionError):
    """자기 요청을 스스로 승인하려 했다."""


def _same_ip(addr, text):
    """글자가 아니라 주소로 비교한다: 같은 IPv6 주소를 여러 모양으로 적을 수 있다(2001:db8::1 = 2001:0db8:0:0::1)."""
    try:
        return addr == ipaddress.ip_address(str(text))
    except ValueError:
        return False


# ---- 보호 목록: 관리 경로는 서버 측에서 차단 --------------------------------
def protected_reason(cfg, agent_id=None, ip=None, wazuh=None):
    """대응 대상이 될 수 없는 이유(없으면 None). 요청할 때와 실행 직전에 같은 검사를 한다.
    표기를 바꿔 검사를 피하지 못하게 형식부터 본다(STEP 05 실데이터: '0'·'all'·'001,000'·'::ffff:관리주소'가 통과했다)."""
    p = cfg["protected"]
    if agent_id is not None:
        if not re.fullmatch(r"[0-9]{3,}", agent_id):
            return f"에이전트 번호는 3자리 이상의 숫자 하나여야 합니다: {agent_id!r}"
        if int(agent_id) == 0 or any(agent_id == a or (a.isdigit() and int(agent_id) == int(a)) for a in p["agents"]):
            return f"에이전트 {agent_id}는 보호 대상입니다(Manager 자신·관리 경로)."
        if wazuh and wazuh.agents and not any(a.get("id") == agent_id for a in wazuh.agents):
            return f"등록되지 않은 에이전트입니다: {agent_id}"
    if ip is not None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return f"IP 형식이 아닙니다: {ip}"
        if "%" in ip:
            return f"{ip}는 범위(%)가 붙은 표기입니다. 주소만 적어 주세요."      # 뒤에 무엇이든 붙일 수 있고, 같은 주소인데 다르게 비교된다
        if getattr(addr, "ipv4_mapped", None):
            return f"{ip}는 IPv4 주소를 IPv6로 감싼 표기입니다. IPv4 주소 그대로 적어 주세요."
        if getattr(addr, "sixtofour", None):
            return f"{ip}는 IPv4 주소를 IPv6로 감싼 표기입니다. IPv4 주소 그대로 적어 주세요."
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_reserved or ip.startswith("0."):
            return f"{ip}는 차단할 수 없는 주소입니다."
        nets = [ipaddress.ip_network(n, strict=False) for n in p["cidrs"]]
        web = cfg.get("web") or {}
        if any(_same_ip(addr, x) for x in (*p["ips"], web.get("advertise_ip"), web.get("host"))) or any(addr.version == n.version and addr in n for n in nets):
            return f"{ip}는 보호 목록(관리 경로)에 있습니다."
        if wazuh and any(_same_ip(addr, a.get("ip")) for a in wazuh.agents):
            return f"{ip}는 등록된 에이전트의 주소입니다(관제 경로 보호)."
    return None


# ---- Action 레지스트리 ------------------------------------------------------
def _enrich_search(ctx, p):
    """사건의 관련 로그를 찾아 증거로 추가한다. 무엇을 관련 있다고 보는지는 related.py가 정한다(노드·시간·주소. 계정 이름만으로는 묶지 않는다)."""
    c, iid, minutes = ctx["db"], ctx["incident_id"], int(p["window_minutes"])
    found, info = related.find(c, iid, minutes * 60_000, p["by"], int(p["limit"]), related.known_nodes(_state.get("wazuh"), ctx["cfg"]))
    before = c.execute("SELECT count(*) FROM evidence WHERE incident_id=?", (iid,)).fetchone()[0]
    added = 0
    for why in dict.fromkeys(found.values()):
        added += incidents.add_evidence(c, iid, [u for u, w in found.items() if w == why], ctx["actor"], ctx["actor_type"],
                                        note=f"{related.NOTE} ±{minutes}분 · {why}", rescore=False)[0]
    if added:
        incidents.score(c, iid)
    return {**info, "added": added, "evidence_before": before}


def _enrich_verify(ctx, p, resp):
    n = ctx["db"].execute("SELECT count(*) FROM evidence WHERE incident_id=?", (ctx["incident_id"],)).fetchone()[0]
    ok = n >= resp["evidence_before"] + resp["added"]
    text = f"증거 {resp['evidence_before']} → {n}건 (스냅샷 저장 확인)"
    if resp.get("matched", 0) > resp["added"]:
        text += f". 관련 로그 {resp['matched']}건 가운데 {resp['added']}건을 노드별로 고르게 붙임"
    if resp.get("cut"):
        text += ". 근거가 많아 일부는 조회하지 못함"
    if resp.get("elsewhere"):
        text += ". 이름만 같아 붙이지 않은 다른 노드의 기록: " + ", ".join(f"{e['user']} {e['nodes']}개 노드 {e['logs']}건" for e in resp["elsewhere"][:5])
    return ok, text


def _notify_note(ctx, p):
    incidents.tl(ctx["db"], ctx["incident_id"], "response", ctx["actor"], str(p["message"])[:2000], ctx["actor_type"],
                 ref=f"run:{ctx['run_id']}")
    return {"noted": True}


def _incident_update(ctx, p):
    now = ctx["db"].execute("SELECT status FROM incidents WHERE id=?", (ctx["incident_id"],)).fetchone()[0]
    if now == "closed":  # 기다리는 동안 사람이 닫은 사건은 다시 열지 않는다(분류·종료 시각 보존)
        return {"status": now, "kept": "사람이 종료한 사건이라 상태를 바꾸지 않음"}
    incidents.set_status(ctx["db"], ctx["incident_id"], p["status"], ctx["actor"], actor_type=ctx["actor_type"],
                         reason=f"플레이북 실행 #{ctx['run_id']}")
    return {"status": p["status"]}


def _fw_drop(ctx, p):
    w = _state.get("wazuh")
    why = protected_reason(ctx["cfg"], p["agent_id"], p["src_ip"], w)
    if why:
        raise ActionError(f"서버 측 차단: {why}")
    if not w:
        raise ActionError("Wazuh API 미연결")
    ag = w.agent(p["agent_id"])
    if not ag or ag.get("status") != "active":
        raise ActionError(f"에이전트 {p['agent_id']}가 active 상태가 아닙니다.")
    # Windows 에이전트는 firewall-drop이 없다 → netsh.exe(Windows 방화벽 인바운드 차단 규칙)
    program = "netsh" if (ag.get("os") or {}).get("platform") == "windows" else "firewall-drop"
    name, default = AR_PROGRAMS[program]["command"]
    command = ctx["cfg"].get("soar", {}).get(name, default)
    t0, seconds = now_ms(), int((re.search(r"[0-9]+$", command) or ["180"])[0])
    claim = {"requested_at": t0, "owner": "hnsoc-soar", "program": program, "timeout": seconds}
    _claim(ctx, p, claim)
    try:
        data = w.active_response(p["agent_id"], command, alert={"data": {"srcip": p["src_ip"]},
                                 "rule": {"id": "100900", "description": f"HNSOC SOAR run {ctx['run_id']}"}})
    except WazuhError as e:
        if not e.unknown:      # Manager가 받아들이지 않았다. 차단은 없다
            ctx["db"].execute("UPDATE run_steps SET response=NULL WHERE run_id=? AND status='running'", (ctx["run_id"],))
        raise
    return {**claim, "api": data}


RELEASE_GRACE_MS = 60_000      # 만료 뒤 해제 경보가 들어올 때까지 기다려 주는 시간
WATCH_MS = 86400_000           # 풀렸는지 확인하지 못한 차단을 이만큼 지켜본다


def _blocks(c, since):
    """대상에 남아 있을 수 있는 차단 요청: [(단계, 입력, 응답)]. 응답을 모르는 요청도 들어간다. 해제가 확인된 것은 빠진다."""
    out = []
    for s in c.execute("SELECT s.*, r.status run_status, r.incident_id FROM run_steps s JOIN playbook_runs r ON r.id=s.run_id"
                       " WHERE s.action='wazuh.ar.firewall_drop' AND s.response IS NOT NULL AND s.started>=? ORDER BY s.id", (since,)):
        try:
            p, resp = json.loads(s["request"]), json.loads(s["response"])
            resp.setdefault("requested_at", s["started"])
            resp.setdefault("timeout", 180)
            if resp.get("release") != "seen":
                out.append((s, p, resp))
        except (TypeError, ValueError, AttributeError):
            continue
    return out


def _claim(ctx, p, claim):
    """보내기 직전에 '결과를 모름'으로 먼저 적는다: 여기서 끊겨도 보냈을 수 있다는 기록이 남고, 같은 노드의 같은 주소를 둘이 함께 차단하지 못한다."""
    c = ctx["db"]
    c.execute("BEGIN IMMEDIATE")
    try:
        for s, q, resp in _blocks(c, claim["requested_at"] - WATCH_MS):
            if (s["run_id"] != ctx["run_id"] and q["agent_id"] == p["agent_id"] and _same_ip(ipaddress.ip_address(p["src_ip"]), q["src_ip"])
                    and claim["requested_at"] < resp["requested_at"] + resp["timeout"] * 1000 + RELEASE_GRACE_MS and not _released(ctx, q, resp)):
                raise ActionError(f"서버 측 차단: 실행 #{s['run_id']}이 같은 대상을 이미 차단했고 아직 풀린 것이 확인되지 않았습니다.")
        c.execute("UPDATE run_steps SET response=? WHERE run_id=? AND status='running'", (json.dumps({**claim, "result": "unknown"}), ctx["run_id"]))
        c.execute("COMMIT")
    except BaseException:
        rollback(c)
        raise


def _released(ctx, p, resp):
    """이 차단의 해제 경보. 적용을 봤으면 로그에 그 뒤로 적힌 것만 센다(바로 앞 차단의 해제가 섞이지 않게). 시각은 같은 ms일 수 있어 순서로 가린다.
    적용을 보지 못했으면 풀릴 시각이 된 뒤의 것만 센다: 그보다 이른 해제는 앞 차단의 것일 수 있다."""
    add = _ar_alert(ctx, p, resp, "add")
    r = _ar_alert(ctx, p, resp, "delete", after=add["id"] if add else 0)
    return r if r and (add or r["ts"] >= resp["requested_at"] + resp["timeout"] * 1000 - 5000) else None


def unreleased(c, now):
    """풀릴 때가 지났는데 해제를 확인하지 못한 차단의 실행 번호."""
    return [s["run_id"] for s, _, resp in _blocks(c, now - WATCH_MS) if resp.get("release") == "missing"]


def watch_unblocks(c, now=None):
    """실행이 중지되거나 실패하거나 서비스가 다시 떠서 해제를 기다리는 이가 없는 차단을 대신 지켜보고, 풀렸는지 못 풀었는지 한 번씩 알린다."""
    now = now or now_ms()
    for s, p, resp in _blocks(c, now - WATCH_MS):
        if s["run_status"] in ACTIVE or resp["requested_at"] > now:
            continue
        r = _released({"db": c}, p, resp)
        late = now > resp["requested_at"] + resp["timeout"] * 1000 + RELEASE_GRACE_MS
        if not r and (not late or resp.get("release") == "missing"):
            continue
        done = c.execute("SELECT 1 FROM run_steps WHERE run_id=? AND action='wazuh.ar.await_unblock' AND status='succeeded'", (s["run_id"],)).fetchone()
        text = (f"실행 #{s['run_id']}: {p['src_ip']} 차단 해제 기록을 확인했습니다 (규칙 {r['rule_id']}, {r['uid']})" if r else
                f"실행 #{s['run_id']}: {p['src_ip']} 차단이 풀릴 시간이 지났지만 해제를 확인하지 못했습니다. 에이전트 {p['agent_id']}에서 방화벽을 직접 확인하세요")
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute("UPDATE run_steps SET response=? WHERE id=?", (json.dumps({**resp, "release": "seen" if r or done else "missing"}, ensure_ascii=False, default=str), s["id"]))
            if not done:      # 플레이북이 스스로 확인하고 끝난 것은 이미 알렸다
                incidents.tl(c, s["incident_id"], "response", "soar", text, "automation", ref=f"run:{s['run_id']}")
                auth.audit(c, "soar", "soar.released" if r else "soar.release_missing", f"run:{s['run_id']}", dict(p), actor_type="automation")
            c.execute("COMMIT")
        except BaseException:
            rollback(c)
            raise


def close_orphans(c):
    """맡은 이가 없는데 '실행 중'인 실행을 중단으로 끝맺는다(실행기가 DB 오류로 끝맺지 못하고 죽은 경우)."""
    return _interrupt(c, "실행기가 끝맺지 못하고 멈춤", free_only=True)


# 요청한 프로그램별로 받아들이는 관측 규칙. netsh.exe는 전용 규칙이 없어 657(add·delete 공용)로 온다.
AR_PROGRAMS = {
    "firewall-drop": {"command": ("firewall_drop_command", "firewall-drop180"), "add": "651", "delete": "652"},
    "netsh": {"command": ("netsh_command", "netsh180"), "add": "657", "delete": "657"},
}


def _dig(d, *keys):
    for k in keys:
        d = d.get(k) if isinstance(d, dict) else None
    return d


def _ar_alert(ctx, p, resp, command, after=0):
    """대상 에이전트의 active-responses.log가 Wazuh를 거쳐 들어온 경보(독립 관측)로 명령이 대상까지 갔는지 확인.
    에이전트의 프로그램은 받은 명령을 먼저 적고 그다음 방화벽을 바꾼다(Wazuh active_responses.c). 그래서 이 경보는 차단이 된 증거가 아니다.
    요청한 프로그램의 규칙만 받고, 원문 JSON을 풀어 프로그램·명령·출발지가 모두 같은 경보만 근거로 삼는다."""
    program = resp.get("program", "firewall-drop")  # 이 필드가 생기기 전의 실행 기록은 모두 firewall-drop이다
    rows = ctx["db"].execute(
        "SELECT id, uid, ts, rule_id, raw FROM ev.events WHERE kind='alert' AND agent_id=? AND rule_id=? AND ts>=?"
        " AND raw LIKE ? AND id>? ORDER BY ts LIMIT 50",
        (p["agent_id"], AR_PROGRAMS[program][command], resp["requested_at"] - 2000, f'%"{p["src_ip"]}"%', after)).fetchall()
    for r in rows:
        try:
            d = loads(r["raw"]).get("data")
        except (ValueError, AttributeError):
            continue
        ran = str(_dig(d, "parameters", "program") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
        if (ran in (program, program + ".exe") and _dig(d, "command") == command
                and _dig(d, "parameters", "alert", "data", "srcip") == p["src_ip"]):
            return r
    return None


def _netsh_no_effect(ctx, p, resp):
    """Windows 방화벽이 꺼져 있으면 netsh.exe는 규칙을 넣고도 효과가 없다. 에이전트가 그 경고를 남겼는지 본다.
    shortcut: 경고 문구는 Wazuh 4.x 소스 기억에 따른 것이다. 방화벽이 켜진 winuser(12-14)에서는 이 줄이 없음만 확인했다,
    방화벽을 끈 Windows에서 실제 줄을 보면 맞출 것."""
    if resp.get("program") != "netsh":
        return False
    return ctx["db"].execute("SELECT 1 FROM ev.events WHERE agent_id=? AND ts>=? AND raw LIKE '%may not have an effect%' LIMIT 1",
                             (p["agent_id"], resp["requested_at"] - 2000)).fetchone() is not None


NO_EFFECT = "Windows 방화벽이 꺼져 있어 차단이 적용되지 않았을 수 있습니다(에이전트 보고). 대상에서 방화벽 상태를 확인하세요."


def _fw_verify(ctx, p, resp):
    if _netsh_no_effect(ctx, p, resp):
        return False, NO_EFFECT
    r = _ar_alert(ctx, p, resp, "add")
    if r:
        incidents.add_evidence(ctx["db"], ctx["incident_id"], [r["uid"]], ctx["actor"], ctx["actor_type"], "차단 명령을 받은 기록 관측")
        return True, f"에이전트 {p['agent_id']}가 차단 명령을 받은 기록 관측 (규칙 {r['rule_id']}, {r['uid']}). 실제로 막혔는지는 대상의 방화벽 규칙과 접속 시험으로 확인하세요."
    return False, "에이전트가 차단 명령을 받은 기록(규칙 651, Windows는 657)이 아직 관측되지 않음"


def _await_unblock(ctx, p):
    step = ctx["db"].execute("SELECT response FROM run_steps WHERE run_id=? AND action='wazuh.ar.firewall_drop'"
                             " AND status='succeeded' ORDER BY idx DESC LIMIT 1", (ctx["run_id"],)).fetchone()
    if not step:
        raise ActionError("확인할 차단 단계가 없습니다.")
    prev = json.loads(step["response"])
    return {"requested_at": prev["requested_at"], "program": prev.get("program", "firewall-drop"), "timeout": prev.get("timeout", 180)}


def _unblock_verify(ctx, p, resp):
    if _netsh_no_effect(ctx, p, resp):  # 경고가 적용 경보보다 늦게 반입된 경우를 여기서 한 번 더 거른다
        return False, NO_EFFECT
    r = _released(ctx, p, resp)
    if r:
        incidents.add_evidence(ctx["db"], ctx["incident_id"], [r["uid"]], ctx["actor"], ctx["actor_type"], "차단 해제 명령을 받은 기록 관측")
        return True, f"timeout 만료로 차단 해제 명령을 받은 기록 관측 (규칙 {r['rule_id']}, {r['uid']}). 접속이 다시 되는지도 확인하세요."
    return False, "에이전트가 차단 해제 명령을 받은 기록(규칙 652, Windows는 657)이 아직 관측되지 않음"


IP = {"type": "ip", "required": True}
ACTIONS = {
    "enrich.search": dict(
        title="관련 이벤트 검색 후 증거 추가", target="incident", effect="사건에 증거 스냅샷 추가(읽기 위주)",
        permission="auto", reversible="해당 없음(조회·기록)", method="events.db 검색 → evidence 스냅샷",
        verify_desc="증거 건수 증가 확인", rollback_desc="-",
        schema={"window_minutes": {"type": "int", "default": 30, "min": 1, "max": 1440},
                "by": {"type": "list", "default": ["ip", "user"], "choices": ["ip", "user", "host"]},
                "limit": {"type": "int", "default": 50, "min": 1, "max": 200}},
        execute=_enrich_search, verify=_enrich_verify, verify_timeout=5),
    "notify.note": dict(
        title="사건 메모·알림", target="incident", effect="사건 타임라인에 메모 기록", permission="auto",
        reversible="해당 없음", method="timeline 기록", verify_desc="-", rollback_desc="-",
        schema={"message": {"type": "str", "required": True}}, execute=_notify_note),
    "incident.update": dict(
        title="사건 상태 변경", target="incident", effect="사건 상태를 investigating/contained로 변경", permission="auto",
        reversible="수동으로 되돌릴 수 있음", method="incidents 상태 전이", verify_desc="-", rollback_desc="-",
        schema={"status": {"type": "str", "required": True, "choices": ["investigating", "contained"]}},
        execute=_incident_update),
    "wazuh.ar.firewall_drop": dict(
        title="Wazuh Active Response: 출발지 IP 차단(시간 제한)", target="agent",
        effect="대상 에이전트의 호스트 방화벽에서 src_ip를 차단(Linux firewall-drop, Windows netsh). timeout 뒤 에이전트(execd)가 자동 해제",
        permission="approval", reversible="가역(timeout 자동 해제)",
        method="Wazuh Server API PUT /active-response (대응 전용 RBAC 계정)",
        verify_desc="대상 에이전트 active-responses.log → 규칙 651(Windows는 657) 경보: 명령을 받은 기록",
        rollback_desc="timeout 만료 시 자동 해제 → 규칙 652(Windows는 657) 경보로 확인(wazuh.ar.await_unblock)",
        schema={"agent_id": {"type": "str", "required": True, "pattern": r"[0-9]{3,}"}, "src_ip": IP},
        execute=_fw_drop, verify=_fw_verify, verify_timeout=90),
    "wazuh.ar.await_unblock": dict(
        title="차단 만료·복구 확인", target="agent", effect="변경 없음(관측만)", permission="auto",
        reversible="해당 없음", method="events.db에서 해제 경보 대기", verify_desc="규칙 652(Windows는 657) 경보: 해제 명령을 받은 기록", rollback_desc="-",
        schema={"agent_id": {"type": "str", "required": True, "pattern": r"[0-9]{3,}"}, "src_ip": IP},
        execute=_await_unblock, verify=_unblock_verify, verify_timeout=300),
}
# 플레이북으로는 절대 실행할 수 없는 것(문서화 목적의 명시적 목록) — 레지스트리에 없으므로 실행 경로 자체가 없다
FORBIDDEN = ["관리 경로(Manager·SOC·게이트웨이·보호 목록) 차단", "임의 셸 명령", "증거 원본 수정·삭제", "실험 범위 밖 대상"]


def check_params(action, params):
    """입력 스키마 검증 + 기본값 적용. 정의되지 않은 키는 거부."""
    schema, out = ACTIONS[action]["schema"], {}
    extra = set(params) - set(schema)
    if extra:
        raise ActionError(f"{action}: 알 수 없는 입력 {sorted(extra)}")
    for k, s in schema.items():
        v = params.get(k, s.get("default"))
        if v in (None, ""):
            if s.get("required"):
                raise ActionError(f"{action}: '{k}' 값이 필요합니다.")
            continue
        try:
            if s["type"] == "int":
                v = int(v)
                if not s.get("min", v) <= v <= s.get("max", v):
                    raise ValueError("범위 밖")
            elif s["type"] == "ip":
                if "%" in str(v):
                    raise ValueError("범위(%)가 붙은 주소")
                v = str(ipaddress.ip_address(str(v)))
            elif s["type"] == "list":
                v = list(v) if isinstance(v, (list, tuple)) else [x.strip() for x in str(v).split(",")]
                if any(x not in s["choices"] for x in v):
                    raise ValueError("허용되지 않은 값")
            else:
                v = str(v)
                if s.get("pattern") and not re.fullmatch(s["pattern"], v):
                    raise ValueError("형식 불일치")
                if s.get("choices") and v not in s["choices"]:
                    raise ValueError("허용되지 않은 값")
        except (ValueError, TypeError, OverflowError) as e:
            raise ActionError(f"{action}: '{k}' 값이 올바르지 않습니다 ({e}).")
        out[k] = v
    return out


# ---- 플레이북 정의 ----------------------------------------------------------
def playbook_dirs(cfg):
    return [str(config.ROOT / "playbooks"), os.path.join(cfg["data_dir"], "playbooks")]


def validate(pb):
    """플레이북 정의 검증. 문제 목록을 돌려준다(비어 있으면 유효)."""
    errs = []
    if not isinstance(pb, dict) or not isinstance(pb.get("id"), str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,40}", pb["id"]):
        return ["id는 소문자·숫자·하이픈 3~41자여야 합니다."]
    # 형식이 다른 값은 저장할 때 거른다. 통과시키면 사건이 생길 때마다 자동 실행 전체가 이 파일 하나 때문에 멈춘다
    for k in ("name", "description"):
        if not isinstance(pb.get(k, ""), str):
            errs.append(f"{k}은(는) 글자여야 합니다.")
    if not isinstance(pb.get("target") or [], list) or any(not isinstance(x, str) for x in pb.get("target") or []):
        errs.append("target은 이름의 목록이어야 합니다.")
    try:      # 실행 기록은 JSON으로 남는다. 숫자로 된 이름처럼 JSON을 거치면 달라지는 값이 있으면 실행이 무결성 검사에서 멈춘다
        same = json.loads(json.dumps(pb.get("steps"))) == pb.get("steps")
    except (TypeError, ValueError):
        same = False
    if not same:
        errs.append("이름은 글자여야 하고, 값은 글자·숫자·참/거짓·목록이어야 합니다.")
    steps = pb.get("steps")
    if not isinstance(steps, list) or not steps:
        errs.append("steps가 비어 있습니다.")
        steps = []
    seen, approved = set(), False
    for s in steps:
        sid = s.get("id") if isinstance(s, dict) else None
        if not isinstance(sid, str) or not sid or sid in seen:
            errs.append(f"단계 id가 없거나 중복: {sid}")
            continue
        seen.add(sid)
        if not _is_when(s.get("when")):
            errs.append(f"{sid}: when은 {{이름: 값}} 형태여야 합니다.")
        for k, top in (("retries", 2), ("verify_timeout", 3600)):
            if k in s and not (type(s[k]) is int and 0 <= s[k] <= top):
                errs.append(f"{sid}: {k}은(는) 0~{top} 사이의 정수여야 합니다.")
        if s.get("type") == "approval":
            approved = True
            if "action" in s:
                errs.append(f"{sid}: 승인 단계에는 action을 쓸 수 없습니다.")
            continue
        a = ACTIONS.get(s["action"]) if isinstance(s.get("action"), str) else None
        if not a:
            errs.append(f"{sid}: 등록되지 않은 Action '{s.get('action')}' (등록된 Action만 실행할 수 있습니다)")
            continue
        if a["permission"] == "approval" and not approved:
            errs.append(f"{sid}: '{s['action']}'은 앞 단계에 승인(type: approval)이 있어야 합니다.")
        params = s.get("params") or {}
        if not isinstance(params, dict):
            errs.append(f"{sid}: params는 {{이름: 값}} 형태여야 합니다.")
            continue
        unknown = {str(k) for k in params} - set(a["schema"])
        if unknown:
            errs.append(f"{sid}: 알 수 없는 입력 {sorted(unknown)}")
        elif params and "{{" not in str(params):
            try:
                check_params(s["action"], params)
            except ActionError as e:
                errs.append(f"{sid}: {e}")
        # 사건의 제목·상태는 승인을 기다리는 동안에도 바뀐다. 승인한 내용과 실행 내용이 같으려면 요청할 때 정해진 값만 써야 한다
        if a["permission"] == "approval" and any(not name.startswith("target.") for name in _names(params)):
            errs.append(f"{sid}: '{s['action']}'의 입력에는 글자 그대로의 값이나 {{{{ target.… }}}}만 쓸 수 있습니다.")
    trig = pb.get("trigger") or {}
    if not isinstance(trig, dict):
        return errs + ["trigger는 {on: manual|incident_created} 형태여야 합니다."]
    if True in trig:  # YAML 1.1은 따옴표 없는 on 키를 불리언 True로 읽는다
        trig["on"] = trig.pop(True)
    if not _is_when(trig.get("when")):
        errs.append("trigger.when은 {이름: 값} 형태여야 합니다.")
    if trig.get("on") not in (None, "manual", "incident_created"):
        errs.append("trigger.on은 manual 또는 incident_created여야 합니다.")
    try:
        json.dumps(pb, allow_nan=False)
    except (TypeError, ValueError, RecursionError):      # 날짜(2026-01-01)·무한대처럼 이력에 그대로 남길 수 없는 값
        errs.append("날짜나 무한대 같은 값은 쓸 수 없습니다. 따옴표로 감싸 글자로 적으세요.")
    return errs


def load_playbooks(cfg):
    out = {}
    for d in playbook_dirs(cfg):
        for path in sorted(glob.glob(os.path.join(d, "*.yaml"))):
            try:
                with open(path, encoding="utf-8") as f:
                    pb = yaml.safe_load(f)
                if not isinstance(pb, dict) or not isinstance(pb.get("id"), str):
                    raise ValueError("최상위는 id가 있는 매핑이어야 합니다.")
                errs = validate(pb)
            except (yaml.YAMLError, OSError, ValueError, TypeError, AttributeError, KeyError, OverflowError, RecursionError) as e:
                pb, errs = {"id": os.path.basename(path), "steps": []}, [f"{type(e).__name__}: {e}"]
            if errs:      # 형식을 믿을 수 없는 정의에서는 이름만 남긴다(화면이 이 파일 때문에 열리지 않으면 고칠 수도 없다)
                pb = {"id": pb["id"], "name": pb["id"], "description": "", "steps": [], "trigger": {}, "target": []}
            pb["_path"], pb["_errors"], pb["_builtin"] = path, errs, d == playbook_dirs(cfg)[0]
            out[pb["id"]] = pb
    return out


_NAME = re.compile(r"\{\{\s*([a-z_.0-9]+)\s*\}\}")


def _names(value):
    """값 안의 자리표시자 이름. _render와 같은 글자에 같은 식을 쓴다(JSON으로 바꾼 뒤에 찾으면 탭이 \\t가 되어 놓친다)."""
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return [n for v in value for n in _names(v)]
    return _NAME.findall(value) if isinstance(value, str) else []


def _is_when(cond):
    return cond is None or isinstance(cond, dict) and all(isinstance(k, str) for k in cond)


def preview(definition, target):
    """승인 화면에 보일 {단계 id: 실제로 실행될 입력}. 대상 칸만 보여 주면 정의에 직접 적은 값이 승인자에게 보이지 않는다."""
    out = {}
    for s in definition["steps"]:
        if s.get("action") in ACTIONS:
            try:
                out[s["id"]] = check_params(s["action"], _render(dict(s.get("params") or {}), {"target": target}))
                out[s["id"]] = {**out[s["id"]], **({"when": s["when"]} if s.get("when") else {})}      # 조건은 실행할 때 다시 본다. 건너뛸 수 있음을 알고 승인하게 한다
            except ActionError as e:
                out[s["id"]] = f"{s.get('params')} ({e})"
    return out


def _hash(definition, params, target):
    return hashlib.sha256(json.dumps([definition, params, target], sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _render(value, scope):
    """'{{ target.src_ip }}' 같은 자리표시자만 치환한다(표현식 평가 없음)."""
    if isinstance(value, str):
        def sub(m):
            cur = scope
            for part in m.group(1).split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
            if cur is None:
                raise ActionError(f"자리표시자 값을 찾을 수 없음: {m.group(1)}")
            return str(cur)
        return _NAME.sub(sub, value)
    if isinstance(value, list):
        return [_render(v, scope) for v in value]
    if isinstance(value, dict):
        return {k: _render(v, scope) for k, v in value.items()}
    return value


def _when(cond, scope):
    """조건 분기: {incident.severity: [high, critical]} 처럼 값(또는 값 목록)과 같을 때만 실행."""
    for path, want in (cond or {}).items():
        cur = scope
        for part in path.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if cur not in (want if isinstance(want, list) else [want]):
            return False
    return True


# ---- 실행 요청·승인·취소 ----------------------------------------------------
def request_run(c, cfg, playbook_id, incident_id, target, actor, actor_type="human"):
    """실행 요청. target = {'agent_id':..., 'src_ip':...} (필요한 플레이북만). 반환: run id."""
    pb = load_playbooks(cfg).get(playbook_id)
    if not pb or pb["_errors"]:
        raise ActionError(f"플레이북을 실행할 수 없습니다: {pb['_errors'] if pb else '없음'}")
    if not c.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone():
        raise ActionError("사건이 없습니다.")
    definition = {k: v for k, v in pb.items() if not k.startswith("_")}
    target = {k: str(v) for k, v in (target or {}).items() if v}
    w = _state.get("wazuh")
    if any(str(s.get("action")).startswith("wazuh.ar.") for s in definition["steps"]):
        why = protected_reason(cfg, target.get("agent_id", ""), target.get("src_ip", ""), w)
        if why:
            auth.audit(c, actor, "soar.blocked", f"incident:{incident_id}", {"playbook": playbook_id, "why": why}, actor_type=actor_type)
            raise ActionError(f"서버 측 차단: {why}")
    tkey, run_id = json.dumps(target, sort_keys=True), None
    c.execute("BEGIN IMMEDIATE")      # 실행과 단계와 기록은 함께 남거나 함께 없다
    try:
        cur = c.execute(
            "INSERT INTO playbook_runs(playbook,incident_id,target,status,params,params_hash,definition,requested_by,"
            "actor_type,created) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (playbook_id, incident_id, tkey, "pending", tkey, _hash(definition, target, tkey),
             json.dumps(definition, ensure_ascii=False), actor, actor_type, now_ms()))
        _take(cur.lastrowid)
        run_id = cur.lastrowid
        for i, s in enumerate(definition["steps"]):
            c.execute("INSERT INTO run_steps(run_id,idx,step_id,action) VALUES (?,?,?,?)",
                      (run_id, i, s["id"], s.get("action") or "approval"))
        auth.audit(c, actor, "soar.request", f"run:{run_id}", {"playbook": playbook_id, "incident": incident_id, "target": target},
                   actor_type=actor_type)
        incidents.tl(c, incident_id, "response", actor, f"플레이북 '{pb.get('name', playbook_id)}' 실행 요청 (#{run_id})", actor_type,
                     ref=f"run:{run_id}")
        c.execute("COMMIT")
    except BaseException as e:
        rollback(c)
        if run_id:
            _take(run_id, -1)
        if isinstance(e, sqlite3.IntegrityError) and not run_id:
            raise ActionError("같은 사건·플레이북·대상의 실행이 이미 진행 중입니다(중복 실행 방지).")
        raise
    _submit(run_id)
    return run_id


def approve(c, run_id, approver, seen_hash, approve_it=True, reason=""):
    run = c.execute("SELECT * FROM playbook_runs WHERE id=?", (run_id,)).fetchone()
    if not run or run["status"] != "waiting_approval":
        raise ActionError("승인 대기 중인 실행이 아닙니다.")
    current = _hash(json.loads(run["definition"]), json.loads(run["params"]), run["target"])
    if seen_hash != run["params_hash"] or current != run["params_hash"]:
        raise ActionError("승인 화면의 내용과 실행 내용이 다릅니다(승인 후 파라미터 변경 불가). 다시 확인하세요.")
    if approve_it and any(isinstance(v, str) for k, v in preview(json.loads(run["definition"]), json.loads(run["params"])).items()
                          if ACTIONS[next(s for s in json.loads(run["definition"])["steps"] if s["id"] == k)["action"]]["permission"] == "approval"):
        raise ActionError("무엇이 실행될지 미리 정해지지 않은 정의라 승인할 수 없습니다. 플레이북을 고친 뒤 다시 요청하세요.")
    now = now_ms()
    c.execute("BEGIN IMMEDIATE")  # 두 사람이 동시에 누르거나 중지와 엇갈려도 먼저 바꾼 한 쪽만 유효하다
    if approve_it:
        _take(run_id)
    try:
        # 거부와 중지는 요청한 사람도 할 수 있다: 실행을 막는 쪽이라 두 번째 눈이 필요하지 않다
        own = approve_it and run["actor_type"] == "human" and run["requested_by"] == approver
        why = auth.self_approval(c, approver) if own else None
        if own and not why:
            raise SelfApproval(auth.SELF_APPROVAL + ".")
        mark = {"self": why} if own else {}
        won = c.execute("UPDATE playbook_runs SET status=? WHERE id=? AND status='waiting_approval'",
                        ("running" if approve_it else "cancelled", run_id)).rowcount
        if not won:
            raise ActionError("다른 사람이 먼저 처리했습니다. 실행 화면을 다시 확인하세요.")
        if approve_it:
            c.execute("UPDATE run_steps SET status='succeeded', response=?, finished=? WHERE run_id=? AND status='waiting_approval'",
                      (json.dumps({"approved_by": approver, "hash": seen_hash, "reason": reason, **mark}, ensure_ascii=False), now, run_id))
            c.execute("UPDATE playbook_runs SET approved_by=?, approved_at=? WHERE id=?", (approver, now, run_id))
        else:
            c.execute("UPDATE run_steps SET status='failed', error=?, finished=? WHERE run_id=? AND status='waiting_approval'",
                      (f"거부: {reason}", now, run_id))
            c.execute("UPDATE run_steps SET status='skipped' WHERE run_id=? AND status='pending'", (run_id,))
            c.execute("UPDATE playbook_runs SET error=?, finished=? WHERE id=?", (f"{approver}가 승인 거부: {reason}", now, run_id))
        auth.audit(c, approver, "soar.approve" if approve_it else "soar.reject", f"run:{run_id}",
                   {"hash": seen_hash, "reason": reason, **mark} if approve_it else {"reason": reason})
        incidents.tl(c, run["incident_id"], "response", approver,
                     f"대응 승인 (#{run_id}{', 요청자 본인' if own else ''})" if approve_it else f"대응 승인 거부 (#{run_id}): {reason}", ref=f"run:{run_id}")
        c.execute("COMMIT")
    except BaseException:
        rollback(c)
        if approve_it:
            _take(run_id, -1)
        raise
    if approve_it:
        _submit(run_id)


def cancel(c, run_id, actor):
    """플레이북 중지. 이미 엔진에 적용된 변경(차단 등)은 제거하지 않는다 — 그것은 만료/롤백의 일이다."""
    run = c.execute("SELECT * FROM playbook_runs WHERE id=?", (run_id,)).fetchone()
    if not run or run["status"] not in ACTIVE:
        raise ActionError("진행 중인 실행이 아닙니다.")
    c.execute("UPDATE playbook_runs SET cancel_requested=1 WHERE id=?", (run_id,))
    # 아직 실행기가 잡고 있지 않을 때만 여기서 끝낸다. 그사이 승인돼 실행 중이면 실행기가 다음 단계 전에 멈춘다
    if c.execute("UPDATE playbook_runs SET status='cancelled' WHERE id=? AND status IN ('waiting_approval','pending')", (run_id,)).rowcount:
        _finish(c, run, "cancelled", f"{actor}가 중지")
    auth.audit(c, actor, "soar.cancel", f"run:{run_id}")


# ---- 실행기 -----------------------------------------------------------------
def _finish(c, run, status, error=None):
    """실행을 끝맺는다. 상태와 기록은 함께 남거나 함께 없다."""
    c.execute("BEGIN IMMEDIATE")
    try:
        _write_end(c, run, status, error)
        c.execute("COMMIT")
    except BaseException:
        rollback(c)
        raise


def _write_end(c, run, status, error=None):
    c.execute("UPDATE run_steps SET status=? WHERE run_id=? AND status IN ('pending','waiting_approval')",
              ("cancelled" if status == "cancelled" else "skipped", run["id"]))
    c.execute("UPDATE playbook_runs SET status=?, error=?, finished=? WHERE id=?", (status, error, now_ms(), run["id"]))
    applied = c.execute("SELECT 1 FROM run_steps WHERE run_id=? AND action='wazuh.ar.firewall_drop' AND response IS NOT NULL", (run["id"],)).fetchone()
    note = " — 이미 요청된 차단은 timeout 만료 전까지 대상에 남아 있을 수 있음" if applied and status != "succeeded" else ""
    incidents.tl(c, run["incident_id"], "response", "soar", f"플레이북 실행 #{run['id']} 종료: {status}"
                 + (f" ({error})" if error else "") + note, "automation", ref=f"run:{run['id']}")
    auth.audit(c, "soar", "soar.finish", f"run:{run['id']}", {"status": status, "error": error}, actor_type="automation")


def _safe_execute(run_id):
    from .webcore import get_db
    try:
        c = get_db()
        try:
            execute(c, _state["cfg"], run_id)
        except Exception as e:  # 실행기 자체 오류도 이력에 남긴다. 여기서도 못 적으면 close_orphans가 끝맺는다
            log.exception("run %s crashed", run_id)
            run = c.execute("SELECT * FROM playbook_runs WHERE id=?", (run_id,)).fetchone()
            if run and run["status"] in ACTIVE:
                c.execute("UPDATE run_steps SET status='failed', error=?, finished=? WHERE run_id=? AND status IN ('running','verifying')",
                          (f"실행기 오류: {type(e).__name__}: {e}"[:300], now_ms(), run_id))
                _finish(c, run, "failed", f"실행기 오류: {type(e).__name__}: {e}")
    finally:
        _take(run_id, -1)


def execute(c, cfg, run_id, sleep=time.sleep):
    run = c.execute("SELECT * FROM playbook_runs WHERE id=?", (run_id,)).fetchone()
    if not run or run["status"] not in ("pending", "running"):
        return
    definition, target = json.loads(run["definition"]), json.loads(run["params"])
    if _hash(definition, target, run["target"]) != run["params_hash"]:
        return _finish(c, run, "failed", "실행 내용이 요청·승인된 내용과 다릅니다(무결성 검사 실패).")
    if not c.execute("UPDATE playbook_runs SET status='running', started=ifnull(started,?) WHERE id=? AND status IN ('pending','running')",
                     (now_ms(), run_id)).rowcount:
        return  # 읽고 나서 바뀌었다(방금 중지됨)
    inc = dict(c.execute("SELECT * FROM incidents WHERE id=?", (run["incident_id"],)).fetchone())
    scope = {"target": target, "incident": inc, "run": {"id": run_id}}
    ctx = {"db": c, "cfg": cfg, "run_id": run_id, "incident_id": run["incident_id"],
           "actor": run["requested_by"], "actor_type": run["actor_type"]}

    def cancelled():
        return c.execute("SELECT cancel_requested FROM playbook_runs WHERE id=?", (run_id,)).fetchone()[0]

    for i, s in enumerate(definition["steps"]):
        st = c.execute("SELECT * FROM run_steps WHERE run_id=? AND idx=?", (run_id, i)).fetchone()
        if st["status"] in ("succeeded", "skipped"):
            continue
        if cancelled():
            return _finish(c, run, "cancelled", "사용자 중지")
        if not _when(s.get("when"), scope):
            c.execute("UPDATE run_steps SET status='skipped', error='조건 불일치(when)', finished=? WHERE id=?", (now_ms(), st["id"]))
            continue
        if s.get("type") == "approval":
            c.execute("UPDATE run_steps SET status='waiting_approval', started=? WHERE id=?", (now_ms(), st["id"]))
            if not c.execute("UPDATE playbook_runs SET status='waiting_approval' WHERE id=? AND cancel_requested=0", (run_id,)).rowcount:
                return _finish(c, run, "cancelled", "사용자 중지")   # 위에서 확인한 뒤에 중지가 들어왔다
            incidents.tl(c, run["incident_id"], "response", "soar", f"플레이북 실행 #{run_id}: 승인 대기", "automation", ref=f"run:{run_id}")
            return
        act = ACTIONS[s["action"]]
        if act["permission"] == "approval" and not c.execute(
                "SELECT approved_by FROM playbook_runs WHERE id=?", (run_id,)).fetchone()[0]:
            return _finish(c, run, "failed", f"{s['id']}: 승인 없이 실행할 수 없는 Action")
        try:
            params = check_params(s["action"], _render(dict(s.get("params") or {}), scope))
        except ActionError as e:
            c.execute("UPDATE run_steps SET status='failed', error=?, finished=? WHERE id=?", (str(e), now_ms(), st["id"]))
            return _finish(c, run, "failed", str(e))
        if not c.execute("UPDATE run_steps SET status='running', request=?, started=? WHERE id=? AND status='pending'",
                         (json.dumps(params, ensure_ascii=False), now_ms(), st["id"])).rowcount:
            return      # 다른 실행기가 이미 이 단계를 시작했다. 두 번 하지 않는다
        resp, err = None, None
        for attempt in range(1 + min(int(s.get("retries", 0)), 2)):  # 재시도 상한 2
            try:
                resp, err = act["execute"](ctx, params), None
                break
            except Exception as e:
                err = f"{type(e).__name__}: {e}"
                if getattr(e, "unknown", False) or act["permission"] == "approval" and not isinstance(e, (ActionError, WazuhError)):
                    break       # 보냈지만 답을 못 받음(또는 뜻밖의 오류): 실행됐을 수 있으므로 다시 보내지 않는다. '결과를 모름'은 보내기 전에 적어 뒀다
                if isinstance(e, ActionError) and "서버 측 차단" in str(e):
                    break
                sleep(2)
                if cancelled():      # 중지한 뒤에는 다시 시도하지 않는다
                    break
        if err:
            c.execute("UPDATE run_steps SET status='failed', error=?, finished=? WHERE id=?", (err, now_ms(), st["id"]))
            stop = cancelled()
            return _finish(c, run, "cancelled" if stop else "failed", f"{'사용자 중지, ' if stop else ''}{s['id']}: {err}")
        c.execute("UPDATE run_steps SET response=? WHERE id=?", (json.dumps(resp, ensure_ascii=False, default=str), st["id"]))
        if act.get("verify"):
            c.execute("UPDATE run_steps SET status='verifying' WHERE id=?", (st["id"],))
            c.execute("UPDATE playbook_runs SET status='verifying' WHERE id=?", (run_id,))
            deadline = time.time() + int(s.get("verify_timeout", act.get("verify_timeout", 30)))
            ok, msg = False, ""
            while True:
                ok, msg = act["verify"](ctx, params, resp)
                if ok or time.time() >= deadline:
                    break
                if cancelled():
                    c.execute("UPDATE run_steps SET status='cancelled', verification=?, finished=? WHERE id=?",
                              ("검증 중 중지됨: " + msg, now_ms(), st["id"]))
                    return _finish(c, run, "cancelled", "검증 중 사용자 중지")
                sleep(2)
            c.execute("UPDATE run_steps SET status=?, verification=?, finished=? WHERE id=?",
                      ("succeeded" if ok else "failed", msg, now_ms(), st["id"]))
            if not ok:  # 검증하지 못한 대응은 성공이 아니다
                return _finish(c, run, "failed", f"{s['id']}: 검증 실패 — {msg}")
            c.execute("UPDATE playbook_runs SET status='running' WHERE id=?", (run_id,))
        else:
            c.execute("UPDATE run_steps SET status='succeeded', finished=? WHERE id=?", (now_ms(), st["id"]))
    _finish(c, run, "succeeded")


def _interrupt(c, why, free_only=False):
    """돌고 있다고 적힌 실행을 중단으로 끝맺는다. free_only면 이 프로세스가 맡고 있는 것은 두는데, 목록을 읽은 뒤에 승인되어 막 맡은 것도 있으므로 쓰기 잠금 안에서 다시 본다."""
    n, going = 0, "SELECT * FROM playbook_runs WHERE status IN ('pending','running','verifying')"
    for (run_id,) in c.execute(going.replace("*", "id")).fetchall():
        c.execute("BEGIN IMMEDIATE")
        try:
            run = c.execute(going + " AND id=?", (run_id,)).fetchone()
            with _live_lock:
                held = free_only and run_id in _live
            if run and not held:
                # v1.3.1까지는 보내기 전에 적어 두지 않았다. 그 판이 차단하던 도중에 올렸으면 응답이 비어 있어도 보냈을 수 있다
                c.execute("UPDATE run_steps SET response=? WHERE run_id=? AND status='running' AND response IS NULL AND action='wazuh.ar.firewall_drop'",
                          (json.dumps({"result": "unknown"}), run_id))
                c.execute("UPDATE run_steps SET status='failed', error=? WHERE run_id=? AND status IN ('running','verifying')", (why, run_id))
                _write_end(c, run, "interrupted", f"{why} — 대상의 실제 상태를 다시 확인해야 함")
                n += 1
            c.execute("COMMIT")
        except BaseException:
            rollback(c)
            raise
    return n


def mark_interrupted(c):
    """서비스 시작 시: 실행 중이던 작업을 interrupted로. 자동 재실행하지 않는다(승인 대기는 그대로 둔다)."""
    return _interrupt(c, "서비스 재시작으로 중단됨")


def on_incident_created(c, incident_id):
    """자동화 규칙: trigger.on=incident_created 이고 when 조건이 맞는 플레이북을 실행 요청(actor=automation).
    승인이 필요한 단계는 여기서도 승인 대기에서 멈춘다."""
    cfg = _state["cfg"]
    inc = dict(c.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone())
    for pb in load_playbooks(cfg).values():
        trig = pb.get("trigger") or {}
        if pb["_errors"] or trig.get("on") != "incident_created" or not _when(trig.get("when"), {"incident": inc}):
            continue
        if any(str(s.get("action")).startswith("wazuh.ar.") for s in pb["steps"]):
            continue  # 대상이 필요한 대응은 자동 트리거하지 않는다(사람이 대상을 지정)
        try:
            request_run(c, cfg, pb["id"], incident_id, {}, "automation", "automation")
        except ActionError as e:
            log.warning("auto playbook %s for incident %s: %s", pb["id"], incident_id, e)
        except sqlite3.Error:
            raise
        except Exception:      # 플레이북 하나의 문제로 뒤의 플레이북과 AI 분석까지 멈추지 않는다
            log.exception("auto playbook %s for incident %s failed", pb["id"], incident_id)


def start(state):
    from .webcore import cfg, get_db
    import sys
    _state.update(cfg=cfg, wazuh=state.get("wazuh"))
    state["soar_mod"] = sys.modules[__name__]
    n = mark_interrupted(get_db())
    if n:
        log.warning("%d run(s) marked interrupted", n)

    def loop():
        while True:
            time.sleep(15)
            try:
                close_orphans(get_db())
                watch_unblocks(get_db())
            except Exception:
                log.exception("response watch failed")
    threading.Thread(target=loop, daemon=True, name="soar-watch").start()
