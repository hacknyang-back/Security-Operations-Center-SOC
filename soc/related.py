"""사건의 관련 로그 찾기: 어떤 로그가 '같은 사건'인가를 정하는 한 곳. 증거 보강(soar)과 상관분석(correlate)이 함께 쓴다.

이름만 같은 것은 근거가 아니다. root·admin 같은 계정은 어느 노드에나 있어서, 이름으로 묶으면 상관없는 노드의 로그가 섞인다.
그래서 증거 한 건마다 (노드, 계정, 주소, 시각)을 따로 기억하고, 아래로 이어지는 로그만 붙인다.
  SOURCE   같은 상대 주소, 같은 시간대. 노드는 달라도 된다(한 출발지가 여러 노드를 두드리는 공격)
  ACCOUNT  같은 노드의 같은 계정, 같은 시간대
  ONWARD   침입당한 노드의 주소에서 다른 노드로 간 접속의 경보, 침입한 시각부터(노드에서 노드로 옮겨 가는 공격)
  INBOUND  출발지가 우리 노드이거나 큰 경보가 난 노드일 때, 그 노드로 먼저 들어온 로그인(한 단계 앞)
'시간대'는 사건의 처음부터 끝까지가 아니라 그 근거가 된 로그의 앞뒤 N분이다. 사건이 며칠 이어져도 빈 시간의 로그는 붙지 않는다."""
import collections
import ipaddress

from . import incidents, store
from .normalize import _column, fields, loads
from .store import is_local, node, per_node

NOTE = "enrich.search"                 # 증거의 추가 사유(note) 앞머리. 조회로 붙인 증거는 다음 조회의 근거로 쓰지 않는다
SOURCE, ACCOUNT, ONWARD, INBOUND, NODE = "같은 상대 주소", "같은 노드의 같은 계정", "침입한 노드에서 이어진 접속", "먼저 들어온 로그인", "같은 노드"
HOP_NOTE = "사건에 연결된 노드의 주소에서 왔다고 기록된 로그인 성공(노드 사이 이동)"      # 상관분석이 붙인 이동(correlate.Hops)
DEPTH = 3                              # 노드에서 노드로 옮겨 간 단계를 어디까지 따라가는가
LOOKUPS = 400                          # 이유마다 조회하는 (근거, 시간대) 수의 상한. 넘으면 결과에 적는다. 이유마다 따로 세므로 한쪽이 많아도 다른 쪽이 굶지 않는다
AUTH_FAIL = ("authentication_failed", "authentication_failures", "invalid_login", "win_authentication_failed")
# 레벨이 높아도 침입의 흔적이 아닌 것: 설정·취약점 점검, 파일·패키지 변경 알림, 밖에서 두드려 본 기록. 업데이트나 점검 한 번에 관리자의 평소 이동이 사건에 끌려온다
NOT_ENTRY = {"sca", "vulnerability-detector", "syscheck", "dpkg", "yum", "config_changed", "web", "recon", "web_scan", "attack_attempt"}
# Wazuh 40112 "여러 번 실패한 뒤 성공"은 그 로그인의 원래 규칙(5715 등) 대신 나오고, 그룹에 authentication_success가 없다
SUCCESS_RULES = ("40112",)
_ONLY_ALERTS = " AND e.kind='alert'"
_ONLY_LOGINS = _ONLY_ALERTS + " AND (e.rule_groups LIKE '%,authentication_success,%' OR e.rule_id='40112') AND e.src_ip IS NOT NULL"


def groups(a):
    return (a["rule_groups"] or "").strip(",").split(",")


def is_fail(a):
    return any(g in AUTH_FAIL for g in groups(a))


def is_success(a):
    return a["rule_id"] in SUCCESS_RULES or "authentication_success" in groups(a) and not is_fail(a)


def is_login(a):
    """다른 곳에서 이 노드로 들어온 로그인 성공인가. 출발지가 없는 것(cron·콘솔의 세션)은 들어온 것이 아니다."""
    return a["kind"] == "alert" and is_success(a) and bool(a["src_ip"]) and not is_local(a["src_ip"])


def is_breach(a):
    """로그인이 아니어도 이 노드가 뚫렸다고 볼 만한 경보인가(level 12 이상의 고위험)."""
    return a["kind"] == "alert" and (a["rule_level"] or 0) >= 12 and not is_fail(a) and not NOT_ENTRY & set(groups(a))


def is_entry(a):
    return is_login(a) or is_breach(a)


def entered(a, addr):
    """이 경보로 뚫렸다고 볼 노드들. 네트워크 감시 장비의 경보(출발지·목적지가 모두 다른 곳)는 알린 장비가 아니라 목적지가 당한 것이다."""
    if not is_entry(a):
        return []
    key = node(a)[0]
    if not is_login(a) and a["src_ip"] and a["dst_ip"] and not any(key in addr.get(a[x], ()) or is_local(a[x]) for x in ("src_ip", "dst_ip")):
        # 목적지를 모르면: 우리 노드가 바깥으로 낸 경보면 그 노드, 아니면 알린 에이전트 자신(주소가 여럿인 노드의 다른 주소일 수 있다).
        # 장비와 네트워크 감시 프로그램이 알린 것은 남의 일이다
        own = key and not key.startswith("000@") and not {"ids", "suricata", "snort", "firewall"} & set(groups(a))
        return sorted(addr.get(a["dst_ip"]) or addr.get(a["src_ip"]) or ([key] if own else []))
    return [key] if key else []


def owners(addr, ip):
    """그 주소를 쓰는 우리 노드. 같은 때에 두 에이전트가 같은 주소를 쓰면(NAT, 컨테이너) 누구의 접속인지 알 수 없으므로 이동을 잇지 않는다.
    한 노드가 에이전트와 Syslog로 함께 보내면 키가 둘이지만 같은 노드다."""
    return () if ip in addr.unclear else addr.get(ip, ())


def known_nodes(wazuh, cfg):
    """Manager가 아는 노드의 주소. Manager 자신의 주소는 로그에 적히지 않아 설정에서 가져온다."""
    return [*(wazuh.agents if wazuh else ()), {"id": "000", "ip": (cfg.get("web") or {}).get("advertise_ip")}]


def _everyone(ip):
    """모두에게 보내는 주소(브로드캐스트·멀티캐스트). 같다고 상대가 같은 것이 아니다."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_multicast or str(a) == "255.255.255.255"


def _merge(spans):
    """겹치거나 닿는 시간대를 합친다."""
    out = []
    for lo, hi in sorted(map(tuple, spans)):
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out


def seeds(c, iid):
    """이 사건의 근거가 되는 증거. 조회로 붙인 것은 뺀다: 넣으면 실행할 때마다 한 다리씩 더 건너가 결국 전부 이어진다."""
    out = []
    for e in c.execute("SELECT snapshot, event_ts, kind, note FROM evidence WHERE incident_id=? AND ifnull(note,'') NOT LIKE ? ORDER BY id", (iid, NOTE + "%")):
        j = loads(e["snapshot"])
        f, rule = fields(j), j.get("rule") if isinstance(j.get("rule"), dict) else {}
        g, level = rule.get("groups"), rule.get("level")
        out.append({**{k: _column(f[k]) for k in ("agent_id", "agent_name", "agent_ip", "location", "src_ip", "dst_ip")}, "ts": e["event_ts"], "kind": e["kind"],
                    "rule_id": str(rule.get("id")), "hop": e["note"] == HOP_NOTE,
                    "users": {_column(u) for u in incidents.users_of(j, f)},      # sudo·su는 실행한 쪽과 대상이 함께 있다
                    "rule_level": level if isinstance(level, int) else 0, "rule_groups": "," + ",".join(map(str, g)) + "," if isinstance(g, list) else ""})
    return out


class _Search:
    """한 번의 조회. found는 {uid: (이유, 행)}이고 이미 연결된 증거는 넣지 않는다. 이미 연결된 것도 이동 경로를 잇는 데는 쓴다."""

    def __init__(self, c, iid, window_ms, limit):
        self.c, self.iid, self.window, self.limit = c, iid, window_ms, limit
        self.found, self.used = {}, collections.Counter()
        self.generic = c.execute(
            "SELECT 1 FROM incidents WHERE id=? AND corr_rule='high_severity'", (iid,)).fetchone()

    def look(self, why, cond, params, spans, extra=""):
        if self.generic and why in (INBOUND, ONWARD):
            # Do not reconstruct the competing login chain that live correlation
            # kept separate. The same UID on a replaced DB is not proof.
            cond += """ AND NOT EXISTS (
                SELECT 1 FROM evidence v JOIN incidents i ON i.id=v.incident_id
                WHERE v.event_ts=e.ts AND v.event_uid=e.uid AND v.snapshot=e.raw
                  AND i.corr_rule='auth_fail_then_success' AND v.actor_type='automation'
                  AND i.is_test=0 AND i.status!='closed')"""
        rows = []
        for lo, hi in _merge(spans):
            self.used[why] += 1
            if self.used[why] > LOOKUPS:
                break
            rows += store.related(self.c, self.iid, cond, params, lo, hi, self.limit, extra)
        for r in rows:
            if not r["have"]:
                self.found.setdefault(r["uid"], (why, r))
        return rows

    def around(self, ts):
        return ts - self.window, ts + self.window

    def inbound(self, targets, addr):
        """{노드: [시각]}의 각 노드에 그 직전에 들어온 로그인과, 그 로그인의 출발지가 그 노드에 남긴 기록. 그 출발지도 우리 노드면 한 단계 더 앞으로."""
        logins = []
        for _ in range(DEPTH):
            nxt = collections.defaultdict(list)
            for key, times in targets.items():
                if not key:
                    continue
                cond, params = store.node_cond(key)
                came = collections.defaultdict(list)
                for r in self.look(INBOUND, cond, params, [(t - self.window, t) for t in times], _ONLY_LOGINS):
                    if is_login(r) and key not in addr.get(r["src_ip"], ()):
                        came[r["src_ip"]].append(r["ts"])
                        logins.append(r)
                for src, ts in came.items():
                    self.look(INBOUND, f"{cond} AND src_ip IN (?,?)", params + store.spellings(src), [(t - self.window, t) for t in ts], _ONLY_ALERTS)
                    for k in owners(addr, src):
                        nxt[k] += ts
            if not nxt:
                break
            targets = nxt
        return logins

    def onward(self, entries, addr):
        """entries: [(노드, 시각)]. 뚫린 노드의 주소에서 다른 노드로 간 접속의 경보. 거기서도 로그인에 성공했으면 그 노드에서 다시 이어 간다."""
        own = {k: ip for ip in addr for k in owners(addr, ip)}
        own = {k: [ip for ip in addr if k in owners(addr, ip)] for k in own}
        done = collections.defaultdict(list)       # {노드: 이미 본 시간대}
        for _ in range(DEPTH):
            todo = collections.defaultdict(list)
            for key, ts in entries:
                if key in own and not any(lo <= ts and ts + self.window <= hi for lo, hi in done[key]):
                    todo[key].append((ts, ts + self.window))
            entries = []
            for key, spans in todo.items():
                done[key] = _merge(done[key] + spans)
                cond, params = store.node_cond(key)
                for ip in own[key]:
                    entries += [(node(r)[0], r["ts"]) for r in self.look(ONWARD, f"src_ip IN (?,?) AND NOT ({cond})", store.spellings(ip) + params, spans, _ONLY_ALERTS) if is_login(r)]
            if not entries:
                return


def find(c, iid, window_ms, by, limit, agents=()):
    """사건과 관련된 로그를 찾는다. 반환: ({uid: 이유}, 정보). 무엇을 먼저 고르는지는 _pick을 본다."""
    base = seeds(c, iid)
    if not base:      # 증거 없이 만든 사건
        return {}, {"matched": 0, "nodes": 0, "elsewhere": [], "cut": False}
    first, last = min(s["ts"] for s in base) - window_ms, max(s["ts"] for s in base) + window_ms
    addr = store.node_addresses(c, first, last, agents)     # {주소: {노드 키}}
    for s in base:      # 로그가 보존 기간이 지나 지워졌어도 증거에는 노드의 주소가 남아 있다
        if s["agent_ip"] and not is_local(s["agent_ip"]) and s["agent_id"] not in (None, "000"):
            addr.add(s["agent_ip"], s["agent_id"], s["agent_name"])
    s_ = _Search(c, iid, window_ms, limit)
    users = collections.defaultdict(list)
    for s in sorted(base, key=lambda s: (not is_success(s), not is_entry(s))):      # 로그인에 성공한 계정부터: 실패한 이름을 수백 개 쏟아 조회 상한을 채우지 못하게
        key, cond, params = node(s)
        if "host" in by:
            users[key, None, cond, tuple(params)].append(s_.around(s["ts"]))
        if "user" in by:
            for u in s["users"]:
                users[key, u, cond, tuple(params)].append(s_.around(s["ts"]))
    if "ip" in by:
        entries, targets = [], collections.defaultdict(list)
        peer, local, hot = collections.defaultdict(list), {}, set()
        for s in base:
            if s["hop"]:      # 이동으로 붙인 로그인은 다시 근거로 삼지 않는다. 아래에서 처음 침입한 곳부터 다시 이어 가며 지나간다
                continue
            key, cond, params = node(s)
            for k in entered(s, addr):
                entries.append((k, s["ts"]))
                if is_breach(s) and not is_login(s):
                    targets[k].append(s["ts"])
            for col in ("src_ip", "dst_ip"):
                ip = s[col]
                if not ip or _everyone(ip):
                    continue
                if per_node(ip):
                    local.setdefault((key, ip), (cond, params, []))[2].append(s_.around(s["ts"]))
                elif key in addr.get(ip, ()):      # 자기 노드의 주소: 상대가 아니다
                    continue
                elif col == "src_ip":
                    peer[ip, True].append(s_.around(s["ts"]))
                    if is_entry(s):
                        hot.add(ip)
                    for k in owners(addr, ip):
                        targets[k].append(s["ts"])
                elif ip not in addr:      # 목적지가 우리 노드면 그 노드의 모든 통신이 걸린다. 상대(출발지) 쪽으로만 찾는다
                    peer[ip, False].append(s_.around(s["ts"]))
        for (ip, src), spans in sorted(peer.items(), key=lambda kv: (kv[0][0] not in hot, -len(kv[1]))):
            # 목적지였던 바깥 주소는 공격자의 서버일 수도, 모두가 쓰는 DNS일 수도 있어 경보만 본다. 우리 노드(에이전트)가 출발지면 그 노드가 건 접속의 경보만 본다
            agent = any(not k.startswith("000@") for k in addr.get(ip, ()))
            extra = "" if src and not agent else _ONLY_ALERTS
            rows = s_.look(SOURCE, "src_ip IN (?,?)", store.spellings(ip), spans, extra)
            if src and not agent:      # 우리 노드가 출발지면 평소의 배포·백업 로그인도 섞인다. 그 노드가 뚫린 증거가 있으면 onward가 이어 간다
                entries += [(node(r)[0], r["ts"]) for r in rows if is_login(r)]
            if not agent:
                s_.look(SOURCE, "dst_ip IN (?,?)", store.spellings(ip), spans, extra)
        for (_, ip), (cond, params, spans) in local.items():
            s_.look(SOURCE, f"{cond} AND src_ip=?", params + [ip], spans)
        entries += [(node(r)[0], r["ts"]) for r in s_.inbound(targets, addr)]
        s_.onward(entries, addr)
    for (_, user, cond, params), spans in users.items():
        s_.look(ACCOUNT if user else NODE, cond + (" AND user=?" if user else ""), [*params] + ([user] if user else []), spans)
    info = {"cut": any(n > LOOKUPS for n in s_.used.values()), "elsewhere": []}
    if "user" in by:      # 붙이지 않은 것도 숨기지 않는다: 이름만 같은 기록이 다른 노드에 몇 건 있었는지 알린다
        seen = {node(r)[0] for _, r in s_.found.values()} | {node(s)[0] for s in base}
        for u in sorted({u for s in base for u in s["users"]})[:20]:
            others = [n for k, n in store.user_nodes(c, u, first, last) if k not in seen]
            if others:
                info["elsewhere"].append({"user": u, "nodes": len(others), "logs": sum(others)})
    picked = _pick(s_.found, limit)
    info.update(matched=len(s_.found), nodes=len({node(s_.found[u][1])[0] for u in picked}))
    return {u: s_.found[u][0] for u in picked}, info


def _pick(found, limit):
    """limit건을 고른다. 먼저 공격의 길을 보여 주는 것(노드 사이 이동, 먼저 들어온 로그인, 같은 출발지의 로그인 성공), 다음은 level 7 이상, 그다음이 나머지다.
    각 단계 안에서는 노드마다 번갈아 한 건씩 고른다: 한 노드의 로그가 쏟아져도 다른 노드의 몇 건이 밀려나지 않는다.
    노드 안에서는 규칙 종류마다 최신 것부터 번갈아(nth) 고른다."""
    steps = [collections.defaultdict(list) for _ in range(3)]
    for uid, (why, r) in found.items():
        path = why in (ONWARD, INBOUND) or why == SOURCE and is_success(r)
        step = 0 if path and is_success(r) else 1 if path or (r["rule_level"] or 0) >= 7 and r["kind"] == "alert" else 2
        steps[step][node(r)[0]].append((r["nth"], r["kind"] != "alert", -(r["rule_level"] or 0), -r["ts"], uid))
    out = []
    for per in steps:
        queues = [collections.deque(x[-1] for x in v) for v in sorted(map(sorted, per.values()))]
        while queues and len(out) < limit:
            for q in queues:
                out.append(q.popleft())
            queues = [q for q in queues if q]
    return out[:limit]
