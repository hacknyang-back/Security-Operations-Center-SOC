"""사건의 관련 로그 찾기(related.py)와 노드 사이 이동(correlate.follow_hop).
지켜야 할 것 둘: (1) 이름만 같은 다른 노드의 로그는 붙지 않는다 (2) 여러 노드에 걸친 진짜 공격은 이어진다."""
import json

import pytest

from soc import config, correlate, db, incidents, related, soar, store
from soc.normalize import INSERT_SQL, normalize

FAIL, OK, SESSION = ["syslog", "sshd", "authentication_failed"], ["syslog", "sshd", "authentication_success"], ["pam", "syslog"]
S = "203.0.113.7"                                   # 바깥의 공격자
ADDR = {"001": "10.0.0.1", "002": "10.0.0.2", "003": "10.0.0.3", "004": "10.0.0.4"}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    ev = db.init_events(str(tmp_path / "events.db"))
    c = db.open_soc(str(tmp_path / "soc.db"), str(tmp_path / "events.db"))
    correlate.run_once(c)
    monkeypatch.setattr(soar, "_state", {})
    n = [0]

    def log(node, minute, groups, ip=None, user="root", rule="5716", level=5, kind="alert", device=None, agent=None, **data):
        """한 줄을 넣는다. minute는 분(소수 가능). device를 주면 에이전트 없이 Syslog로 보낸 장비다."""
        n[0] += 1
        sec = int(minute * 60)
        j = {"timestamp": f"2026-12-10T{10 + sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}.000+0000", "id": f"r.{n[0]}",
             "agent": agent if agent is not None else {"id": "000", "name": "soc"} if device or node == "000" else {"id": node, "name": f"node-{node}", "ip": ADDR[node]},
             "rule": {"id": rule, "level": level, "description": "d", "groups": groups}, "location": device or "/var/log/auth.log",
             "data": {k: v for k, v in (("srcip", ip), ("dstuser", user), *data.items()) if v}, "full_log": f"line {n[0]}"}
        if kind == "event":
            del j["rule"]
        ev.execute(INSERT_SQL, normalize(json.dumps(j), kind, 1, n[0], db.now_ms()))
        return ("a:" + j["id"]) if kind == "alert" else ev.execute("SELECT uid FROM events ORDER BY id DESC LIMIT 1").fetchone()[0]

    def enrich(iid, by=("ip", "user"), limit=50, minutes=30, cfg=config.DEFAULTS):
        ctx = {"db": c, "cfg": cfg, "run_id": 1, "incident_id": iid, "actor": "automation", "actor_type": "automation"}
        p = {"window_minutes": minutes, "by": list(by), "limit": limit}
        r = soar._enrich_search(ctx, p)
        return r, soar._enrich_verify(ctx, p, r)

    def attached(iid):
        return {r["event_uid"]: r["note"] for r in c.execute("SELECT event_uid, note FROM evidence WHERE incident_id=?", (iid,))}
    return c, log, enrich, attached


def brute(log, node, start, ip=S, user="root", n=5):
    return [log(node, start + i / 60, FAIL, ip=ip, user=user) for i in range(n)]


def incident(c, rule="auth_bruteforce"):
    correlate.run_once(c)
    # 두드리던 출발지가 로그인까지 하면 그 사건의 이름이 '실패 뒤 성공'으로 바뀐다. 같은 사건이므로 함께 찾는다
    names = (rule, "auth_fail_then_success" if rule == "auth_bruteforce" else rule)
    return c.execute("SELECT id FROM incidents WHERE corr_rule IN (?,?) ORDER BY id DESC", names).fetchone()[0]


# ---- 이름만 같은 로그는 붙지 않는다 ------------------------------------------
def test_same_user_name_on_an_unrelated_node_is_not_attached(lab):
    """v1.1.2까지: 001에서 일어난 사건에 002의 root cron 기록이 '관련 로그'로 섞였다."""
    c, log, enrich, attached = lab
    brute(log, "001", 10)
    here = log("001", 12, SESSION, rule="5501", level=3)
    other = [log("002", 11 + i, SESSION, rule="5501", level=3) for i in range(6)]
    iid = incident(c)
    r, (ok, text) = enrich(iid)
    got = attached(iid)
    assert here in got and got[here].endswith(related.ACCOUNT)
    assert not set(other) & set(got)
    assert ok and "root 1개 노드 6건" in text      # 붙이지 않은 것도 숨기지 않고 알린다


def test_same_node_but_another_time_is_not_attached(lab):
    """사건의 처음~끝이 아니라 근거가 된 로그의 앞뒤만 본다: 세 시간 이어진 사건의 빈 시간에 있던 기록은 상관없는 것이다."""
    c, log, enrich, attached = lab
    brute(log, "001", 0)
    iid = incident(c)
    late = log("001", 180, FAIL, ip=S)
    incidents.add_evidence(c, iid, [late], "guru")
    middle, near = log("001", 90, SESSION, rule="5501", level=3), log("001", 170, SESSION, rule="5501", level=3)
    same_ip_middle = log("001", 91, FAIL, ip=S)
    enrich(iid)
    assert near in attached(iid) and not {middle, same_ip_middle} & set(attached(iid))


def test_loopback_is_not_a_shared_source(lab):
    """127.0.0.1은 노드마다 있다. 두 노드의 실패를 한 사건으로 세지도, 서로의 관련 로그로 붙이지도 않는다."""
    c, log, enrich, attached = lab
    brute(log, "001", 10, ip="127.0.0.1", n=3)
    brute(log, "002", 10, ip="127.0.0.1", n=3)
    correlate.run_once(c)
    assert c.execute("SELECT count(*) FROM incidents").fetchone()[0] == 0          # 3 + 3은 5가 아니다
    brute(log, "001", 11, ip="127.0.0.1", n=2)
    iid = incident(c)
    enrich(iid)
    assert {u for u, in c.execute("SELECT DISTINCT ev_host(snapshot) FROM evidence")} == {"node-001"}


def test_syslog_devices_without_an_agent_are_separate_nodes(lab):
    """에이전트 없는 장비는 번호가 모두 000이다. 번호만 보면 장비들이 한 노드가 된다."""
    c, log, enrich, attached = lab
    a = [log("000", 10 + i / 60, FAIL, user="admin", device="10.9.0.1") for i in range(5)]
    b = [log("000", 10 + i, SESSION, user="admin", device="10.9.0.2", rule="5501", level=3) for i in range(3)]
    mine = log("000", 12, SESSION, user="admin", device="10.9.0.1", rule="5501", level=3)
    iid = incident(c)
    enrich(iid)
    assert set(attached(iid)) == {*a, mine} and not set(b) & set(attached(iid))


def test_running_twice_does_not_walk_further_and_further(lab):
    """조회로 붙인 증거를 다시 근거로 쓰면, 실행할 때마다 한 다리씩 건너가 상관없는 로그까지 이어진다."""
    c, log, enrich, attached = lab
    brute(log, "001", 10)
    log("001", 35, OK, ip="198.51.100.20", user="root", rule="5715", level=3)     # 같은 노드·계정이라 붙는다
    far = log("002", 40, OK, ip="198.51.100.20", user="kim", rule="5715", level=3)  # 그 로그인의 출발지가 다른 노드에 남긴 것
    iid = incident(c)
    first, _ = enrich(iid)
    again, _ = enrich(iid)
    assert first["added"] == 1 and again["added"] == 0 and far not in attached(iid)


# ---- 여러 노드에 걸친 공격은 이어진다 ----------------------------------------
def test_one_source_attacking_several_nodes_is_connected(lab):
    c, log, enrich, attached = lab
    brute(log, "001", 10)
    b = [log("002", 12, FAIL, ip=S, user="kim"), log("003", 14, OK, ip=S, user="lee", rule="5715", level=3)]
    flow = log("004", 15, [], ip="10.0.0.4", user=None, kind="event", dstip=S)      # 다른 노드가 공격자의 주소로 되돌아 나간 통신
    iid = incident(c)
    enrich(iid)
    assert {*b, flow} <= set(attached(iid)) and attached(iid)[flow].endswith(related.SOURCE)


def test_a_noisy_node_does_not_push_out_the_other_nodes(lab):
    """v1.1.2까지: 최신 50건만 골라서, 로그가 많은 노드 하나가 다른 노드의 몇 건을 밀어냈다."""
    c, log, enrich, attached = lab
    brute(log, "001", 10)
    few = [log("002", 11, FAIL, ip=S, user="kim"), log("003", 12, OK, ip=S, user="lee", rule="5715", level=3)]
    rare = log("001", 11, ["web", "attack"], ip=S, user=None, rule="31106", level=6)
    for i in range(300):
        log("001", 15 + i / 60, ["web"], ip=S, user=None, rule="31101", level=5)
    iid = incident(c)
    r, (_, text) = enrich(iid)
    assert {*few, rare} <= set(attached(iid)) and r["added"] == 50 and "노드별로 고르게" in text


def test_attack_that_moves_from_node_to_node_is_followed(lab):
    """바깥 → 001 → 002 → 003. 노드를 옮길 때마다 출발지 주소와 계정이 바뀐다."""
    c, log, enrich, attached = lab
    brute(log, "001", 10, n=3)
    entry = log("001", 11, OK, ip=S, rule="5715", level=3)
    hop1 = log("002", 15, OK, ip=ADDR["001"], user="deploy", rule="5715", level=3)
    hop2_fail = log("003", 20, FAIL, ip=ADDR["002"], user="oracle")
    hop2 = log("003", 21, OK, ip=ADDR["002"], user="oracle", rule="5715", level=3)
    before = log("004", 5, OK, ip=ADDR["001"], user="backup", rule="5715", level=3)      # 침입보다 먼저 001에서 나간 접속
    unrelated = log("004", 22, OK, ip="10.0.0.99", user="deploy", rule="5715", level=3)  # 이름만 같다
    correlate.run_once(c, limit=4)                                                        # 001까지만 들어온 때: 이동은 아직 없다
    iid = c.execute("SELECT id FROM incidents WHERE corr_rule='auth_fail_then_success'").fetchone()[0]
    assert set(attached(iid)) >= {entry} and hop1 not in attached(iid)
    enrich(iid)
    got = attached(iid)
    assert {hop1, hop2_fail, hop2} <= set(got) and got[hop1].endswith(related.ONWARD)
    assert not {before, unrelated} & set(got)


def test_movement_that_arrives_after_the_enrichment_joins_the_incident(lab):
    """자동 증거 보강은 사건이 생긴 직후 한 번 돈다. 그 뒤에 일어난 이동은 상관분석이 이어 붙인다."""
    c, log, enrich, attached = lab
    brute(log, "001", 10, n=3)
    log("001", 11, OK, ip=S, rule="5715", level=3)
    iid = incident(c, "auth_fail_then_success")
    enrich(iid)
    hop1 = log("002", 15, OK, ip=ADDR["001"], user="deploy", rule="5715", level=3)
    correlate.run_once(c)
    hop2 = log("003", 30, OK, ip=ADDR["002"], user="oracle", rule="5715", level=3)
    late = log("004", 90, OK, ip=ADDR["001"], user="deploy", rule="5715", level=3)        # 침입한 지 한 시간이 넘었다
    correlate.run_once(c)
    got = attached(iid)
    assert got[hop1] == got[hop2] == related.HOP_NOTE and late not in got
    assert c.execute("SELECT count(*) FROM timeline WHERE incident_id=? AND body=?", (iid, related.HOP_NOTE)).fetchone()[0] == 2


def test_an_ordinary_login_on_the_attacked_node_does_not_drag_in_the_admins_other_logins(lab):
    c, log, enrich, attached = lab
    brute(log, "001", 10)                                                                 # 실패만 했다: 침입하지 못했다
    admin = log("001", 12, OK, ip="10.0.0.99", user="root", rule="5715", level=3)         # 관리자의 평소 로그인(같은 노드·계정이라 붙는다)
    iid = incident(c)
    enrich(iid)
    onward = log("002", 13, OK, ip=ADDR["001"], user="root", rule="5715", level=3)        # 관리자가 001을 거쳐 002로 갔다
    correlate.run_once(c)
    enrich(iid)
    assert admin in attached(iid) and onward not in attached(iid)


def test_incident_seen_first_on_the_second_node_leads_back_to_the_first(lab):
    """002에서 만들어진 사건의 출발지가 우리 노드 001이면, 누가 001에 먼저 들어왔는지까지 찾는다."""
    c, log, enrich, attached = lab
    quiet = [log("001", 5, FAIL, ip=S, user="web"), log("001", 6, OK, ip=S, user="web", rule="5715", level=3)]    # 기준에 못 미쳐 사건이 되지 않았다
    after = log("001", 25, OK, ip="10.0.0.99", user="kim", rule="5715", level=3)          # 공격이 끝난 뒤의 로그인
    brute(log, "002", 10, ip=ADDR["001"], user="deploy")
    iid = incident(c)
    enrich(iid)
    got = attached(iid)
    assert set(quiet) <= set(got) and after not in got and got[quiet[1]].endswith(related.INBOUND)


def test_traffic_of_our_own_node_is_not_pulled_in_as_a_destination(lab):
    """침입 탐지 경보의 목적지는 우리 노드다. 그 주소로 온 모든 통신이 관련 로그인 것은 아니다."""
    c, log, enrich, attached = lab
    ids = log("001", 10, ["ids"], ip=S, user=None, rule="86601", level=12, dstip=ADDR["002"])
    other = [log("001", 11, [], ip="198.51.100.80", user=None, kind="event", dstip=ADDR["002"]) for _ in range(3)]
    iid = incident(c, "high_severity")
    enrich(iid)
    assert ids in attached(iid) and not set(other) & set(attached(iid))


def test_shared_outside_destination_attaches_alerts_only(lab):
    """목적지였던 바깥 주소는 공격자의 서버일 수도, 모두가 쓰는 DNS일 수도 있다. 다른 노드의 경보는 붙이고 단순 통신 기록은 붙이지 않는다."""
    c, log, enrich, attached = lab
    log("001", 10, ["ids"], ip=ADDR["001"], user=None, rule="86601", level=12, dstip="198.51.100.53")
    plain = log("002", 11, [], ip=ADDR["002"], user=None, kind="event", dstip="198.51.100.53")
    alarm = log("003", 12, ["ids"], ip=ADDR["003"], user=None, rule="86601", level=7, dstip="198.51.100.53")
    iid = incident(c, "high_severity")
    enrich(iid)
    assert alarm in attached(iid) and plain not in attached(iid)


# ---- 경계 --------------------------------------------------------------------
def test_incident_without_evidence_and_twins(lab):
    c, log, enrich, attached = lab
    iid = incidents.create(c, "직접 만든 사건", "manual", "guru")
    r, (ok, _) = enrich(iid)
    assert ok and r["added"] == 0
    uid = log("001", 10, FAIL, ip=S)
    incidents.add_evidence(c, iid, [uid], "guru")
    raw = c.execute("SELECT raw FROM ev.events WHERE uid=?", (uid,)).fetchone()[0]
    w = db.init_events(c.execute("PRAGMA database_list").fetchall()[1][2])
    w.execute(INSERT_SQL, normalize(raw, "event", 2, 1, db.now_ms()))                      # 같은 로그의 archives 사본
    assert enrich(iid)[0]["added"] == 0


def test_archive_copy_with_another_wazuh_id_is_still_a_copy(lab):
    """실제 Wazuh는 같은 로그의 id를 alerts.json과 archives.json에 다르게 적을 때가 많다(실측 59,982건 가운데 61%).
    id로 짝을 찾으면 같은 로그인이 증거에 두 번 붙고, 붙일 수 있는 수(limit)도 두 배로 쓴다."""
    c, log, enrich, attached = lab
    uids = brute(log, "001", 10)
    iid = incident(c)
    login = log("001", 11, OK, ip=S, rule="5715", level=3)
    w = db.init_events(c.execute("PRAGMA database_list").fetchall()[1][2])
    for n, uid in enumerate([*uids, login]):
        j = json.loads(c.execute("SELECT raw FROM ev.events WHERE uid=?", (uid,)).fetchone()[0])
        j["id"] = "1798124874.33944"                                                        # archives에서는 여러 줄이 같은 id를 갖기도 한다
        w.execute(INSERT_SQL, normalize(json.dumps(j), "event", 2, n, db.now_ms()))
        if uid == login:                                                                    # 같은 때의 다른 로그는 사본이 아니다
            w.execute(INSERT_SQL, normalize(json.dumps({**j, "full_log": "another line"}), "event", 3, n, db.now_ms()))
    enrich(iid)
    got = attached(iid)
    assert login in got
    assert [r[0] for r in c.execute("SELECT message FROM ev.events WHERE kind='event' AND uid IN (SELECT event_uid FROM evidence WHERE incident_id=?)", (iid,))] == ["another line"]


def test_host_option_means_the_node_not_the_name(lab):
    c, log, enrich, attached = lab
    brute(log, "001", 10)
    here, there = log("001", 12, ["x"], user=None, rule="9", level=3), log("002", 12, ["x"], user=None, rule="9", level=3)
    iid = incident(c)
    enrich(iid, by=("host",))
    assert here in attached(iid) and there not in attached(iid)


# ---- 독립 검토에서 찾은 빈틈 --------------------------------------------------
LOGIN = dict(rule="5715", level=3)


def broken_into(log, node="001", start=10, ip=S, user="root"):
    brute(log, node, start, ip=ip, user=user, n=3)
    return log(node, start + 1, OK, ip=ip, user=user, **LOGIN)


def test_noise_incident_cannot_take_the_movement_away(lab):
    """검토: 경보마다 '마지막으로 붙인 사건' 하나만 기억하는 표로 찾아서, 공격자가 다른 주소로 실패를 몇 번 내면 이동 기록이 어느 사건에도 붙지 않았다."""
    c, log, enrich, attached = lab
    broken_into(log)
    a = incident(c, "auth_fail_then_success")
    enrich(a)
    brute(log, "001", 12, ip="198.51.100.9")
    b = incident(c)
    enrich(b)                                                            # b도 001의 root 로그인을 붙인다
    assert b != a and c.execute("SELECT count(*) FROM evidence WHERE incident_id=? AND note LIKE ?", (b, "%" + related.ACCOUNT)).fetchone()[0]
    incidents.set_status(c, b, "closed", "guru", "false_positive", "잡음")
    hop = log("002", 15, OK, ip=ADDR["001"], user="deploy", **LOGIN)
    correlate.run_once(c)
    assert attached(a)[hop] == related.HOP_NOTE and hop not in attached(b)


def test_movement_joins_every_open_incident_of_that_node_but_not_closed_ones(lab):
    c, log, enrich, attached = lab
    broken_into(log)
    a = incident(c, "auth_fail_then_success")
    log("001", 12, ["rootcheck"], user=None, rule="510", level=12)
    b = incident(c, "high_severity")
    log("001", 13, ["rootkit"], user=None, rule="511", level=13)
    done = incident(c, "high_severity")
    incidents.set_status(c, done, "closed", "guru", "benign", "끝")
    hop = log("002", 15, OK, ip=ADDR["001"], user="deploy", **LOGIN)
    correlate.run_once(c)
    assert hop in attached(a) and hop in attached(b) and hop not in attached(done)


@pytest.mark.parametrize("groups, level", [(["vulnerability-detector"], 13), (["sca"], 12), (["syscheck"], 12), (["ossec", "attack"], 11)])
def test_routine_logins_are_not_movement_without_a_break_in(lab, groups, level):
    """검토: level 7 이상이면 모두 침입으로 보아, 취약점 점검이나 패키지 업데이트 경보 뒤의 관리자 로그인이 모두 끌려왔다."""
    c, log, enrich, attached = lab
    alarm = log("001", 10, groups, user=None, rule="23505", level=level)
    iid = incidents.create(c, "점검", "manual", "guru")
    incidents.add_evidence(c, iid, [alarm], "guru")
    routine = [log(n, 12 + i, OK, ip=ADDR["001"], user="ansible", **LOGIN) for i, n in enumerate(("002", "003", "004"))]
    correlate.run_once(c)
    enrich(iid)
    assert not set(routine) & set(attached(iid))


def test_failed_logins_never_count_as_a_break_in(lab):
    c, log, enrich, attached = lab
    fail = log("001", 10, ["authentication_failures"], ip=S, rule="5712", level=12)
    iid = incidents.create(c, "실패", "manual", "guru")
    incidents.add_evidence(c, iid, [fail], "guru")
    routine = log("002", 12, OK, ip=ADDR["001"], user="ansible", **LOGIN)
    correlate.run_once(c)
    enrich(iid)
    assert routine not in attached(iid)


def test_repeated_logins_between_two_nodes_do_not_fill_the_incident(lab):
    """검토: 이동이 다음 이동의 근거가 되므로, 서로 오가는 백업 로그인이 하루 종일 사건에 붙었다."""
    c, log, enrich, attached = lab
    broken_into(log)
    iid = incident(c, "auth_fail_then_success")
    for i in range(30):
        a, b = ("001", "002") if i % 2 == 0 else ("002", "001")
        log(b, 15 + 20 * i, OK, ip=ADDR[a], user="backup", **LOGIN)
        correlate.run_once(c)
    assert sum(n == related.HOP_NOTE for n in attached(iid).values()) == related.DEPTH      # 세 단계에서 멈춘다


def test_movement_is_capped_and_says_so(lab, monkeypatch):
    c, log, enrich, attached = lab
    monkeypatch.setattr(correlate, "HOP_MAX", 5)
    broken_into(log)
    iid = incident(c, "auth_fail_then_success")
    for batch in range(2):
        for i in range(6):
            log("002", 12 + batch + i / 60, OK, ip=ADDR["001"], user=f"u{batch}-{i}", **LOGIN)
        correlate.run_once(c)
    assert sum(n == related.HOP_NOTE for n in attached(iid).values()) == 5
    assert c.execute("SELECT count(*) FROM timeline WHERE body=?", (correlate.HOP_FULL,)).fetchone()[0] == 1


def test_movement_is_followed_three_steps_and_no_further(lab):
    c, log, enrich, attached = lab
    for n in range(5, 7):
        ADDR[f"00{n}"] = f"10.0.0.{n}"
    broken_into(log)
    iid = incident(c, "auth_fail_then_success")
    hops = [log(f"00{n + 1}", 12 + n, OK, ip=ADDR[f"00{n}"], user=f"u{n}", **LOGIN) for n in range(1, 6)]
    correlate.run_once(c)
    assert [h in attached(iid) for h in hops] == [True] * 3 + [False] * 2
    assert c.execute("SELECT risk_detail FROM incidents WHERE id=?", (iid,)).fetchone()[0].count("경보 7건") == 1      # 붙인 뒤 점수도 다시 계산한다(4건은 규칙, 3건은 이동)


def test_break_in_and_onward_step_survive_a_wide_scan(lab):
    """검토: 노드가 50곳을 넘으면 실패 한 건씩이 자리를 다 차지해, 정작 로그인에 성공한 한 건과 그다음 이동이 빠졌다."""
    c, log, enrich, attached = lab
    for n in range(1, 62):
        ADDR[f"{n:03d}"] = f"10.0.0.{n}"
    for n in range(1, 61):
        log(f"{n:03d}", 10 + n / 60, FAIL, ip=S)
    ok = log("040", 12, OK, ip=S, **LOGIN)
    hop = log("061", 14, OK, ip=ADDR["040"], user="kim", **LOGIN)
    first = c.execute("SELECT uid FROM ev.events ORDER BY id LIMIT 1").fetchone()[0]
    iid = incidents.create(c, "넓은 탐색", "manual", "guru")
    incidents.add_evidence(c, iid, [first], "guru")
    enrich(iid, limit=30)
    got = attached(iid)
    assert ok in got and got[hop].endswith(related.ONWARD) and len(got) == 31


def test_enrichment_run_again_still_follows_what_it_attached_before(lab):
    c, log, enrich, attached = lab
    brute(log, "001", 10)
    ok = log("003", 12, OK, ip=S, **LOGIN)
    iid = incident(c)
    enrich(iid)
    assert ok in attached(iid)
    later = log("004", 14, FAIL, ip=ADDR["003"], user="x")
    enrich(iid)
    assert later in attached(iid)


def test_who_ran_sudo_is_matched_too(lab):
    """검토: sudo 경보에는 실행한 사람(srcuser)과 대상(dstuser=root)이 함께 있다. 대상만 보면 그 사람이 어디서 들어왔는지가 빠진다."""
    c, log, enrich, attached = lab
    came = log("001", 10, OK, ip=S, user="guru", **LOGIN)
    log("001", 15, ["syslog", "sudo"], rule="5401", level=12, srcuser="guru")
    iid = incident(c, "high_severity")
    enrich(iid)
    assert came in attached(iid)


def test_movement_before_the_alarm_is_found_through_the_earlier_login(lab):
    """훔친 비밀번호로 한 번에 들어오면 경보는 나중에 난다. 그 전에 들어온 로그인과, 그사이 다른 노드로 간 것까지 찾는다."""
    c, log, enrich, attached = lab
    came = log("001", 10, OK, ip=S, user="kim", **LOGIN)
    hop = log("002", 12, OK, ip=ADDR["001"], user="kim", **LOGIN)
    log("001", 14, ["rootcheck"], user=None, rule="510", level=12)
    iid = incident(c, "high_severity")
    enrich(iid)
    assert attached(iid)[came].endswith(related.INBOUND) and attached(iid)[hop].endswith(related.ONWARD)


def test_chain_is_traced_back_through_two_nodes(lab):
    c, log, enrich, attached = lab
    first = log("001", 5, OK, ip=S, user="web", **LOGIN)
    second = log("002", 8, OK, ip=ADDR["001"], user="deploy", **LOGIN)
    brute(log, "003", 12, ip=ADDR["002"], user="oracle")
    iid = incident(c)
    enrich(iid)
    assert {first, second} <= set(attached(iid))


@pytest.mark.parametrize("a, b", [("::ffff:203.0.113.7", S), ("2001:0DB8:0:0:0:0:0:7", "2001:db8::7")])
def test_one_address_written_two_ways_is_one_source(lab, a, b):
    c, log, enrich, attached = lab
    brute(log, "001", 10, ip=a, n=3)
    brute(log, "002", 11, ip=b, n=2)
    iid = incident(c)
    assert c.execute("SELECT count(*) FROM evidence WHERE incident_id=?", (iid,)).fetchone()[0] == 5


def test_node_address_written_as_ipv6_and_rows_from_the_older_version(lab):
    c, log, enrich, attached = lab
    broken_into(log)
    iid = incident(c, "auth_fail_then_success")
    hop = log("002", 15, OK, ip="::ffff:" + ADDR["001"], user="deploy", **LOGIN)
    correlate.run_once(c)
    assert hop in attached(iid)
    old = log("003", 12, FAIL, ip=S)
    db.init_events(c.execute("PRAGMA database_list").fetchall()[1][2]).execute("UPDATE events SET src_ip='::ffff:'||src_ip WHERE uid=?", (old,))      # v1.1.2가 넣은 모양
    enrich(iid)
    assert old in attached(iid)


def test_own_address_and_broadcast_are_not_a_shared_peer(lab):
    c, log, enrich, attached = lab
    log("001", 20, ["ids"], ip=ADDR["001"], user=None, rule="86601", level=12, dstip="255.255.255.255")
    before = log("002", 5, OK, ip=ADDR["001"], user="ansible", **LOGIN)
    other = log("003", 21, ["ids"], ip=ADDR["003"], user=None, rule="86601", level=7, dstip="255.255.255.255")
    iid = incident(c, "high_severity")
    enrich(iid)
    assert not {before, other} & set(attached(iid))


def test_devices_and_the_manager_can_be_steps_of_the_attack(lab):
    c, log, enrich, attached = lab
    # Manager(000)와 장비(000@주소)는 번호가 같지만 다른 노드다
    broken_into(log, node="000")
    dev = [log("", 11 + i / 60, FAIL, ip=S, device="10.9.0.1", user="admin") for i in range(3)] + [log("", 12, OK, ip=S, device="10.9.0.1", user="admin", **LOGIN)]
    cfg = {**config.DEFAULTS, "web": {**config.DEFAULTS["web"], "advertise_ip": "10.0.0.200"}}
    correlate.run_once(c)
    iid = c.execute("SELECT id FROM incidents WHERE corr_rule='auth_fail_then_success'").fetchone()[0]
    from_manager = log("001", 14, OK, ip="10.0.0.200", user="a", **LOGIN)
    from_device = log("002", 15, OK, ip="10.9.0.1", user="b", **LOGIN)
    plain = log("", 13, SESSION, device="10.9.0.2", rule="9", level=3, user="admin")
    correlate.run_once(c, agents=related.known_nodes(None, cfg))
    assert {from_manager, from_device, *dev} <= set(attached(iid)) and plain not in attached(iid)


def test_agent_address_comes_from_the_manager_when_no_log_has_it(lab):
    c, log, enrich, attached = lab
    noip = {"id": "001", "name": "node-001"}
    for i in range(3):
        log("001", 10 + i / 60, FAIL, ip=S, agent=noip)
    log("001", 11, OK, ip=S, agent=noip, **LOGIN)
    iid = incident(c, "auth_fail_then_success")
    hop = log("002", 13, OK, ip="10.0.0.77", user="d", **LOGIN)
    correlate.run_once(c, agents=[{"id": "001", "ip": "10.0.0.77"}])
    assert hop in attached(iid)


def test_agent_that_changed_its_address_is_known_by_both(lab):
    c, log, enrich, attached = lab
    broken_into(log)
    hop = log("002", 15, OK, ip=ADDR["001"], user="d", **LOGIN)
    log("001", 25, SESSION, rule="9", level=3, agent={"id": "001", "name": "node-001", "ip": "10.0.0.222"})
    iid = incident(c, "auth_fail_then_success")
    enrich(iid)
    assert hop in attached(iid)
    assert store.node_addresses(c, 0, 2 ** 42)["10.0.0.222"] == {"001"}


def test_many_sources_do_not_starve_the_other_reasons(lab, monkeypatch):
    """검토: 출발지를 바꿔 가며 경보를 쏟으면 조회 상한을 그쪽이 다 써서 이동과 같은 노드의 기록이 빠졌다."""
    c, log, enrich, attached = lab
    monkeypatch.setattr(related, "LOOKUPS", 10)
    entry = broken_into(log)
    iid = incident(c, "auth_fail_then_success")
    incidents.add_evidence(c, iid, [log("001", 11 + i / 60, ["web"], ip=f"198.18.0.{i}", user=None, rule="31103", level=7) for i in range(1, 40)], "guru")
    hop, same = log("002", 15, FAIL, ip=ADDR["001"], user="d"), log("001", 14, SESSION, rule="9", level=3)
    r, (_, text) = enrich(iid)
    assert entry in attached(iid) and {hop, same} <= set(attached(iid)) and r["cut"] and "일부는 조회하지 못함" in text


def test_odd_agents_and_letters_do_not_stop_the_run(lab):
    c, log, enrich, attached = lab
    brute(log, "001", 10, user="bad\ud800name")
    log("001", 11, FAIL, ip=S, agent={})                                                    # 에이전트 정보가 없는 줄
    log("001", 12, FAIL, ip=S, agent={"name": "x"})
    iid = incident(c)
    assert enrich(iid)[1][0]
    assert c.execute("SELECT count(*) FROM evidence WHERE incident_id=?", (iid,)).fetchone()[0] == 7


def test_load_test_rows_are_never_attached(lab):
    c, log, enrich, attached = lab
    brute(log, "001", 10)
    iid = incident(c)
    fake = log("002", 11, FAIL, ip=S)
    db.init_events(c.execute("PRAGMA database_list").fetchall()[1][2]).execute("UPDATE events SET test=1 WHERE uid=?", (fake,))
    enrich(iid)
    assert fake not in attached(iid)


# ---- 두 번째 검토에서 나온 것 --------------------------------------------------
@pytest.mark.parametrize("case", ["inbound", "loopback", "onward", "source"])
def test_many_ordinary_logins_do_not_push_out_the_attackers_one(lab, case):
    """sshd 로그인은 모두 같은 규칙이라, 감시 계정의 로그인이 50건만 있어도 공격자의 한 건이 '최신 50건' 밖으로 밀렸다."""
    c, log, enrich, attached = lab
    many = {"inbound": ("001", 6, ADDR["004"], "monitor"), "loopback": ("001", 6, "127.0.0.1", "monitor"),
            "onward": ("002", 14, ADDR["001"], "backup"), "source": ("002", 14, S, "root")}[case]
    if case in ("inbound", "loopback"):
        want = log("001", 5, OK, ip=S, **LOGIN)
        brute(log, "002", 11, ip=ADDR["001"])
    elif case == "onward":
        broken_into(log)
        want = log("002", 13, OK, ip=ADDR["001"], user="deploy", **LOGIN)
    else:
        brute(log, "001", 10)
        log("002", 12, OK, ip=S, **LOGIN)
        want = log("003", 13, OK, ip=ADDR["002"], **LOGIN)
    node, start, ip, user = many
    for i in range(60):
        log(node, start + i / 20, OK, ip=ip, user=user, **LOGIN)
    iid = incident(c, "auth_fail_then_success" if case == "onward" else "auth_bruteforce")
    # 이동을 자동으로 붙인 것은 빼고 조회만 본다
    c.execute("DELETE FROM evidence WHERE note=?", (related.HOP_NOTE,))
    enrich(iid)
    assert want in attached(iid)


def test_success_after_failures_rule_is_a_login_too(lab):
    """Wazuh 40112(여러 번 실패한 뒤 성공)는 로그인 규칙 대신 나오고 authentication_success 그룹이 없다."""
    c, log, enrich, attached = lab
    late = dict(rule="40112", level=12)
    broken_into(log)
    a = log("002", 13, ["syslog", "attacks"], ip=ADDR["001"], **late)
    b = log("003", 14, OK, ip=ADDR["002"], **LOGIN)
    iid = incident(c, "auth_fail_then_success")
    assert {a, b} <= set(attached(iid))
    c.execute("DELETE FROM evidence WHERE note=?", (related.HOP_NOTE,))
    enrich(iid)
    assert {a, b} <= set(attached(iid))


def test_network_sensor_alert_points_at_the_victim_not_the_sensor(lab):
    c, log, enrich, attached = lab
    log("002", 5, SESSION, rule="5501", level=3)      # 002의 주소를 알게 하는 평소 로그
    log("001", 10, ["ids", "suricata"], ip=S, user=None, rule="86601", level=12, dstip=ADDR["002"])
    sensor = log("004", 12, OK, ip=ADDR["001"], user="ansible", **LOGIN)
    hop = log("003", 13, OK, ip=ADDR["002"], **LOGIN)
    correlate.run_once(c)
    iid = c.execute("SELECT id FROM incidents ORDER BY id LIMIT 1").fetchone()[0]
    for _ in range(2):
        got = attached(iid)
        assert hop in got and sensor not in got
        enrich(iid)


def test_failures_from_our_own_node_do_not_turn_its_routine_logins_into_movement(lab):
    """배포 서버가 한 노드에서 비밀번호를 틀렸다고, 그 서버의 평소 로그인과 그다음 로그인까지 공격으로 이어지면 안 된다."""
    c, log, enrich, attached = lab
    log("001", 5, SESSION, rule="5501", level=3)
    log("003", 8, OK, ip=ADDR["001"], user="ansible", **LOGIN)
    brute(log, "002", 10, ip=ADDR["001"], user="ansible")
    iid = incident(c)
    unrelated = [log("004", 12, OK, ip=ADDR["003"], user="kim", **LOGIN)]
    enrich(iid)
    unrelated.append(log("004", 14, OK, ip=ADDR["003"], user="lee", **LOGIN))
    correlate.run_once(c)
    enrich(iid)
    assert not set(unrelated) & set(attached(iid))


def test_enrichment_gives_the_same_answer_before_and_after_a_hop(lab):
    c, log, enrich, attached = lab
    old = [log("004", 5, OK, ip=ADDR["001"], user="backup", **LOGIN), log("001", 6, OK, ip="10.0.0.50", user="admin", **LOGIN)]
    broken_into(log)
    iid = incident(c, "auth_fail_then_success")
    enrich(iid)
    before = [u in attached(iid) for u in old]
    log("002", 15, OK, ip=ADDR["001"], **LOGIN)
    correlate.run_once(c)
    enrich(iid)
    assert [u in attached(iid) for u in old] == before


def test_suppression_and_watchlist_written_by_the_older_version_still_match(lab):
    c, log, enrich, attached = lab
    c.execute("INSERT INTO suppressions(name,src_ip,reason,created_by,approved_by,created,expires) VALUES ('n','::ffff:10.0.0.9','t','a','b',0,?)", (2**53,))
    brute(log, "001", 10, ip="10.0.0.9")
    correlate.run_once(c)
    assert not c.execute("SELECT count(*) FROM incidents").fetchone()[0]


def test_hundreds_of_failed_names_do_not_hide_the_account_that_got_in(lab):
    c, log, enrich, attached = lab
    for i in range(450):
        log("001", 10 + i / 300, FAIL, ip=S, user=f"u{i}")
    log("001", 12, OK, ip=S, user="kim", **LOGIN)
    sudo = log("001", 14, ["syslog", "sudo"], user="kim", rule="5402", level=3)
    iid = incident(c, "auth_fail_then_success")
    uids = [r[0] for r in c.execute("SELECT uid FROM ev.events WHERE src_ip=? ORDER BY ts", (S,))]
    incidents.add_evidence(c, iid, uids, "t")
    enrich(iid)
    assert sudo in attached(iid)


def test_address_of_an_agent_that_left_long_ago_is_an_outside_address_again(lab):
    c, log, enrich, attached = lab
    log("003", 0, SESSION, rule="5501", level=3)
    brute(log, "001", 60, ip="10.0.0.3")
    now = c.execute("SELECT max(ts) FROM ev.events").fetchone()[0]
    assert "10.0.0.3" in store.node_addresses(c, now, now)
    assert "10.0.0.3" not in store.node_addresses(c, now + 9 * 86400_000, now + 9 * 86400_000)


def test_alert_without_an_agent_does_not_fail_the_playbook(lab):
    c, log, enrich, attached = lab
    uid = log("001", 10, ["attack"], ip=S, level=12, rule="100100", agent={})
    iid = incidents.create(c, "t", "manual", "t")
    incidents.add_evidence(c, iid, [uid], "t")
    assert enrich(iid)[1][0]


def test_step_attached_by_name_alone_in_the_older_version_is_not_a_break_in(lab):
    c, log, enrich, attached = lab
    broken_into(log)
    iid = incident(c, "auth_fail_then_success")
    wrong = log("002", 12, OK, ip="10.0.0.50", **LOGIN)
    incidents.add_evidence(c, iid, [wrong], "automation", note="enrich.search ±30분")      # v1.1.2가 남긴 모양
    after = log("003", 14, OK, ip=ADDR["002"], user="kim", **LOGIN)
    correlate.run_once(c)
    assert after not in attached(iid)


def test_same_hop_again_later_keeps_the_trail_alive(lab):
    c, log, enrich, attached = lab
    broken_into(log)
    log("002", 12, OK, ip=ADDR["001"], user="deploy", **LOGIN)
    log("002", 30, OK, ip=ADDR["001"], user="deploy", **LOGIN)
    late = log("003", 55, OK, ip=ADDR["002"], **LOGIN)
    assert late in attached(incident(c, "auth_fail_then_success"))


def test_address_used_by_two_nodes_is_not_followed(lab):
    """컨테이너·NAT처럼 두 노드가 같은 주소를 쓰면 누구의 접속인지 알 수 없다."""
    c, log, enrich, attached = lab
    twin = {"id": "001", "name": "node-001", "ip": "172.17.0.2"}
    log("001", 5, SESSION, rule="5501", level=3, agent=twin)
    log("002", 5, SESSION, rule="5501", level=3, agent={"id": "002", "name": "node-002", "ip": "172.17.0.2"})
    broken_into(log)
    hop = log("003", 14, OK, ip="172.17.0.2", **LOGIN)
    iid = incident(c, "auth_fail_then_success")
    enrich(iid)
    assert hop not in attached(iid)


def test_node_that_logs_in_to_itself_is_not_movement(lab):
    c, log, enrich, attached = lab
    broken_into(log)
    log("001", 13, OK, ip=ADDR["001"], user="kim", **LOGIN)
    iid = incident(c, "auth_fail_then_success")
    assert related.HOP_NOTE not in attached(iid).values()


@pytest.mark.parametrize("case", ["syslog", "enrolled again", "stale list"])
def test_one_machine_known_by_two_names_is_still_followed(lab, case):
    """세 번째 검토: 한 노드가 에이전트와 Syslog로 함께 보내거나 다시 등록되면 주소 하나에 키가 둘이다. 이것을 '누구인지 모름'으로 보면 진짜 이동을 놓친다."""
    c, log, enrich, attached = lab
    agents = ()
    if case == "syslog":
        log(None, 9, SESSION, rule="5501", level=3, device=ADDR["001"])
    elif case == "enrolled again":
        log("001", 0, SESSION, rule="5501", level=3, agent={"id": "009", "name": "node-001", "ip": ADDR["001"]})
    else:
        agents = [{"id": "009", "ip": ADDR["001"]}]
    start = 600 if case == "enrolled again" else 10
    broken_into(log, start=start)
    hop = log("002", start + 3, OK, ip=ADDR["001"], **LOGIN)
    correlate.run_once(c, agents=agents)
    iid = c.execute("SELECT id FROM incidents WHERE corr_rule='auth_fail_then_success'").fetchone()[0]
    assert hop in attached(iid)
    c.execute("DELETE FROM evidence WHERE note=?", (related.HOP_NOTE,))
    enrich(iid)
    assert hop in attached(iid)


def test_alarm_about_the_nodes_second_address_and_about_outgoing_traffic(lab):
    c, log, enrich, attached = lab
    ids = dict(rule="86601", level=12, user=None)
    log("001", 10, ["attack"], ip=S, dstip="192.168.50.1", **ids)      # 001의 다른 주소로 온 공격
    a = log("002", 12, OK, ip=ADDR["001"], **LOGIN)
    log("003", 9, SESSION, rule="5501", level=3)
    log("004", 11, ["ids"], ip=ADDR["003"], dstip="198.51.100.66", **ids)      # 감시 장비 004가 본 003의 바깥 통신
    b = log("002", 13, OK, ip=ADDR["003"], user="kim", **LOGIN)
    correlate.run_once(c)
    got = {r[0] for r in c.execute("SELECT event_uid FROM evidence WHERE note=?", (related.HOP_NOTE,))}
    assert got == {a, b}


def test_sensor_that_reports_an_attack_on_an_unknown_host_is_not_the_victim(lab):
    c, log, enrich, attached = lab
    log("001", 10, ["ids", "suricata"], ip=S, dstip="10.0.0.77", rule="86601", level=12, user=None)
    routine = log("002", 13, OK, ip=ADDR["001"], user="ansible", **LOGIN)
    correlate.run_once(c)
    assert not c.execute("SELECT count(*) FROM evidence WHERE event_uid=?", (routine,)).fetchone()[0]
