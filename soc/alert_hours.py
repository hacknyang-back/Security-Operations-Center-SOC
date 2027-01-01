"""완결된 UTC 시간의 경보 묶음. 원본을 바꾸면 같은 트랜잭션에서 해당 시간만 무효화한다."""
import hashlib
import json
import zlib

from . import db

HOUR = 3600_000
KEEP = 8 * 24
MAX_BYTES = 1 << 20
SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_hours(hour INTEGER PRIMARY KEY, payload BLOB, digest BLOB);
CREATE TRIGGER IF NOT EXISTS ah_insert AFTER INSERT ON events WHEN new.kind='alert' AND new.test=0 BEGIN
 DELETE FROM alert_hours WHERE hour=new.ts/3600000;
END;
CREATE TRIGGER IF NOT EXISTS ah_delete AFTER DELETE ON events WHEN old.kind='alert' AND old.test=0 BEGIN
 DELETE FROM alert_hours WHERE hour=old.ts/3600000;
END;
CREATE TRIGGER IF NOT EXISTS ah_update AFTER UPDATE ON events WHEN old.kind='alert' OR new.kind='alert' BEGIN
 DELETE FROM alert_hours WHERE hour IN (old.ts/3600000,new.ts/3600000);
END;
"""

# SQLite는 마지막 min(ts)에 해당하는 행에서 설명·레벨을 가져온다. 원본 SQL과 같은 순서로 읽는다.
GROUP = """SELECT e.rule_id,e.rule_level,e.rule_desc,e.agent_id,e.agent_name,count(*),max(e.ts),min(e.ts),
 json_group_array(DISTINCT e.src_ip), {linked}
 FROM {source} WHERE {condition}
 GROUP BY e.rule_id,e.agent_id,CASE WHEN e.agent_id='000' THEN e.agent_name END"""
BUILD = GROUP.format(source="events e INDEXED BY ev_kind_ts", linked="0",
                     condition="e.kind='alert' AND e.test=0 AND e.ts BETWEEN ? AND ?")


def parts(c, sql, args):
    for row in c.execute(sql, args):
        yield [*row[:8], [ip for ip in json.loads(row[8]) if ip is not None], row[9]]


def pack(c, hour):
    lo = hour * HOUR
    # 유난히 큰 시간은 캐시하지 않는다. 원본 조회에는 제한을 두지 않는다.
    count, size = c.execute("SELECT count(*),sum(length(ifnull(src_ip,''))+length(ifnull(rule_desc,''))+length(ifnull(agent_name,''))+length(ifnull(rule_id,''))) FROM events "
                            "WHERE kind='alert' AND test=0 AND ts BETWEEN ? AND ?", (lo, lo+HOUR-1)).fetchone()
    if count > 20000 or (size or 0) > 4 * MAX_BYTES:
        return None
    data = json.dumps(list(parts(c, BUILD, (lo, lo+HOUR-1))), separators=(',', ':')).encode()
    return zlib.compress(data, 1) if len(data) <= MAX_BYTES else None


def digest(hour, payload):
    return hashlib.sha256(str(hour).encode() + b':' + (payload or b'')).digest()


def fill(c, now, limit=12):
    """반입이 밀리지 않을 때 조금씩 채운다. 예전 판으로 돌아갔다 와도 트리거가 지운 시간만 다시 센다."""
    end = now // HOUR
    found = {r[0] for r in c.execute("SELECT hour FROM alert_hours WHERE hour>=? AND hour<?", (end-KEEP, end))}
    missing = [h for h in range(end-1, end-KEEP-1, -1) if h not in found]
    if not missing:
        return False
    c.execute("BEGIN IMMEDIATE")
    try:
        c.execute("DELETE FROM alert_hours WHERE hour<? OR hour>=?", (end-KEEP, end))
        for h in missing[:limit]:
            data = pack(c, h)
            c.execute("INSERT OR REPLACE INTO alert_hours VALUES(?,?,?)", (h, data, digest(h, data)))
        c.execute("COMMIT")
    except BaseException:
        db.rollback(c)
        raise
    return len(missing) > limit


def verify(c):
    """손상된 시간은 조회 때 원본을 쓰며 다음 기동 때 다시 만든다."""
    bad = [(h,) for h, data, check in c.execute("SELECT * FROM alert_hours")
           if (data is not None and not isinstance(data, bytes)) or check != digest(h, data)]
    c.executemany("DELETE FROM alert_hours WHERE hour=?", bad)


def rebuild(c, now):
    c.execute("DELETE FROM alert_hours")
    while fill(c, now):
        pass


def combine(chunks, limit):
    groups = {}
    # 한 IP가 여러 묶음에 반복되는 경우 문자열을 한 번만 보관한다.
    # 64개 묶음마다 사전을 나눠 드문 IP도 큰 정수를 만들지 않는다.
    seen = []
    entries = 0
    for rows in chunks:
        for rule, level, desc, agent, name, n, last, first, ips, linked in rows:
            entries += len(ips) + 1
            if entries > 400000 or len(groups) > 5000:
                return None
            key = rule, agent, name if agent == '000' else None
            if key not in groups:
                shard, bit = divmod(len(groups), 64)
                if bit == 0:
                    seen.append({})
                groups[key] = dict(slot=(shard, 1 << bit), rule_id=rule, rule_level=level, rule_desc=desc, agent_id=agent,
                                   agent_name=name, n=0, last_ts=last, first_ts=first, ips=0, linked=0)
            g = groups[key]
            g['n'] += n
            g['last_ts'] = max(last, g['last_ts'])
            g['linked'] += linked
            shard, bit = g['slot']
            members = seen[shard]
            distinct = 0
            for ip in ips:
                mask = members.get(ip, 0)
                if not mask & bit:
                    members[ip] = mask | bit
                    distinct += 1
            g['ips'] += distinct
    # 같은 레벨·시각이면 GROUP BY의 순서(NULL, 그 다음 문자열)를 유지한다.
    ordered = [groups[k] for k in sorted(groups, key=lambda k: tuple((v is not None, v) for v in k))]
    for g in ordered:
        del g['slot']
    return sorted(ordered, key=lambda g: (g['rule_level'] if g['rule_level'] is not None else -1,
                                          g['last_ts']), reverse=True)[:limit]


if __name__ == "__main__":
    from . import config
    cfg = config.load()
    conn = db.init_events(cfg["events_db"], cfg["ingest"]["fts_tokenizer"])
    rebuild(conn, db.now_ms())
    conn.close()
