"""SQLite 연결과 스키마. events.db(반입기 단일 writer, 보존 삭제 대상)와 soc.db(제품 상태, 삭제 대상 아님)를 분리한다."""
import json
import sqlite3
import time

EVENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY,
  uid TEXT NOT NULL UNIQUE,          -- alert: 'a:'+wazuh id / event: 'e:'+sha256(line)+파일정체성+offset
  kind TEXT NOT NULL,                -- 'alert'(alerts.json) | 'event'(archives.json) — 합산 금지
  ts INTEGER NOT NULL,               -- Manager 처리 시각(Wazuh timestamp), epoch ms UTC
  orig_ts TEXT,                      -- 원본 발생 시각(원문 표기 그대로)
  ingested_at INTEGER NOT NULL,      -- SOC 반입 시각, epoch ms UTC
  agent_id TEXT, agent_name TEXT, agent_ip TEXT,
  rule_id TEXT, rule_level INTEGER, rule_desc TEXT, rule_groups TEXT, mitre TEXT,
  src_ip TEXT, dst_ip TEXT, user TEXT,
  decoder TEXT, program TEXT, location TEXT,
  message TEXT,                      -- full_log 또는 (Windows 등) 대표 메시지
  test INTEGER NOT NULL DEFAULT 0,   -- 1 = HNSOC-LOADTEST 표식(부하·합성)
  raw TEXT NOT NULL                  -- 원본 Wazuh JSON 줄 (수정하지 않음)
);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts, kind, test);  -- 히스토그램·건수를 인덱스만으로 계산
CREATE INDEX IF NOT EXISTS ev_kind_ts ON events(kind, ts);
CREATE INDEX IF NOT EXISTS ev_ingested ON events(ingested_at, ts);  -- 반입 지연 계산(대시보드·상태 폴링)이 전체를 훑지 않게
CREATE INDEX IF NOT EXISTS ev_dst_ts ON events(dst_ip, ts) WHERE dst_ip IS NOT NULL;
-- test·kind를 인덱스에 넣어 부하 시험 이벤트(test=1)를 행을 읽지 않고 거른다(실측 48만 건 중 test 47만: 자산별 탐색 16초 → 0.6초).
-- 예전 이름의 인덱스는 반입기 시작 때 한 번 지우고 다시 만든다(48만 건에서 약 10초).
DROP INDEX IF EXISTS ev_agent_ts;
DROP INDEX IF EXISTS ev_rule_ts;
CREATE INDEX IF NOT EXISTS ev_agent_t ON events(agent_id, ts, test, kind);
CREATE INDEX IF NOT EXISTS ev_rule_t ON events(rule_id, ts, test, kind) WHERE rule_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ev_src_ts ON events(src_ip, ts) WHERE src_ip IS NOT NULL;
CREATE INDEX IF NOT EXISTS ev_user_ts ON events(user, ts) WHERE user IS NOT NULL;
-- 레벨 조건: 경보만 담던 예전 색인은 kind를 정하지 않은 검색에 쓰이지 않아 기간 전체를 읽었다(100만 건, 7일: 768 ms → 1 ms 미만)
DROP INDEX IF EXISTS ev_level_ts;
CREATE INDEX IF NOT EXISTS ev_level_t ON events(rule_level, ts, test, kind) WHERE rule_level IS NOT NULL;
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
  message, rule_desc, content='events', content_rowid='id', tokenize='{tokenizer}');
CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
  INSERT INTO events_fts(rowid, message, rule_desc) VALUES (new.id, new.message, new.rule_desc);
END;
CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
  INSERT INTO events_fts(events_fts, rowid, message, rule_desc) VALUES ('delete', old.id, old.message, old.rule_desc);
END;
CREATE TABLE IF NOT EXISTS checkpoints(
  path TEXT PRIMARY KEY, inode INTEGER, offset INTEGER NOT NULL, head_hash TEXT, updated INTEGER);
CREATE TABLE IF NOT EXISTS ingest_errors(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, path TEXT, offset INTEGER, error TEXT, line TEXT);
CREATE INDEX IF NOT EXISTS ie_gap ON ingest_errors(ts) WHERE line='';
CREATE INDEX IF NOT EXISTS ie_bad ON ingest_errors(ts) WHERE line!='';
CREATE TABLE IF NOT EXISTS ingest_status(
  path TEXT PRIMARY KEY, kind TEXT, state TEXT, last_ingest_at INTEGER, last_event_ts INTEGER,
  lag_bytes INTEGER, eps REAL, total INTEGER DEFAULT 0, errors INTEGER DEFAULT 0, updated INTEGER);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
"""

# 데이터 소스(자산 × 위치)별 한 시간 집계. 개요·데이터 소스 화면이 하루 치 로그를 매번 다 세지 않게 한다(store.sources).
# 트리거라서 로그와 같은 트랜잭션에 들어가고, 이 표를 모르는 예전 판으로 되돌려도 계속 맞게 쌓인다.
# 테스트 로그(test=1)는 세지 않는다. 기본 키에는 NULL을 둘 수 없어 값이 없는 자산·위치는 빈 blob(x'')으로 적는다(빈 문자열과 다르다).
# 이름과 디코더는 그 시간의 가장 늦은 로그의 것이다(같은 ms에 여럿이면 어느 것인지 정하지 않는다).
SOURCE_HOURS_DAYS = 8      # 끊긴 노드를 일주일까지 말한다(store.silent_nodes)
SOURCE_HOURS = (
    """CREATE TABLE source_hours(
  hour INTEGER NOT NULL, agent_id TEXT NOT NULL, location TEXT NOT NULL,   -- hour = ts/3600000 (UTC)
  agent_name TEXT, decoder TEXT, last_ts INTEGER NOT NULL, n INTEGER NOT NULL, alerts INTEGER NOT NULL,
  PRIMARY KEY(hour, agent_id, location)) WITHOUT ROWID""",
    """CREATE TRIGGER events_sh AFTER INSERT ON events WHEN new.test=0 BEGIN
  INSERT INTO source_hours VALUES (new.ts/3600000, ifnull(new.agent_id,x''), ifnull(new.location,x''),
    new.agent_name, new.decoder, new.ts, 1, new.kind='alert')
  ON CONFLICT(hour, agent_id, location) DO UPDATE SET n=n+1, alerts=alerts+excluded.alerts, last_ts=max(last_ts, excluded.last_ts),
    agent_name=iif(excluded.last_ts>last_ts, excluded.agent_name, agent_name), decoder=iif(excluded.last_ts>last_ts, excluded.decoder, decoder);
END""",
)

SOC_SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
  responder INTEGER NOT NULL DEFAULT 0, must_change INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, csrf TEXT NOT NULL,
  created INTEGER NOT NULL, expires INTEGER NOT NULL, ip TEXT);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL,
  actor_type TEXT NOT NULL DEFAULT 'human',   -- human | ai | automation | system
  action TEXT NOT NULL, target TEXT, detail TEXT, ip TEXT);
CREATE INDEX IF NOT EXISTS audit_login ON audit(actor, ip, ts) WHERE action='login.ok';
-- 감사 기록은 추가만 된다(STEP 05). 제품 코드의 실수·SQL 주입을 막는 것이지, 파일을 직접 고치는 것까지 막지는 못한다
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_replace BEFORE INSERT ON audit WHEN EXISTS(SELECT 1 FROM audit WHERE id=NEW.id)
  BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alert_state(
  uid TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'new',  -- new|ack|closed|false_positive
  assignee TEXT, incident_id INTEGER, suppressed_by INTEGER, updated INTEGER);
CREATE INDEX IF NOT EXISTS as_incident ON alert_state(incident_id);
CREATE TABLE IF NOT EXISTS suppressions(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, rule_id TEXT, agent_id TEXT, src_ip TEXT, user TEXT,
  reason TEXT NOT NULL, created_by TEXT NOT NULL, approved_by TEXT, created INTEGER NOT NULL,
  expires INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, hits INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'medium',
  status TEXT NOT NULL DEFAULT 'new',          -- new|investigating|contained|closed
  assignee TEXT, source TEXT NOT NULL,         -- correlation | manual | hunt
  corr_rule TEXT, corr_key TEXT, risk_score INTEGER NOT NULL DEFAULT 0, risk_detail TEXT,
  classification TEXT, close_reason TEXT, is_test INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL, created_by TEXT, acked_at INTEGER, closed_at INTEGER,
  first_event_ts INTEGER, last_event_ts INTEGER, updated INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS inc_corr ON incidents(corr_rule, corr_key, status);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL, event_uid TEXT NOT NULL, kind TEXT NOT NULL,
  event_ts INTEGER NOT NULL, summary TEXT, snapshot TEXT NOT NULL,  -- 보호된 원본 JSON 스냅샷
  sha256 TEXT NOT NULL, added_by TEXT NOT NULL, actor_type TEXT NOT NULL DEFAULT 'human',
  added_at INTEGER NOT NULL, note TEXT, UNIQUE(incident_id, event_uid));
CREATE INDEX IF NOT EXISTS evi_ts ON evidence(event_ts);
CREATE TABLE IF NOT EXISTS timeline(
  id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL, ts INTEGER NOT NULL,
  type TEXT NOT NULL,                          -- note|status|analysis|response (관측 사실은 evidence에서 합성)
  actor TEXT NOT NULL, actor_type TEXT NOT NULL DEFAULT 'human', body TEXT NOT NULL, ref TEXT);
CREATE INDEX IF NOT EXISTS tl_inc ON timeline(incident_id, ts);
CREATE TABLE IF NOT EXISTS iocs(
  id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
  note TEXT, added_by TEXT NOT NULL, ts INTEGER NOT NULL, UNIQUE(incident_id, type, value));
CREATE TABLE IF NOT EXISTS watchlist(
  id INTEGER PRIMARY KEY, type TEXT NOT NULL,  -- asset|user|ip|domain
  value TEXT NOT NULL, label TEXT, weight INTEGER NOT NULL DEFAULT 10, note TEXT,
  added_by TEXT NOT NULL, ts INTEGER NOT NULL, UNIQUE(type, value));
CREATE TABLE IF NOT EXISTS saved_searches(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, query TEXT NOT NULL, owner TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS playbook_runs(
  id INTEGER PRIMARY KEY, playbook TEXT NOT NULL, incident_id INTEGER, target TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,   -- pending|running|waiting_approval|verifying|succeeded|failed|cancelled|interrupted
  params TEXT NOT NULL, params_hash TEXT NOT NULL, definition TEXT NOT NULL,
  requested_by TEXT NOT NULL, actor_type TEXT NOT NULL DEFAULT 'human',
  approved_by TEXT, approved_at INTEGER, created INTEGER NOT NULL, started INTEGER, finished INTEGER,
  cancel_requested INTEGER NOT NULL DEFAULT 0, error TEXT);
-- 중복 실행 방지: 사건+플레이북+대상 단위로 활성 실행은 하나만
CREATE UNIQUE INDEX IF NOT EXISTS run_lock ON playbook_runs(playbook, ifnull(incident_id,0), target)
  WHERE status IN ('pending','running','waiting_approval','verifying');
CREATE TABLE IF NOT EXISTS run_steps(
  id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, idx INTEGER NOT NULL, step_id TEXT NOT NULL,
  action TEXT, status TEXT NOT NULL DEFAULT 'pending',  -- pending|running|waiting_approval|verifying|succeeded|failed|skipped|cancelled
  request TEXT, response TEXT, verification TEXT, error TEXT, started INTEGER, finished INTEGER,
  UNIQUE(run_id, idx));
CREATE TABLE IF NOT EXISTS ai_analyses(
  id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL, provider TEXT NOT NULL, model TEXT,
  requested_by TEXT NOT NULL, mode TEXT NOT NULL DEFAULT 'assisted',  -- assisted | monitoring
  status TEXT NOT NULL, created INTEGER NOT NULL, duration_ms INTEGER, tokens_in INTEGER, tokens_out INTEGER,
  sent_evidence TEXT, masked_count INTEGER, result TEXT, invalid_refs TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS ai_evaluations(
  id INTEGER PRIMARY KEY, analysis_id INTEGER NOT NULL, analyst TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK(verdict IN ('adopt','modify','reject')),
  human_classification TEXT, evidence_fit INTEGER, notes TEXT, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS product_events(
  id INTEGER PRIMARY KEY, product TEXT NOT NULL, origin TEXT NOT NULL, kind TEXT NOT NULL,
  external_id TEXT, occurred INTEGER NOT NULL, collected INTEGER NOT NULL,
  node TEXT NOT NULL, severity TEXT NOT NULL, result TEXT NOT NULL, detail TEXT NOT NULL,
  src TEXT, dst TEXT, fingerprint TEXT UNIQUE NOT NULL, incident_id INTEGER REFERENCES incidents(id));
CREATE INDEX IF NOT EXISTS product_time ON product_events(product,occurred DESC,id DESC);
CREATE INDEX IF NOT EXISTS product_recent ON product_events(occurred DESC,id DESC);
CREATE INDEX IF NOT EXISTS product_link ON product_events(incident_id,occurred) WHERE incident_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS product_received ON product_events(product,collected);
CREATE TABLE IF NOT EXISTS product_feeds(
  feed TEXT PRIMARY KEY, source_key TEXT NOT NULL, kind TEXT NOT NULL,
  paused INTEGER NOT NULL DEFAULT 0, generation INTEGER NOT NULL DEFAULT 0,
  checked INTEGER, state TEXT NOT NULL DEFAULT 'waiting', reason TEXT, errors INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0, retry INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS product_progress(
  feed TEXT PRIMARY KEY REFERENCES product_feeds(feed) ON DELETE CASCADE,
  cursor TEXT NOT NULL DEFAULT '', paged INTEGER NOT NULL DEFAULT 0,
  advanced INTEGER, fresh INTEGER, lag INTEGER);
CREATE TABLE IF NOT EXISTS product_wait(
  feed TEXT NOT NULL REFERENCES product_feeds(feed) ON DELETE CASCADE,
  file_key TEXT NOT NULL, stamp TEXT, since INTEGER NOT NULL, remaining INTEGER NOT NULL,
  PRIMARY KEY(feed,file_key));
CREATE TABLE IF NOT EXISTS product_pressure(
  feed TEXT NOT NULL, file_key TEXT NOT NULL, observed INTEGER NOT NULL, motion INTEGER NOT NULL,
  delta INTEGER, interval_ms INTEGER, growth INTEGER NOT NULL, rising_since INTEGER,
  phase TEXT NOT NULL, PRIMARY KEY(feed,file_key),
  FOREIGN KEY(feed,file_key) REFERENCES product_wait(feed,file_key) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS product_window(
  feed TEXT NOT NULL, file_key TEXT NOT NULL, samples TEXT NOT NULL,
  PRIMARY KEY(feed,file_key),
  FOREIGN KEY(feed,file_key) REFERENCES product_pressure(feed,file_key) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS product_sample(
  feed TEXT PRIMARY KEY REFERENCES product_feeds(feed) ON DELETE CASCADE,
  observed INTEGER NOT NULL, interval_ms INTEGER, processed INTEGER NOT NULL, added INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS product_offsets(
  feed TEXT NOT NULL, file_key TEXT NOT NULL, stamp TEXT NOT NULL, position INTEGER NOT NULL,
  digest BLOB NOT NULL, complete INTEGER NOT NULL, reason TEXT, PRIMARY KEY(feed,file_key));
CREATE TABLE IF NOT EXISTS product_preview(
  owner INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  token TEXT NOT NULL, expires INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS connectors(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, type TEXT NOT NULL, base_url TEXT,
  collect INTEGER NOT NULL DEFAULT 0, respond INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'NOT CONNECTED', last_test INTEGER, detail TEXT);
"""


def now_ms():
    return int(time.time() * 1000)


def rollback(c):
    """되돌린다. 디스크가 가득 차면 SQLite가 스스로 되돌리는데, 그 뒤의 ROLLBACK은 '열린 트랜잭션이 없다'는 다른 오류를 내서 진짜 까닭을 가린다."""
    if c.in_transaction:
        c.execute("ROLLBACK")


def _connect(path, readonly=False, sync="NORMAL"):
    uri = f"file:{path}?mode=ro" if readonly else f"file:{path}"
    c = sqlite3.connect(uri, uri=True, timeout=10, isolation_level=None, check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=10000")
    c.execute("PRAGMA cache_size=-32768")      # 프로세스당 캐시 상한 32 MiB
    c.execute("PRAGMA mmap_size=0")
    if not readonly:
        c.execute(f"PRAGMA synchronous={sync}")
    return c


def init_events(path, tokenizer="unicode61"):
    """반입기 전용 RW 연결. 스키마가 없으면 생성한다."""
    import os
    new = not os.path.exists(path)
    c = _connect(path)
    if new:
        c.execute("PRAGMA auto_vacuum=INCREMENTAL")  # DB 생성 시에만 유효
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(EVENTS_SCHEMA.replace("{tokenizer}", tokenizer))
    c.execute("INSERT OR IGNORE INTO meta VALUES('fts_tokenizer', ?)", (tokenizer,))
    from . import alert_hours
    c.executescript(alert_hours.SCHEMA)
    alert_hours.verify(c)
    _init_source_hours(c)
    from . import maskcheck
    maskcheck.init(c)
    return c


def recount_source_hours(c):
    """집계를 최근 로그로 다시 센다. 부르는 쪽의 트랜잭션 안에서 돈다."""
    c.execute("DELETE FROM source_hours")
    c.execute("INSERT INTO source_hours SELECT ts/3600000 h, ifnull(agent_id,x'') a, ifnull(location,x'') l, agent_name, decoder, max(ts), count(*),"
              " sum(kind='alert') FROM events INDEXED BY ev_ts WHERE ts>=? AND test=0 GROUP BY h, a, l", (now_ms() - SOURCE_HOURS_DAYS * 86400_000,))


def _init_source_hours(c):
    """집계 표가 없으면(새 DB, 예전 판의 DB) 만들고 최근 로그로 한 번 채운다. 한 트랜잭션이라 덜 찬 표가 보이는 때는 없다."""
    has = "SELECT 1 FROM sqlite_master WHERE name='source_hours'"
    if c.execute(has).fetchone():
        return
    c.execute("BEGIN IMMEDIATE")
    try:
        if not c.execute(has).fetchone():
            for sql in SOURCE_HOURS:
                c.execute(sql)
            recount_source_hours(c)
        c.execute("COMMIT")
    except BaseException:
        rollback(c)
        raise


def _ev_host(snapshot):
    """증거 스냅샷(원본 JSON) → 자산 이름. 반입과 같은 매핑을 써야 에이전트 없는 장비가 Manager로 나오지 않는다."""
    from .normalize import fields, loads
    try:
        return fields(loads(snapshot))["agent_name"]
    except (ValueError, TypeError, AttributeError):
        return None


def _product_upgrade(c):
    """표시 이름과 재사용되는 rowid로는 예전 관측의 실제 출처를 판단할 수 없다."""
    if c.execute("SELECT 1 FROM sqlite_master WHERE name='product_source_v2'").fetchone():
        return
    c.execute("BEGIN IMMEDIATE")
    try:
        if c.execute("SELECT 1 FROM sqlite_master WHERE name='product_source_v2'").fetchone():
            return
        c.execute("ALTER TABLE connectors ADD COLUMN source_key TEXT")
        c.execute("ALTER TABLE connectors ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")
        c.execute("UPDATE connectors SET source_key=lower(hex(randomblob(16)))")
        c.execute("CREATE UNIQUE INDEX connector_key ON connectors(source_key)")
        c.execute("""CREATE TRIGGER connector_identity AFTER INSERT ON connectors WHEN NEW.source_key IS NULL
                     BEGIN UPDATE connectors SET source_key=lower(hex(randomblob(16))) WHERE id=NEW.id; END""")
        c.execute("""CREATE TRIGGER connector_revision AFTER UPDATE OF name,type,base_url,collect ON connectors
                     BEGIN UPDATE connectors SET revision=OLD.revision+1 WHERE id=NEW.id; END""")
        c.execute("ALTER TABLE product_events ADD COLUMN source_key TEXT")
        c.execute("ALTER TABLE product_events ADD COLUMN method TEXT NOT NULL DEFAULT 'legacy'")
        c.execute("CREATE INDEX product_source_time ON product_events(source_key,occurred DESC,id DESC)")
        c.execute("DELETE FROM product_preview")  # 구판의 미리보기는 출처를 검증할 수 없다.
        c.execute("""CREATE TABLE product_batches(
            id INTEGER PRIMARY KEY, source_key TEXT, origin TEXT NOT NULL, kind TEXT NOT NULL,
            method TEXT NOT NULL, stamp INTEGER NOT NULL, added INTEGER NOT NULL, duplicates INTEGER NOT NULL,
            failed INTEGER NOT NULL, reason TEXT, newest INTEGER, successful INTEGER NOT NULL)""")
        c.execute("""INSERT INTO product_batches(origin,kind,method,stamp,added,duplicates,failed,newest,successful)
                     SELECT origin,kind,'legacy',collected,count(*),0,0,max(occurred),0
                     FROM product_events GROUP BY origin,kind,collected""")
        c.execute("CREATE INDEX product_source_v2 ON product_batches(kind,stamp)")
        c.execute("COMMIT")
    finally:
        rollback(c)


def open_soc(path, events_path=None):
    """웹 프로세스 연결: soc.db RW(synchronous=FULL — 증거·감사·대응 상태 내구성), events.db는 읽기 전용 ATTACH."""
    c = _connect(path, sync="FULL")
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    from . import intelligence, detection
    c.executescript(SOC_SCHEMA)
    if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='first_risk'").fetchone():
        # A legacy score is the last saved value, with no reliable original evaluation time.
        try:
            c.executescript("BEGIN IMMEDIATE;"+intelligence.SCHEMA+detection.SCHEMA+"""
              INSERT OR IGNORE INTO first_risk(iid,at,version,score,factors)
              SELECT id,0,'legacy',risk_score,risk_detail FROM incidents WHERE risk_detail IS NOT NULL;
              COMMIT;""")
        finally:
            rollback(c)
    else:
        c.executescript(intelligence.SCHEMA+detection.SCHEMA)
    _product_upgrade(c)
    # 자동 반입만 있는 대형 DB에서도 빈 수동 반입 목록을 찾기 위해 전체 행을 훑지 않는다.
    c.execute("CREATE INDEX IF NOT EXISTS product_method_time ON product_events(method,occurred DESC,id DESC)")
    c.create_function("ev_host", 1, _ev_host, deterministic=True)
    from .masking import mask
    from .store import visible
    c.create_function("hn_mask", 1, lambda t: mask(t)[0], deterministic=True)      # 화면에 보이는 제목으로만 찾는다(예전 판은 제목을 가리지 않고 저장했다)
    c.create_function("hn_visible", 3, visible, deterministic=True)
    if events_path:
        c.execute("ATTACH DATABASE ? AS ev", (f"file:{events_path}?mode=ro",))
    return c
