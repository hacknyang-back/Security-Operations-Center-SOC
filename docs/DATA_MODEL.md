# Data model — HackNyang SOC Sentinel

스키마의 원본은 `soc/db.py`(`EVENTS_SCHEMA`, `SOC_SCHEMA`)다. 이 문서는 그 내용과, 값을 채우는 코드(`soc/normalize.py`, `soc/ingest.py`, `soc/incidents.py`, `soc/soar.py`, `soc/ai.py`, `soc/routes/`)를 읽고 정리했다. 기준일 2026-12-10.

상태: 스키마와 반입·검색 경로는 **IMPLEMENTED**(자동 테스트, 합성 10만 건 벤치). 실제 Wazuh가 만든 JSON으로는 확인하지 않았다(실제 Wazuh 연동 검증 전). 아래 필드 매핑은 코드가 읽는 경로를 적은 것이고, 실제 출력에 그 필드가 있는지는 별도 확인 대상이다.

## 1. 공통 규칙

- DB는 둘이다. `data_dir/events.db`는 `hnsoc-ingest`만 쓰고 보존 삭제 대상이다. `data_dir/soc.db`는 `hnsoc-web`이 쓰고 보존 삭제 대상이 아니다. 웹은 `events.db`를 읽기 전용으로 ATTACH해 `ev.events`처럼 읽는다.
- 시각 컬럼은 따로 적지 않으면 **epoch 밀리초(UTC) INTEGER**다. 화면 표시는 설정 시간대(`timezone`, 기본 `Asia/Seoul`)로 바꾼다.
- JSON을 담는 컬럼은 TEXT다.
- `SOC_SCHEMA`에는 FOREIGN KEY 선언이 없다. `incident_id`, `run_id`, `analysis_id` 같은 참조는 코드가 맞춘다.
- PRAGMA: 둘 다 WAL, `busy_timeout=10000`, `mmap_size=0`, 연결당 `cache_size` 상한. `events.db`는 `synchronous=NORMAL`, 생성 시 `auto_vacuum=INCREMENTAL`. `soc.db`는 `synchronous=FULL`.

## 2. events.db

### 2.1 events

경보와 전체 이벤트를 한 테이블에 두고 `kind`로 구분한다(`docs/DECISIONS.md` 3번). 건수는 항상 kind별로 센다.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | 반입 순서. 상관분석 커서, 실시간 모니터, 키셋 페이지의 보조 키 |
| `uid` | TEXT NOT NULL UNIQUE | 중복 제거 키(2.2) |
| `kind` | TEXT NOT NULL | `alert`(alerts.json) 또는 `event`(archives.json) |
| `ts` | INTEGER NOT NULL | Wazuh `timestamp`(Manager 처리 시각) |
| `orig_ts` | TEXT | 원본 발생 시각. 원문 표기 그대로이며 파싱하지 않는다 |
| `ingested_at` | INTEGER NOT NULL | SOC가 DB에 넣은 시각 |
| `agent_id`, `agent_name`, `agent_ip` | TEXT | Wazuh 에이전트 |
| `rule_id` | TEXT | 규칙 ID(경보에만 있다) |
| `rule_level` | INTEGER | `rule.level`. 정수가 아니면 NULL |
| `rule_desc` | TEXT | 규칙 설명 |
| `rule_groups` | TEXT | `,그룹1,그룹2,` 형태. 앞뒤 쉼표를 붙여 `LIKE '%,그룹,%'`로 찾는다 |
| `mitre` | TEXT | `rule.mitre` 객체의 JSON |
| `src_ip`, `dst_ip`, `user` | TEXT | 2.5의 매핑 |
| `decoder`, `program`, `location` | TEXT | 디코더 이름, 프로그램 이름, 로그 출처 |
| `message` | TEXT | `full_log` 또는 대표 메시지. FTS 대상 |
| `test` | INTEGER NOT NULL DEFAULT 0 | 1 = 부하·합성 데이터(2.4) |
| `raw` | TEXT NOT NULL | Wazuh JSON 한 줄 원문. 고치지 않는다 |

행은 INSERT와 보존 DELETE만 일어난다. UPDATE하는 코드는 없다.

### 2.2 uid 형식과 중복 제거

`soc/normalize.py` `normalize`가 만든다.

| 경우 | 형식 |
|---|---|
| `kind=alert`이고 JSON에 `id`가 있음 | `a:<Wazuh id>` |
| 그 밖(archives, `id` 없는 경보) | `<kind 첫 글자>:<sha256(줄) 앞 32자>:<파일 정체성>:<offset>` (예: `e:…:…:1234`) |

- 파일 정체성은 그 파일 첫 줄의 sha256 앞 16자다. 이름이 바뀌거나 gzip으로 압축돼도 같다.
- offset은 줄이 시작하는 바이트 위치다(gzip 파일은 압축을 푼 기준).
- 규칙: `uid`가 UNIQUE이고 `INSERT OR IGNORE`로 넣는다. 같은 파일을 다시 읽으면 같은 uid가 나오므로 건수가 늘지 않는다. 무시된 줄은 `ingest_status.total`에 더하지 않는다.
- 경보 uid에는 파일 정체성이 들어가지 않는다. Wazuh `id`가 `alerts.json` 안에서 유일하다는 전제다(2026-12-25에 시험 환경의 경보 153,330건에서 겹치는 `id` 0).
- 같은 로그라도 `archives.json`의 `id`는 `alerts.json`과 다를 수 있고, archives 안에서는 여러 줄이 같은 `id`를 갖기도 한다. 경보와 그 사본은 `id`가 아니라 시각·자산·위치·규칙·원문으로 짝짓는다.

### 2.3 시각 세 가지

| 컬럼 | 출처 | 용도 |
|---|---|---|
| `ts` | Wazuh JSON의 `timestamp`를 `%Y-%m-%dT%H:%M:%S[.%f]%z`로 파싱. 실패하면 그 줄은 `ingest_errors`로 간다 | 검색 범위, 정렬, 보존 기준, 상관분석 창 |
| `orig_ts` | `predecoder.timestamp` → `data.win.system.systemTime` → `data.timestamp` 중 처음 값이 있는 것(문자열 그대로) | 표시용. syslog 시각처럼 연도·시간대가 없을 수 있어 계산에 쓰지 않는다 |
| `ingested_at` | 반입 배치를 시작한 시각 | 반입 지연 = `ingested_at - ts` (`store.ingest_delay`) |

### 2.4 test 플래그

- 1이 되는 조건은 두 가지가 **동시에** 참일 때뿐이다: (1) 부하 시험 모드가 켜져 있다, (2) 원문 줄에 `HNSOC-LOADTEST`가 들어 있다.
- 부하 시험 모드는 `data_dir/loadtest.until` 파일에 적힌 만료 시각(epoch 초)이 현재보다 뒤일 때만 켜진 것으로 본다(`soc/ingest.py` `loadtest_active`). `scripts/loadgen.py`가 시작할 때 만들고 끝나면 지운다. `scripts/bench.py`는 별도 DB에서 설정 값 `loadtest: True`로 켠다.
- 로그 내용만으로는 1이 되지 않는다. 표식 문자열은 공격자가 로그에 넣을 수 있기 때문이다(`docs/DECISIONS.md` 14번, `tests/test_security.py`).
- 판정은 배치(트랜잭션)마다 한 번 한다.
- 효과: 검색·집계는 `test` 필터를 주지 않으면 `test=0`만 본다. 상관분석은 `test=1` 경보를 건너뛰고 구성원에서도 뺀다.
- `incidents.is_test`는 이 플래그와 별개다. 사건을 수동으로 만들 때 사람이 체크한 값이다.

### 2.5 Wazuh JSON → 컬럼 매핑

왼쪽부터 처음으로 값이 있는 경로를 쓴다. `null`, 빈 문자열, `-`는 없는 값으로 본다.

| 컬럼 | Wazuh JSON 경로 |
|---|---|
| `ts` | `timestamp` |
| `orig_ts` | `predecoder.timestamp` → `data.win.system.systemTime` → `data.timestamp` |
| `agent_id` / `agent_name` / `agent_ip` | `agent.id` / `agent.name` / `agent.ip`. Manager가 Syslog로 직접 받은 줄(`agent.id` 000이고 `location`이 IP 주소)은 이름·주소를 **보낸 주소(`location`)**로 둔다. `agent_id`는 000 그대로. Syslog 헤더의 호스트 이름은 신뢰하지 않는다. 이 매핑은 `normalize.fields()` 하나에 있고 증거 상세·사건 엔터티·AI 입력도 같이 쓴다 |
| `rule_id` / `rule_level` / `rule_desc` | `rule.id` / `rule.level` / `rule.description` |
| `rule_groups` | `rule.groups`(목록) |
| `mitre` | `rule.mitre`(객체) |
| `src_ip` | `data.srcip` → `data.src_ip` → `data.win.eventdata.ipAddress`. 단, sshd의 줄은 sshd가 스스로 주소를 적는 자리에서 다시 읽고, 그 자리를 모르는 줄이면 비운다(접속자가 이름이나 종료 사유에 넣은 가짜 주소를 Wazuh 디코더가 `srcip`로 뽑기 때문. `soc/normalize.py`의 `_SSHD_FREE`·`_SSHD_FIXED`). `raw`는 그대로다 |
| `dst_ip` | `data.dstip` → `data.dest_ip` → `data.win.eventdata.destinationIp` |
| `user` | `data.dstuser` → `data.srcuser` → `data.win.eventdata.targetUserName` → `data.user` → `syscheck.uname_after`. sshd의 줄은 출발지와 같은 방식(없는 계정은 이름 전체), `groupadd`는 비움(그룹 이름이지 계정이 아니다) |
| `decoder` / `program` / `location` | `decoder.name` / `predecoder.program_name` / `location` |
| `message` | `full_log` → `data.win.system.message` → `"<syscheck.event 또는 fim> <syscheck.path>"` |
| `raw` | 줄 전체 |

명세 §7.2가 예로 든 ECS식 이름(`event.action`, `event.outcome`, `observer.*`, `hacknyang.*` 등)의 컬럼은 코드에 없다. 그런 값은 `raw` 안에만 남는다.

### 2.6 인덱스

"대상 쿼리"는 코드의 WHERE 절 기준이다. 실제 쿼리 플랜은 확인하지 않았다.

| 인덱스 | 정의 | 대상 쿼리 |
|---|---|---|
| (자동) | `uid` UNIQUE | 중복 제거, `store.get`/`get_many`, `alert_state`와의 조인 |
| `ev_ts` | `(ts, kind, test)` | 필터 없는 최근 조회, 히스토그램·건수를 인덱스만으로 계산 |
| `ev_kind_ts` | `(kind, ts)` | kind별 범위 조회, 보존 삭제(`kind=? AND ts<?`) |
| `ev_agent_t` | `(agent_id, ts, test, kind)` — test·kind는 부하 시험 이벤트를 행을 읽지 않고 거르기 위한 것 | 에이전트 필터, 에이전트별 마지막 수신, 상관분석의 자산 묶음, Active Response 검증 조회 |
| `ev_rule_t` | `(rule_id, ts, test, kind) WHERE rule_id IS NOT NULL` | 규칙 필터, 규칙별 탐지 이력 |
| `ev_src_ts` | `(src_ip, ts) WHERE src_ip IS NOT NULL` | IP 필터, 상관분석의 출발지 IP 묶음 |
| `ev_dst_ts` | `(dst_ip, ts) WHERE dst_ip IS NOT NULL` | IP 필터(`src_ip=? OR dst_ip=?`)의 목적지 쪽 |
| `ev_user_ts` | `(user, ts) WHERE user IS NOT NULL` | 사용자 필터 |
| `ev_level_t` | `(rule_level, ts, test, kind) WHERE rule_level IS NOT NULL` | 레벨 조건 검색·히스토그램·경보 목록. 옛 `ev_level_ts`(경보만)는 반입기를 처음 다시 시작할 때 지운다 |

페이지는 `(ts, id)` 키셋으로 넘긴다(`ORDER BY ts DESC, id DESC`, 커서 `ts,id`). OFFSET은 쓰지 않는다.

### 2.7 FTS5

- 가상 테이블 `events_fts(message, rule_desc)`. external-content 방식이다(`content='events'`, `content_rowid='id'`). 원문은 `events` 행에 있고 FTS에는 인덱스만 있다.
- 동기화 트리거 둘: `events_ai`(INSERT 뒤 FTS에 추가), `events_ad`(DELETE 뒤 `'delete'` 명령으로 제거). UPDATE 트리거는 없다. `events`를 UPDATE하지 않는다는 전제다.
- 토크나이저는 DB를 만들 때 `ingest.fts_tokenizer`(기본 `unicode61`)로 정해지고 `meta.fts_tokenizer`에 기록된다. 이미 만든 DB는 설정을 바꿔도 달라지지 않는다. `trigram`은 새 DB에서 고를 수 있다(`docs/DECISIONS.md` 13번).
- 검색식은 `soc/store.py` `fts_query`가 만든다. 공백은 AND, 각 단어는 따옴표로 감싼 구문, 끝의 `*`는 접두 검색, `OR`는 그대로 둔다. 조회는 `e.id IN (SELECT rowid FROM ev.events_fts WHERE events_fts MATCH ?)`다. FTS 문법 오류는 `QueryError`로 바꿔 화면에 보여 준다.

### 2.8 checkpoints, ingest_errors, ingest_status, meta

**checkpoints** — 파일별 재개 지점. 이벤트 INSERT와 같은 트랜잭션에 쓴다.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `path` | TEXT PK | 따라 읽는 파일 경로 |
| `inode` | INTEGER | 그때의 inode. 밀린 회전 파일을 읽는 동안에는 그 파일의 inode |
| `offset` | INTEGER NOT NULL | 다음에 읽을 바이트 위치 |
| `head_hash` | TEXT | 파일 정체성(첫 줄 해시). 없으면 NULL |
| `updated` | INTEGER | 갱신 시각 |

**ingest_errors** — 반입하지 못한 줄. 30일 지난 행은 보존 주기에 지운다.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `ts` | INTEGER NOT NULL | 기록 시각 |
| `path`, `offset` | TEXT, INTEGER | 파일과 줄 시작 위치 |
| `error` | TEXT | 사유(최대 300자). 파싱 오류, `file truncated`, `rotated file not found` 등 |
| `line` | TEXT | 원문(최대 20000자) |

**ingest_status** — 파일별 상태. 2초마다 갱신(들어오는 것이 없으면 6초마다).

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `path` | TEXT PK | |
| `kind` | TEXT | `alert` / `event` |
| `state` | TEXT | `waiting`, `ok`, `cannot open: <사유>` |
| `last_ingest_at`, `last_event_ts` | INTEGER | 마지막 반입 시각, 마지막 레코드의 `ts` |
| `lag_bytes` | INTEGER | 아직 읽지 않은 바이트 |
| `eps` | REAL | 최근 구간의 초당 반입 건수 |
| `total`, `errors` | INTEGER | 누적 반입 건수(중복 제외), 누적 오류 수 |
| `updated` | INTEGER | 갱신 시각. 웹은 15초 넘게 멈추면 반입기 `down`으로 본다 |

**meta** — `key` TEXT PK, `value` TEXT. 지금 쓰는 키: `fts_tokenizer`, 그리고 `mask_check`의 상태인 `mask_rules`(확인할 때의 마스킹 규칙 지문), `mask_from`(이 번호부터 확인이 끝남), `mask_seen`(확인한 마지막 새 줄).

**mask_check** — `id` INTEGER PK(`events.id`). 마스킹이 무언가를 가리거나 아직 확인하지 않은 줄의 번호. viewer의 전문 검색(`store._VISIBLE`)만 읽는다.

- `events`의 INSERT 트리거 `events_mi`가 모든 새 줄을 넣고, 반입기가 확인해 가릴 것이 없는 줄만 뺀다. DELETE 트리거 `events_md`가 지운 줄을 뺀다. 이 표를 모르는 예전 판이 넣은 줄도 그래서 "확인 필요"로 남는다.
- 어떤 줄을 깨끗하다고 보는 조건은 셋 모두다: 번호가 `mask_from` 이상, `mask_rules`가 지금 코드의 지문과 같음, 표에 없음. 하나라도 아니면 줄마다 마스킹해 확인한다(느릴 뿐 결과는 같다).
- `soc/masking.py`가 바뀐 판을 처음 켜면 처음부터 다시 확인한다. 8,192자가 넘는 줄은 확인하지 않고 표에 둔다.

**source_hours** — 데이터 소스(자산 × 위치)별 한 시간 집계. `store.sources`(개요, 데이터 소스, 자산 상세)가 읽는다. 기본 키 `(hour, agent_id, location)`, WITHOUT ROWID.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `hour` | INTEGER | `ts/3600000`(UTC) |
| `agent_id`, `location` | TEXT NOT NULL | `events`와 같은 값. 원래 NULL이면 빈 blob(`x''`)으로 적는다(빈 문자열과 구분) |
| `agent_name`, `decoder` | TEXT | 그 시간의 가장 늦은 로그의 값(같은 ms에 여럿이면 어느 것인지 정하지 않는다) |
| `last_ts` | INTEGER | 그 시간의 가장 늦은 `ts` |
| `n`, `alerts` | INTEGER | 로그 수, 그중 경보 수. 테스트 로그(`test=1`)는 세지 않는다 |

- `events`의 INSERT 트리거 `events_sh`가 채운다. 로그와 같은 트랜잭션이고, 중복으로 무시된 줄은 세지 않는다. DELETE·UPDATE 트리거는 없다: 보존 기간이 1일 이상이면 조회하는 24시간 안의 로그는 지워지지 않고, `events`를 UPDATE하지 않는다. `soc.yaml`에 0일을 적어 그 안까지 지우면 보존 삭제가 집계를 다시 센다.
- 표가 없는 예전 판의 DB는 반입기가 처음 켜질 때 최근 2일 치로 한 번 채운다. 그 전에 콘솔이 먼저 뜨면 `store.sources_scan`이 로그를 직접 센다.
- 24시간·1시간 창의 앞쪽 끝은 시간 중간에 걸린다. 그 조각(각각 한 시간 미만)은 `events`에서 세므로 숫자는 로그를 모두 센 것과 같다(`tests/test_source_hours.py`).

### 2.9 보존 삭제

`soc/ingest.py` `retention`. 반입기가 10분마다 실행한다(시작 직후에는 돌지 않는다).

1. 기간은 `soc.yaml`의 `retention`(기본 `event_days: 7`, `alert_days: 30`)이고, `soc.db`의 `settings.retention`이 있으면 그 값이 우선한다. 화면에서는 이벤트 1~365일, 경보 1~730일로 바꿀 수 있다.
2. kind별로 `ts < 기준`인 행을 2000행씩 DELETE하고 배치 사이에 50 ms 쉰다. 트리거가 FTS를 함께 지운다.
3. 30일 지난 `ingest_errors`와 2일 지난 `source_hours`를 지운다.
4. 지운 행이 있으면 `PRAGMA incremental_vacuum(20000)`, `wal_checkpoint(TRUNCATE)`를 실행한다.

지워지지 않는 것: `soc.db`의 모든 것. 사건 증거(`evidence.snapshot`)가 여기에 든다. 원본 이벤트가 지워진 뒤에는 `alert_state` 행만 남을 수 있다. 이를 정리하는 코드는 없다.

### 2.10 경보와 원본 이벤트의 연결(실험적)

`store.related_event`: 경보와 `agent_id`, `location`, `message`가 같고 `ts`가 ±2초 안인 `kind='event'` 행 가운데 가장 가까운 것. 없으면 "연결 불확실"로 표시한다. 정확도는 **NOT TESTED**다(실제 Wazuh 출력으로 확인 필요).

## 3. soc.db

### 3.1 계정·세션·감사·설정

**users**

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `username` | TEXT NOT NULL UNIQUE | |
| `pw_hash` | TEXT NOT NULL | argon2 해시 |
| `role` | TEXT NOT NULL | `admin` / `analyst` / `viewer` (CHECK) |
| `responder` | INTEGER DEFAULT 0 | 1 = 대응 승인 권한. viewer에게는 줄 수 없다 |
| `must_change` | INTEGER DEFAULT 0 | 1 = 다음 로그인 때 비밀번호 변경 강제 |
| `disabled` | INTEGER DEFAULT 0 | 1 = 로그인 불가 |
| `created` | INTEGER NOT NULL | |

**sessions**

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `token_hash` | TEXT PK | 세션 토큰의 sha256. 토큰 자체는 저장하지 않는다 |
| `user_id` | INTEGER NOT NULL | |
| `csrf` | TEXT NOT NULL | 세션별 CSRF 토큰 |
| `created`, `expires` | INTEGER NOT NULL | 수명 12시간. 만료 행은 다음 로그인 때 지운다 |
| `ip` | TEXT | 로그인한 주소 |

**audit** — 추가만 한다. 지우거나 고치는 코드는 없다.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `ts` | INTEGER NOT NULL | |
| `actor` | TEXT NOT NULL | 사용자 이름 또는 `system`, `correlation`, `soar`, `ai`, `automation` |
| `actor_type` | TEXT DEFAULT 'human' | `human` / `ai` / `automation` / `system` |
| `action` | TEXT NOT NULL | 예: `login.ok`, `denied`, `incident.create`, `soar.approve`, `ai.request` |
| `target` | TEXT | 대상(예: `run:12`, `incident:3`) |
| `detail` | TEXT | JSON |
| `ip` | TEXT | 요청 주소 |

**settings** — `key` TEXT PK, `value` TEXT(JSON). 코드가 쓰는 키: `retention`, `ai`, `ai_last_test`, `corr_cursor`(상관분석이 처리한 마지막 `events.id`), `corr_seen_ts`(처리한 경보의 가장 늦은 시각), `lab:<username>`(실습 진행 체크), `self_approval`(true면 자기 요청을 스스로 승인할 수 있음. 없으면 false).

### 3.2 경보 상태·억제

**alert_state** — 경보의 운영 상태. 행이 없는 경보는 `new`로 본다.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `uid` | TEXT PK | `events.uid` |
| `status` | TEXT DEFAULT 'new' | `new` / `ack` / `closed` / `false_positive` |
| `assignee` | TEXT | 담당자 |
| `incident_id` | INTEGER | 마지막으로 연결한 사건. 인덱스 `as_incident` |
| `suppressed_by` | INTEGER | 적용된 억제 규칙 `suppressions.id` |
| `updated` | INTEGER | |

**suppressions** — 조건은 모두 AND이고 빈 조건은 무시한다. `enabled=1`, `approved_by`가 있고 만료 전일 때만 적용된다.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `name`, `reason` | TEXT NOT NULL | 이름, 사유 |
| `rule_id`, `agent_id`, `src_ip`, `user` | TEXT | 일치 조건(하나 이상 필요). `agent_id`에는 에이전트 번호나 자산 이름을 넣는다(에이전트 없는 장비는 번호가 모두 000이라 이름으로만 하나를 가리킬 수 있다) |
| `created_by` | TEXT NOT NULL | |
| `approved_by` | TEXT | 승인자. NULL이면 적용되지 않는다 |
| `created`, `expires` | INTEGER NOT NULL | 만료는 생성 시 1~90일 |
| `enabled` | INTEGER DEFAULT 1 | |
| `hits` | INTEGER DEFAULT 0 | 억제한 경보 수 |

### 3.3 사건·증거·타임라인

**incidents** — 인덱스 `inc_corr(corr_rule, corr_key, status)`는 상관분석이 같은 묶음의 열린 사건을 찾는 데 쓴다.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `title` | TEXT NOT NULL | |
| `severity` | TEXT DEFAULT 'medium' | 위험 점수에서 계산(5절) |
| `status` | TEXT DEFAULT 'new' | `new` / `investigating` / `contained` / `closed` |
| `assignee` | TEXT | |
| `source` | TEXT NOT NULL | `correlation` / `manual` / `hunt` |
| `corr_rule`, `corr_key` | TEXT | 상관 규칙 ID와 묶음 키(예: `ip:203.0.113.5`). 에이전트 없는 Syslog 장비는 `agent:000@<보낸 주소>` |
| `risk_score` | INTEGER DEFAULT 0 | 근거 항목 점수의 합 |
| `risk_detail` | TEXT | JSON 목록 `[요인, 점수, 이유]` |
| `classification` | TEXT | `true_positive` / `false_positive` / `benign` / `test`. 종료 때 필수 |
| `close_reason` | TEXT | 종료 사유. 종료 때 필수 |
| `is_test` | INTEGER DEFAULT 0 | 1 = 테스트 사건. 기본 목록과 지표에서 뺀다 |
| `created`, `created_by` | INTEGER, TEXT | |
| `acked_at`, `closed_at` | INTEGER | 처음 `new`를 벗어난 시각, 종료 시각 |
| `first_event_ts`, `last_event_ts` | INTEGER | 증거 `event_ts`의 최솟값·최댓값 |
| `updated` | INTEGER NOT NULL | |

**evidence** — 4절 참고. `UNIQUE(incident_id, event_uid)`.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | AI 분석에서는 `E<id>`로 인용한다 |
| `incident_id` | INTEGER NOT NULL | |
| `event_uid` | TEXT NOT NULL | `events.uid` |
| `kind` | TEXT NOT NULL | `alert` / `event` |
| `event_ts` | INTEGER NOT NULL | 원본의 `ts` |
| `summary` | TEXT | `[규칙 ID] 규칙 설명` 또는 메시지(최대 300자) |
| `snapshot` | TEXT NOT NULL | `events.raw`의 복사본 |
| `sha256` | TEXT NOT NULL | `snapshot`의 SHA-256(16진) |
| `added_by`, `actor_type` | TEXT | 추가한 주체와 유형 |
| `added_at` | INTEGER NOT NULL | |
| `note` | TEXT | 추가 사유(예: 상관 규칙 설명, `enrich.search ±30분 · 같은 상대 주소`, 노드 사이 이동). 점의 뒤는 `docs/PLAYBOOKS.md` 5절의 이유. 다음 이동을 이을 때 이 값을 읽는다 |

인덱스 `evi_ts(event_ts)`는 상관분석이 최근의 침입 증거를 찾는 데 쓴다. `summary`는 마스킹한 뒤에 300자로 자른 것이다.

**timeline** — 사람·AI·자동화의 기록. 관측 사실은 여기에 넣지 않고 화면에서 `evidence`로 합성한다(`type=observed`). 인덱스 `tl_inc(incident_id, ts)`.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `incident_id` | INTEGER NOT NULL | |
| `ts` | INTEGER NOT NULL | |
| `type` | TEXT NOT NULL | `note` / `status` / `analysis` / `response` |
| `actor`, `actor_type` | TEXT | |
| `body` | TEXT NOT NULL | |
| `ref` | TEXT | 관련 객체(예: `run:12`, `analysis:4`) |

**iocs** — `id`, `incident_id`, `type`(화면에서 `ip`/`domain`/`hash`/`user`/`file`/`url`), `value`, `note`, `added_by`, `ts`. `UNIQUE(incident_id, type, value)`.

**watchlist** — `id`, `type`(`asset`/`user`/`ip`/`domain`), `value`, `label`, `weight`(기본 10, 화면 입력은 0~50), `note`, `added_by`, `ts`. `UNIQUE(type, value)`. 위험 점수는 `asset`, `user`, `ip`만 반영한다.

**saved_searches** — `id`, `name`, `query`(검색 필터의 JSON), `owner`, `ts`.

### 3.4 플레이북 실행

상태 값과 전이는 `docs/PLAYBOOKS.md` 참고.

**playbook_runs**

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `playbook` | TEXT NOT NULL | 플레이북 id |
| `incident_id` | INTEGER | 사건(실행 요청에는 반드시 있다) |
| `target` | TEXT DEFAULT '' | 대상의 JSON(키 정렬). 예: `{"agent_id": "001", "src_ip": "203.0.113.5"}` |
| `status` | TEXT NOT NULL | `pending` / `running` / `waiting_approval` / `verifying` / `succeeded` / `failed` / `cancelled` / `interrupted` |
| `params` | TEXT NOT NULL | 현재 코드에서는 `target`과 같은 문자열 |
| `params_hash` | TEXT NOT NULL | sha256(`[definition, 대상, target 문자열]`의 JSON) |
| `definition` | TEXT NOT NULL | 요청 시점 플레이북 정의의 JSON 사본. 실행은 이 사본으로 한다 |
| `requested_by`, `actor_type` | TEXT | 요청자와 유형(`human` / `automation`) |
| `approved_by`, `approved_at` | TEXT, INTEGER | 승인자와 시각 |
| `created`, `started`, `finished` | INTEGER | |
| `cancel_requested` | INTEGER DEFAULT 0 | 1 = 중지 요청됨 |
| `error` | TEXT | 실패·중지 사유 |

고유 인덱스 `run_lock`: `(playbook, ifnull(incident_id,0), target) WHERE status IN ('pending','running','waiting_approval','verifying')`. 같은 사건·플레이북·대상의 활성 실행을 하나로 제한한다.

**run_steps** — `UNIQUE(run_id, idx)`.

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `run_id`, `idx` | INTEGER NOT NULL | 실행과 단계 순서(0부터) |
| `step_id` | TEXT NOT NULL | 플레이북의 단계 id |
| `action` | TEXT | Action 이름. 승인 단계는 `approval` |
| `status` | TEXT DEFAULT 'pending' | `pending` / `running` / `waiting_approval` / `verifying` / `succeeded` / `failed` / `skipped` / `cancelled` |
| `request` | TEXT | 자리표시자를 채우고 검증한 입력(JSON) |
| `response` | TEXT | Action 실행 결과(JSON). 승인 단계는 승인자·해시·사유 |
| `verification` | TEXT | 검증 결과 문장 |
| `error` | TEXT | |
| `started`, `finished` | INTEGER | |

### 3.5 AI 분석

**ai_analyses**

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `incident_id` | INTEGER NOT NULL | |
| `provider`, `model` | TEXT | Provider 이름, 실제 응답한 모델 |
| `requested_by` | TEXT NOT NULL | |
| `mode` | TEXT DEFAULT 'assisted' | `assisted`(사람 요청) / `monitoring`(자동 예약) |
| `status` | TEXT NOT NULL | `running` / `done` / `failed` |
| `created`, `duration_ms` | INTEGER | |
| `tokens_in`, `tokens_out` | INTEGER | Provider가 알려 준 경우 |
| `sent_evidence` | TEXT | 보낸 증거 ID 목록(JSON, `["E1","E2"]`) |
| `masked_count` | INTEGER | 전송 전에 가린 건수 |
| `result` | TEXT | 구조화 응답(JSON) |
| `invalid_refs` | TEXT | 보낸 범위 밖이거나 없는 증거 ID(JSON). "근거 불일치" |
| `error` | TEXT | |

**ai_evaluations** — 사람의 평가. `id`, `analysis_id`, `analyst`, `verdict`(`adopt`/`modify`/`reject`, CHECK), `human_classification`, `evidence_fit`(INTEGER), `notes`, `ts`.

### 3.6 connectors

| 컬럼 | 타입 | 의미 |
|---|---|---|
| `id` | INTEGER PK | |
| `name` | TEXT NOT NULL UNIQUE | |
| `type` | TEXT NOT NULL | 자유 입력(예: `firewall`) |
| `base_url` | TEXT | 허용 목록을 통과한 https URL |
| `collect` | INTEGER DEFAULT 0 | 수집 소스 표시. 이 값을 읽어 동작하는 코드는 없다 |
| `respond` | INTEGER DEFAULT 0 | 항상 0. 1로 바꾸는 코드가 없다 |
| `status` | TEXT DEFAULT 'NOT CONNECTED' | 코드가 넣는 값은 `NOT CONNECTED`, `PARTIAL` 둘 |
| `last_test` | INTEGER | 마지막 연결 테스트 시각 |
| `detail` | TEXT | 테스트 결과 문장 |

계약은 `docs/CONNECTOR_CONTRACT.md` 참고.

## 4. 증거 스냅샷과 sha256

`soc/incidents.py` `add_evidence`가 하는 일:

1. uid로 `ev.events`에서 원본 행을 읽는다. 이미 보존 삭제된 uid는 "못 찾음" 목록으로 돌려준다.
2. `BEGIN IMMEDIATE` 트랜잭션에서 `events.raw`를 그대로 `evidence.snapshot`에 넣고 `sha256(snapshot)`을 함께 저장한다. `INSERT OR IGNORE`라 같은 사건에 같은 이벤트는 한 번만 들어간다.
3. 실제로 저장된 행 수만 "추가됨"으로 센다. 경보라면 `alert_state.incident_id`를 갱신한다. 사건의 `first_event_ts`·`last_event_ts`와 위험 점수를 다시 계산한다.

의미와 한계:

- 스냅샷은 `soc.db`에 있으므로 이벤트 보존 삭제의 영향을 받지 않는다.
- `evidence_ok`는 저장된 스냅샷의 해시가 기록된 해시와 같은지만 본다. 저장 뒤 내용이 바뀌었는지 알아내는 수단이다. 원본의 진위나 변조 불가능성을 보증하지 않는다. 해시와 스냅샷이 같은 행에 있다.
- 증거 행을 고치거나 지우는 코드는 없다.
- 화면·보고서·AI에는 마스킹 사본이 나간다. 원본 스냅샷 조회(`/api/evidence/{id}?original=1`)와 내보내기(`/incidents/{id}/evidence.json`)는 analyst 이상만 가능하고 감사 기록된다.

## 5. 심각도 구간

경보(`rule.level`, `docs/DECISIONS.md` 10번, `webcore.sev_of_level`와 `store.severity_distribution`):

| `rule_level` | 심각도 |
|---|---|
| 0~6 | low |
| 7~11 | medium |
| 12~14 | high |
| 15 | critical |
| NULL | none(이벤트 등 규칙 없는 행) |

사건(`incidents.score`): 위험 점수 = 근거 항목 점수의 합이고, 합으로 `severity`를 정한다.

| 항목 | 점수 |
|---|---|
| 최고 규칙 레벨 | 연결된 경보의 `rule.level` 최댓값 × 4 |
| 반복 | 경보가 2건 이상이면 `5·log2(경보 수)` 반올림, 상한 20 |
| MITRE 전술 | 관측된 전술 수 × 5, 상한 20 |
| 워치리스트 | 일치한 항목의 `weight`(asset·user·ip) |

| 위험 점수 | 사건 심각도 |
|---|---|
| 90 이상 | critical |
| 65~89 | high |
| 40~64 | medium |
| 39 이하 | low |
