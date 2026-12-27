# Architecture — HackNyang SOC Sentinel

저장소의 코드(`soc/`, `deploy/`, `scripts/`)를 읽고 정리한 구성요소와 데이터 흐름이다. 기준일 2026-12-10.

상태: 이 문서의 동작은 코드와 자동 테스트(`tests/`) 기준으로 **IMPLEMENTED**다. 2026-12-14 기준으로 실제 Wazuh Manager 4.14.11과 에이전트 2대(Linux, Windows)에서 설치 스크립트·systemd 유닛·Wazuh 설정 스크립트를 실행해 확인했다(새 VM 설치 포함). 기능별 상태는 `docs/FEATURE_INVENTORY.md`가 기준이다.

## 1. Lab Edition의 뜻

- Wazuh 중앙 스택 가운데 **Manager만** 쓴다. Indexer, Dashboard, Filebeat는 설치하지 않는다(`scripts/verify_install.sh`가 미설치를 점검한다).
- 저장·검색은 SQLite + FTS5, 입력은 Manager가 쓰는 `alerts.json`·`archives.json` 파일이다.
- `deploy/wazuh/apply-lab-config.sh`가 `ossec.conf`에서 바꾸는 값: `jsonout_output=yes`, `alerts_log=yes`, `logall=no`, `logall_json=yes`, `vulnerability-detection/enabled=no`, `indexer/enabled=no`, `auth/use_password=yes`. 여기에 SOAR용 `firewall-drop` Active Response 블록과 사용자 규칙 `hacknyang_rules.xml`을 더한다.
- Indexer에 의존하는 기능(취약점 탐지 등)은 지원하지 않는다(**PLANNED**, Extended Edition 범위). 엔진 상태 화면은 Manager 로그의 indexer 관련 오류를 숨기지 않고 따로 분류해 보여 준다(`soc/routes/ops.py` `health_data`).

## 2. 데이터 흐름

```text
[관제 대상 호스트]                         [SOC VM]
 Wazuh Agent --1514/tcp--> Wazuh Manager (유닛 wazuh-manager)
                             | 디코더 · 규칙 · FIM · Active Response
                             +--> /var/ossec/logs/alerts/alerts.json      경보
                             +--> /var/ossec/logs/archives/archives.json  전체 이벤트
                             |            |  읽기 전용 (ACL u:hnsoc:rX)
                             |            v
                             |    hnsoc-ingest (hnsoc)
                             |      tail -> normalize -> INSERT OR IGNORE + checkpoint (한 트랜잭션)
                             |            v
                             |    events.db (SQLite WAL + FTS5)   writer는 hnsoc-ingest 하나
                             |            |  ATTACH ... mode=ro AS ev
                             |            v
                             +--API-->  hnsoc-web (hnsoc, FastAPI/uvicorn 단일 워커)
                    https://127.0.0.1:55000    |- 스레드: wazuh-poll, correlate, soar x2, ai x1
                    ro 계정 / ar 계정           |- soc.db (RW, synchronous=FULL)
                                               |- AI Provider (선택, 없어도 동작)
                                               v
                                        브라우저 --HTTPS :8443--
```

## 3. 구성요소

| 구성요소 | 프로세스/유닛 | 실행 계정 | 읽는 것 | 쓰는 것 |
|---|---|---|---|---|
| Wazuh Agent | `wazuh-agent` (대상 호스트) | Wazuh 패키지 기본값(이 저장소가 정하지 않음) | 호스트 로그 | Manager로 전송(1514/tcp) |
| Wazuh Manager | `wazuh-manager` | Wazuh 패키지 기본값 | Agent 이벤트, `ossec.conf`, 규칙 | `alerts.json`, `archives.json`, 회전 파일 |
| 반입기 | `hnsoc-ingest.service` (`python -m soc.ingest`) | `hnsoc` | `alerts.json`, `archives.json`, 회전 디렉터리(`*/*/*.json[.gz]`), `soc.db`의 `settings.retention`(mode=ro), `data_dir/loadtest.until` | `events.db` 전체 테이블 |
| 웹 콘솔·API | `hnsoc-web.service` (`python -m soc.web`) | `hnsoc` | `events.db`(읽기 전용 ATTACH `ev`), Wazuh Server API, `soc.yaml`, 환경변수 비밀값, 플레이북 YAML, `/var/ossec/logs` 파일 크기(엔진 상태 화면) | `soc.db`, `data_dir/playbooks/`, `data_dir/backups/`, `data_dir/ai-work/`, `data_dir/initial-admin-password` |
| Wazuh 폴러 | `hnsoc-web` 안 스레드 `wazuh-poll` | `hnsoc` | Wazuh API(ro 계정), 15초 주기 | 프로세스 메모리(에이전트·데몬 상태) |
| 상관분석 | `hnsoc-web` 안 스레드 `correlate` | `hnsoc` | `ev.events`의 새 경보, `suppressions` | `incidents`, `evidence`, `timeline`, `alert_state`, `settings.corr_cursor`, `audit` |
| SOAR 실행기 | `hnsoc-web` 안 스레드 풀 `soar`(2) | `hnsoc` | `playbook_runs.definition`, `ev.events` | `playbook_runs`, `run_steps`, `timeline`, `evidence`; Wazuh API(ar 계정) |
| AI 분석 | `hnsoc-web` 안 스레드 풀 `ai`(1) | `hnsoc` | `evidence` 스냅샷(마스킹 후 전송) | `ai_analyses`, `timeline`, `audit` |
| 측정기 | `hnsoc-measure@.service` (oneshot) | `hnsoc` | `/proc`, `events.db`(mode=ro) | `data_dir/measure/` |

운영 프로세스는 `hnsoc-ingest`와 `hnsoc-web` 두 개다. 웹 프로세스는 `events.db` 파일이 없을 때만 시작 시점에 스키마를 만들고 닫는다(`soc/web.py` `startup`). 그 뒤로는 쓰지 않는다.

## 4. hnsoc-ingest

`soc/ingest.py`의 `Tail` 두 개가 `alerts.json`(kind `alert`)과 `archives.json`(kind `event`)을 따라 읽는다.

- **배치와 체크포인트**: 완성된 줄을 `batch_lines`(기본 1000)줄씩 한 트랜잭션으로 넣는다. 같은 트랜잭션에 `checkpoints`(path, inode, offset, 첫 줄 해시)와 `ingest_status`, 손상 줄의 `ingest_errors`가 함께 들어간다. 그래서 강제 종료 뒤에는 마지막 커밋 지점부터 다시 읽는다.
- **부분 줄**: 개행으로 끝나지 않은 꼬리는 반입하지 않고 다음 주기에 다시 읽는다.
- **파일 정체성**: 첫 줄의 sha256 앞 16자(`head_hash_of`). 이름이 바뀌거나 gzip으로 압축돼도 같다. 첫 줄이 아직 없으면 inode로 비교한다.
- **회전(실행 중)**: 진전이 없을 때(읽을 것이 없거나 개행 없는 꼬리만 남았을 때) `_check_rotation`이 경로의 inode를 확인한다. inode가 바뀌었으면 열어 둔 fd의 잔여분을 끝까지 넣고 다시 연다. 체크포인트는 새 파일의 첫 줄을 넣을 때까지 다 읽은 이전 파일을 가리킨다(그 사이에 하루가 지나가도 아래 절차로 이어 읽는다). 같은 inode가 줄어들었으면(copytruncate) 오류를 기록하고 0부터 다시 읽는다.
- **회전(중단 중)**: 다시 열 때 체크포인트와 현재 파일이 다르면 `_missed_files`가 날짜 폴더(`<연도>/<월>/ossec-*-<일>[-<번호>].json[.gz]`)를 날짜 순서로 보고, 첫 줄 해시가 같은 파일의 남은 부분과 **그 뒤의 모든 날**을 목록으로 만든다. `_poll_missed`가 한 주기에 정해진 양만 읽고, 다 읽으면 현재 파일의 처음으로 넘어간다. 읽는 위치도 같은 트랜잭션으로 체크포인트에 남으므로 도중에 꺼져도 이어 읽는다. 읽는 사이 압축된 파일은 `.gz`로 바꿔 연다. 체크포인트의 파일을 찾지 못하면 `ingest_errors`에 "rotated file not found"를 남기고 체크포인트 뒤에 쓰인 파일은 읽는다. 손상된 압축 파일은 읽히는 데까지 넣고 오류를 남긴다.
- **읽을 수 없는 줄**: 형이 뜻밖이거나(객체, 깨진 글자, 64비트를 넘는 정수) 중첩이 너무 깊은 줄에도 반입기는 멈추지 않는다. 넣을 수 있으면 글자로 바꿔 넣고, 아니면 원문과 함께 `ingest_errors`에 남긴다.
- **DB 잠김·디스크 부족**: 그 주기를 되돌리고 다음 주기에 다시 한다. 프로세스는 끝나지 않는다.
- **중복 방지**: `events.uid`가 UNIQUE이고 `INSERT OR IGNORE`로 넣는다. uid 형식은 `docs/DATA_MODEL.md` 참고.
- **역압**: 파일당 한 주기에 `max_read_bytes`(기본 8 MiB)만 읽는다. 메모리에 올리는 양은 이 한 덩어리가 상한이다(그보다 긴 한 줄은 줄 끝까지만 늘려 읽는다). 남은 양은 `ingest_status.lag_bytes`로 드러난다.
- **상태 노출**: 2초마다(들어오는 것이 없으면 6초마다) `ingest_status`에 state, EPS, 지연 바이트, 누적 건수·오류 수를 쓴다. 웹은 15초 넘게 갱신이 없으면 `down`, `lag_bytes`가 1,000,000을 넘거나 state가 `ok`가 아니면 `warn`으로 표시한다(`soc/webcore.py` `topbar_health`).
- **가림 확인**: 저장할 때 마스킹이 무언가를 가리는 줄인지 한 번 확인해 `mask_check`에 남긴다(`soc/maskcheck.py`, `docs/DATA_MODEL.md` 2.8). viewer의 검색이 그 줄만 다시 확인한다. 한 묶음에 0.5초까지만 쓰고, 남은 줄과 예전 판이 넣은 줄은 한가할 때 이어서 확인한다.
- **보존 삭제**: 10분마다 같은 루프에서 실행한다. 자세한 동작은 `docs/DATA_MODEL.md`의 보존 절.
- **부하 시험 표식**: `data_dir/loadtest.until`이 유효한 동안에만 `HNSOC-LOADTEST`가 들어 있는 줄을 `test=1`로 저장한다(`docs/DECISIONS.md` 14번).

실제 Wazuh의 회전 파일 형태(경로·압축·하드링크 여부)와 archives 항목의 `id` 유무는 실제 Wazuh 연동 검증 전이다(`PROJECT_STATUS.md`).

## 5. hnsoc-web

uvicorn 단일 워커(`workers=1`)로 뜬다. 요청 처리 스레드는 8개로 제한한다(anyio thread limiter). 스레드마다 SQLite 연결을 하나씩 갖는다(`soc/webcore.py` `get_db`, 캐시 8 MiB).

연결은 `soc/slowguard.py`가 지킨다: 머리글 10초, 본문 60초, TLS 맺기 10초 안에 오지 않으면 끊는다. 동시 연결은 한 주소에 300개(같은 서버의 프록시는 세지 않음), 모두 1,000개까지다. 답이 오래 걸리는 것은 끊지 않는다. viewer의 전문 검색은 동시에 둘, 하나에 8초까지다(`soc/store.py` `_run_viewer`).

시작할 때(`soc/web.py` `startup`) 하는 일: data_dir 생성 → `events.db`가 없으면 스키마 생성 → 계정이 하나도 없으면 초기 관리자 생성 → `wazuh`, `correlate`, `soar`, `ai` 모듈의 `start()` 호출 → 감사 로그 `web.start`.

| 백그라운드 | 주기·동시성 | 하는 일 |
|---|---|---|
| `wazuh-poll` | 15초 | `/manager/status`, `/agents`를 조회해 메모리에 둔다(`/manager/info`는 처음과 끊겼다 돌아왔을 때만). 필수 데몬(analysisd, remoted, db, execd) 중 하나라도 running이 아니면 `warn`, 조회 실패면 `down`이고 에이전트 상태는 `unknown`(확인 불가)으로 바뀐다 |
| `correlate` | 5초(한 번에 2000건을 다 채우면 1초) | `settings.corr_cursor` 뒤의 새 경보를 id 순으로 읽어 억제 규칙 적용 → 상관 규칙 4종 평가 → 사건 생성·증거 추가 → 침입 증거가 있는 노드에서 이어진 로그인 성공을 그 사건에 추가(`Hops`). 이미 있던 사건의 위험 점수는 묶음 끝에 한 번 계산한다. 새 사건이면 SOAR·AI의 `on_incident_created`를 부른다 |
| `soar` 풀 | 워커 최대 8(필요할 때만 생김) | 플레이북 실행(`docs/PLAYBOOKS.md`). 시작 시 진행 중이던 실행을 `interrupted`로 바꾼다 |
| `ai` 풀 | 워커 1 | 사건 증거를 마스킹해 Provider에 보내고 구조화 응답의 증거 ID를 검증한다. 시작 시 `running`이던 분석을 `failed`로 바꾼다 |

커서가 `events.db`의 마지막 번호보다 앞서 있으면(DB를 복구했거나 새로 만들었을 때) `settings.corr_seen_ts` 뒤의 첫 경보부터 다시 시작하고 감사 기록 `correlation.cursor_reset`을 남긴다. 경보 하나를 처리하지 못해도 그 뒤의 경보는 이어서 처리한다.

상관분석은 Wazuh의 탐지를 바꾸지 않는다. 억제된 경보도 `events.db`에 그대로 남고, `soc.db`의 `alert_state.suppressed_by`에만 표시된다. 로그인 실패 카운터는 프로세스 메모리에 있다. 단일 워커를 전제로 한 구현이다(`soc/auth.py`의 `shortcut:` 주석).

## 6. Wazuh Server API 사용

`soc/wazuh.py`의 클라이언트 하나를 폴러, 화면, SOAR가 같이 쓴다. 상태: **VERIFIED**(실제 Manager에서 계정 분리·RBAC·기본 비밀번호 거부 확인, `evidence/M01`).

- 주소는 `wazuh.api_url`(기본 `https://127.0.0.1:55000`). `setup-api.sh`가 API를 `127.0.0.1`에만 바인딩한다.
- 인증서는 고정한다. `wazuh.api_cert`(기본 `/etc/hacknyang-soc/wazuh-api.crt`)를 유일한 신뢰 앵커로 쓰고 호스트 이름 검사는 끈다. 파일이 없으면 연결하지 않는다. 검증을 끄는 경로는 없다.
- 계정은 둘이고 비밀값은 환경변수로만 받는다.

| 계정(kind) | 환경변수 | `setup-api.sh`가 주는 권한 | 코드가 부르는 API |
|---|---|---|---|
| 관측 `ro` (`hnsoc-ro`) | `HNSOC_WAZUH_RO_USER/PASS` | 내장 `readonly` 역할 + `logtest:run` | `GET /manager/status`, `/manager/info`, `/manager/logs`, `/manager/logs/summary`, `/agents`, `/rules`, `/syscollector/{id}/…`, `/syscheck/{id}`, `/sca/{id}`, `PUT /logtest` |
| 대응 `ar` (`hnsoc-ar`) | `HNSOC_WAZUH_AR_USER/PASS` | `active-response:command` 허용(전체 에이전트), 같은 권한을 `agent:id:000`에는 거부, `agent:read` | `PUT /active-response?agents_list=<id>`, 연결 테스트용 `GET /security/users/me/policies` |

- 토큰은 프로세스 메모리에만 둔다. 600초마다 새로 받고, 401이면 한 번만 재인증한다. 브라우저로 보내지 않는다.
- Wazuh 관리자 비밀번호는 `/etc/hacknyang-soc/wazuh-admin.pass`(root 0600)에만 남고 SOC 설정에는 들어가지 않는다.

## 7. DB를 둘로 나눈 이유

| | `events.db` | `soc.db` |
|---|---|---|
| 내용 | 경보·이벤트, FTS 인덱스, 반입 체크포인트·상태 | 계정, 세션, 감사, 사건, 증거 스냅샷, 플레이북 실행, AI 분석, 설정 |
| writer | `hnsoc-ingest` 하나 | `hnsoc-web` |
| 보존 삭제 | 대상(기본 이벤트 7일, 경보 30일) | 대상 아님 |
| `synchronous` | `NORMAL` | `FULL` |
| 공통 | WAL, `busy_timeout=10000`, `mmap_size=0`, 연결당 캐시 상한(기본 32 MiB, 웹 스레드는 8 MiB) | |

- 쓰는 프로세스가 하나면 SQLite 쓰기 잠금 경합이 없다. 웹이 만드는 상태(경보 분류, 억제, 사건)는 전부 `soc.db`에 둔다(`docs/DECISIONS.md` 4번).
- 보존 삭제가 사건 증거를 지우지 않는다. 사건에 연결한 이벤트는 원본 JSON을 `soc.db`의 `evidence.snapshot`으로 복사해 둔다.
- 웹 연결은 `soc.db`를 열고 `events.db`를 `file:…?mode=ro`로 ATTACH한다(스키마 이름 `ev`). `events.db`를 읽는 SQL은 `soc/store.py`에 모여 있다. 예외로 상관분석 구성원 조회(`soc/correlate.py`)와 Active Response 검증 조회(`soc/soar.py` `_ar_alert`)가 `ev.events`를 직접 읽는다.
- 반입기는 보존 기간을 읽으려고 `soc.db`를 읽기 전용으로 잠깐 연다. 쓰지는 않는다.

## 8. 프로세스·권한 경계

상태: **VERIFIED**(설치·재설치·새 VM 설치, `evidence/M01`·`M09`·`step03/fresh-install`).

- 서비스 계정 `hnsoc`: 시스템 계정, 셸 `/usr/sbin/nologin`. `wazuh` 그룹에 넣지 않는다.
- Wazuh 로그는 ACL로 읽기만 허용한다. `/var/ossec`, `/var/ossec/logs`에 `u:hnsoc:x`, `logs/alerts`·`logs/archives`에 `u:hnsoc:rX`(재귀)와 default ACL(회전으로 새로 생기는 파일용)을 건다.
- 디렉터리: `/opt/hacknyang-soc`(코드, root 소유, group·other 쓰기 금지), `/etc/hacknyang-soc`(root:hnsoc 0750, `soc.yaml`·`secrets.env`는 0640), `/var/lib/hacknyang-soc`(hnsoc 0750, DB·백업·사용자 플레이북).
- 비밀값은 `hnsoc-web` 유닛만 `EnvironmentFile`로 읽는다. 반입기 유닛에는 넣지 않았다. 다만 두 유닛이 같은 계정이라 파일 권한으로는 구분되지 않는다.

| 유닛 설정 | `hnsoc-ingest` | `hnsoc-web` |
|---|---|---|
| `MemoryHigh` / `MemoryMax` | 160M / 256M | 420M / 640M (claude CLI 자식 프로세스 포함) |
| `CPUWeight` | 50 | 지정 없음 |
| `RestrictAddressFamilies` | `AF_UNIX` (네트워크 소켓 불가) | `AF_UNIX AF_INET AF_INET6` |
| `ReadWritePaths` | `/var/lib/hacknyang-soc` | `/var/lib/hacknyang-soc` |
| `ReadOnlyPaths` | `/var/ossec/logs` | `/etc/hacknyang-soc` |
| `ProtectHome` | yes | 지정 없음 |
| 공통 | `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables`, `ProtectControlGroups`, `Restart=always` | |

Wazuh 유닛에는 자원 제한을 걸지 않는다. 웹 콘솔은 `web.host:web.port`에 바인딩한다. 코드 기본값은 `127.0.0.1:8443`이고 `install.sh`는 실습망 주소로 `soc.yaml`을 만든다(`0.0.0.0` 금지 주석). TLS는 `scripts/gen-tls.sh`가 만든 로컬 CA와 서버 인증서를 쓴다.

## 9. 보안 모델

상태: **IMPLEMENTED**(자동 테스트: 익명 거부, viewer 변경 불가, CSRF 필수, 비밀값 마스킹, 보안 헤더).

- **계정**: 로컬 계정, 비밀번호는 argon2(`argon2-cffi` `PasswordHasher`, memory 19456 KiB, time 2). 정책은 10자 이상, 문자만 또는 숫자만은 거부. 초기 관리자는 무작위 비밀번호로 만들고 첫 로그인 때 변경을 강제한다(`must_change`).
- **세션**: 토큰은 `secrets.token_urlsafe(32)`, DB에는 sha256 해시만 저장한다. 수명 12시간. 쿠키 `hnsoc_session`은 `HttpOnly`, `Secure`, `SameSite=Strict`. 비밀번호 변경·초기화·계정 비활성화 때 그 사용자의 세션을 지운다.
- **로그인 제한**: 사용자 이름과 IP별로 5회 실패하면 300초 잠근다. 없는 계정도 같은 비용으로 검증한다.
- **CSRF**: 세션마다 토큰을 하나 둔다. GET이 아닌 모든 요청은 폼 필드 `_csrf` 또는 헤더 `x-csrf-token`이 일치해야 한다(`soc/webcore.py` `need`). 로그인 폼은 세션이 없으므로 `Origin` 헤더와 `Host`를 비교한다.
- **역할**: 로그인·정적 파일을 뺀 모든 라우트가 `need(perm)`를 거쳐 서버에서 검사한다. 거부는 감사 로그 `denied`로 남는다.

| 권한 | 필요한 조건 | 예 |
|---|---|---|
| `read` | viewer 이상 | 모든 조회 화면, 마스킹된 이벤트·증거 |
| `triage` | analyst 이상 | 경보 분류, 사건 변경, 억제 규칙 생성, AI 분석 요청, 원본 보기·증거 원본 내보내기 |
| `respond` | analyst 이상 | 플레이북 실행 요청, 실행 중지 |
| `approve` | analyst 이상이면서 `responder` 플래그 | 플레이북 승인·거부 |
| `admin` | admin | 계정·보존·백업, AI Provider, Connector, 사용자 플레이북 저장, 감사 로그 조회 |

- **두 사람의 승인**: 대응 실행과 경보 억제는 요청한 사람이 아닌 사람이 승인한다. 승인할 수 있는 다른 계정(활성, 임시 비밀번호를 바꾼 계정)이 없으면 본인이 승인할 수 있고 기록에 `self`가 남는다. 관리자는 설정 `self_approval`로 풀 수 있다(감사 `settings.self_approval`).
- **마스킹**: 화면, 검색 API, 보고서, AI 전송은 마스킹 사본을 쓴다(`soc/masking.py`: 개인 키, Bearer/Basic 토큰, 비밀 이름의 key=value, URL 자격증명, AWS 키, JWT, `sk-` 키, 주민등록번호, 카드 번호, 이메일, 명령줄에 적은 비밀번호, 서비스 토큰). viewer가 가려질 값으로 거르려 하면 값이 있든 없든 같은 말로 거절한다. 원본(`events.raw`, `evidence.snapshot`)은 바꾸지 않는다. 원본은 `original=1`로 요청하며 analyst 이상만 볼 수 있고 `event.view_original`·`evidence.view_original`로 감사 기록된다.
- **감사 로그**: `soc.db`의 `audit`에 행위자와 유형(`human`, `ai`, `automation`, `system`)을 함께 기록한다. 대상은 로그인, 권한 거부, 설정 변경, 사건·증거 변경, 플레이북 요청·승인·종료, AI 요청·결과, Connector 변경 등이다. 감사 행을 지우거나 고치는 코드는 없다.
- **응답 헤더**: CSP(`default-src 'self'`), `X-Frame-Options: DENY`, `nosniff`, HSTS, 정적 파일 외 `Cache-Control: no-store`. OpenAPI 문서 경로는 꺼 두었다.
- **AI**: 로그는 `<untrusted_log_data>` 블록에 넣고 꺾쇠를 이스케이프한다. 도구 실행 권한을 주지 않으며 결과는 제안으로만 저장한다(`soc/ai.py`).
- **대응**: 등록된 Action만 실행하고, 보호 대상은 서버에서 막는다(`docs/PLAYBOOKS.md`).

## 10. 아직 확인하지 못한 것

처음 이 절에 있던 항목(실제 로그 형식과 회전, API RBAC, Active Response와 규칙 651·652 관측, 4 GiB 자원 측정)은 STEP 01에서 실제 Wazuh로 확인했다(`docs/FINAL_REPORT_STEP01.md`). 지금 남은 것:

- 실제 외부 센서(Suricata·방화벽 장비)의 로그, 외부 제품 Connector, Anthropic API·OpenAI 호환 Provider: 대상이 없어 확인하지 못했다.
- 8시간 연속 실행, 7일 보존 기한이 지난 실제 로그의 삭제, 재부팅 뒤 복원, 3노드 부하 한계.
- 기능별 상태는 `docs/FEATURE_INVENTORY.md`, 보안 검사의 미확인 8건은 `docs/STEP05_REPORT.md` 4절.
