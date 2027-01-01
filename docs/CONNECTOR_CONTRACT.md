# Connector contract — 선택 외부 제품 연동

HackNyang SOC Sentinel은 다른 제품 없이 단독으로 동작한다. 기본 수집 경로는 Wazuh Agent/Manager이고 기본 대응 경로는 Wazuh Active Response다. FAC Aegis, KSC Scout 같은 외부 제품은 **선택** Connector다. 없어도 SOC의 완료 판정에 영향을 주지 않는다.

이 문서는 두 가지를 구분해 적는다. 2절은 지금 코드에 있는 것, 3절 이후는 나중을 위한 계약(제안)이다. v1.5.0 파일 수집 기준일 2027-01-01.

## 1. 상태 요약

| 항목 | 상태 | 근거 |
|---|---|---|
| Connector 등록·삭제, 연결 테스트, URL 허용 목록(SSRF 방지) | **IMPLEMENTED** | `soc/routes/respond.py`. 연결해 볼 실제 대상은 없었다 |
| FAC Aegis · LAC Prompt · KSC Scout | **수동·자동 파일만 구현** | 제품별 소스 코드와 합성 파일 대조. 라이브 수집·대응은 미실행 |
| JSONL 감사 이벤트 수집 계약(3절) | **PLANNED** | 이 문서의 제안. 전용 코드·규칙·디코더 없음 |
| Connector 대응 Action 계약(4절) | **PLANNED** | 이 문서의 제안. `ACTIONS`에 Connector Action 없음 |
| Connector를 통한 대응 실행 | **NOT CONNECTED** | 실행 경로가 코드에 없다. 5절의 조건을 채우기 전에는 켜지 않는다 |

## 2. 지금 코드에 있는 것

### 2.1 `connectors` 테이블

`soc.db`에 있다. 컬럼은 `id`, `name`(UNIQUE), `type`, `base_url`, `collect`, `respond`, `status`, `last_test`, `detail`, `source_key`, `revision`이다(`docs/DATA_MODEL.md` 3.6).

- `respond`는 등록할 때 항상 0으로 들어가고, 1로 바꾸는 코드가 없다. 화면은 대응 칸에 "검증 전 비활성"을 고정으로 표시한다.
- `collect=1`인 등록 항목은 파일 반입 시 설치본을 식별하는 출처로 선택할 수 있다. 해당 URL을 자동 호출하지 않는다.
- 인증 정보(토큰, 계정)를 담는 컬럼이 없다. Connector용 비밀값을 다루는 코드도 없다.

### 2.2 라우트

| 라우트 | 권한 | 동작 |
|---|---|---|
| `GET /integrations` | read | Wazuh Active Response 연결 상태, Action 계약 표, Connector 목록. FAC·LAC·KSC 안내 행과 등록 항목을 구분한다 |
| `POST /integrations/connectors` | admin | 이름·유형·URL로 등록(URL은 비워 둘 수 있다). 새 등록 화면은 중복 이름을 거절한다. 편집은 설치본 키·설정 차수를 대조하며 URL을 바꾸면 상태를 초기화한다. 키 없는 구판 요청의 이름 기준 갱신은 호환용으로 유지한다. 감사 `connector.save` |
| `POST /integrations/connectors/{id}/test` | admin | 연결 테스트(2.4). 감사 `connector.test` |
| `POST /integrations/connectors/{id}/delete` | admin | 삭제. 감사 `connector.delete` |
| `GET /sources` | read | 데이터 소스 화면 아래에 Connector 이름·상태·상세를 함께 보여 준다 |
| `GET /integrations/events` | read | 제품별 상태, 기간별 반입량, 이벤트 목록과 사건 연결 확인 |
| `POST /integrations/events/preview`, `POST /integrations/events/import` | admin | 파일 해석, 미리보기 확인 후 반입 |
| `POST /integrations/events/control` | admin | 설정된 폴더 일시정지·재개·재시도. 설정 세대와 CSRF 확인 |
| `POST /integrations/events/{id}/link` | triage | 열린 사건에 연관 가능성 기록 |

### 2.3 URL 허용 목록(`url_allowed`)

등록할 때와 테스트할 때 모두 검사한다.

1. 스킴은 `https`만 허용한다.
2. 호스트 이름이 `soc.yaml`의 `connectors.allowed_hosts`에 그대로 있어야 한다. 이 설정은 root 소유 파일에만 있고 웹에서 바꿀 수 없다. `install.sh`가 만드는 기본값은 빈 목록이다. 따라서 기본 상태에서는 어떤 URL도 등록되지 않는다.
3. 호스트를 해석한 주소 중 하나라도 루프백·링크로컬·미지정 주소면 거부한다.
4. 호스트 해석에 실패하면 거부한다.

알아 둘 점:

- 사설 대역(실습망) 주소는 막지 않는다. 허용 목록에 올린 호스트는 관리자가 허락한 대상으로 본다.
- 연결 테스트는 이름을 한 번만 해석하고, 검사한 그 주소로 연결한다. 인증서는 주소가 아니라 원래 이름으로 확인한다. 검사와 연결 사이에 DNS 응답이 바뀌어도 다른 곳으로 가지 않는다(`soc/outbound.py`).
- 연결 테스트는 연결, 인증서, 응답 머리글을 모두 합쳐 8초 안에 끝난다. 상대가 조금씩 보내도 늘어나지 않는다.

### 2.4 연결 테스트가 확인하는 범위

- `base_url`로 `GET` 한 번. 제한 시간은 모두 합쳐 8초(주소가 여럿이면 하나씩, 많아야 넷. TLS까지 맺어지는 주소를 쓴다), 리다이렉트를 따라가지 않는다. 상태 코드만 읽고 본문은 받지 않는다. `HTTPS_PROXY` 같은 프록시 환경 변수는 쓰지 않는다(프록시가 이름을 다시 해석한다). TLS 검증은 HTTP 클라이언트 기본값(시스템 CA, `SSL_CERT_FILE`이 있으면 그 파일)이다. Wazuh API처럼 인증서를 고정하는 설정은 Connector에 없다.
- 어떤 HTTP 응답이든 돌아오면 `status`를 `PARTIAL`로, `detail`을 "HTTPS 도달 확인 (HTTP <코드>). 수집·대응 계약은 미검증"으로 기록한다.
- 허용 목록에서 걸리거나 연결에 실패하면 `NOT CONNECTED`와 사유를 기록한다.
- 인증, API 버전, 권한, 수집·대응 가능 여부는 확인하지 않는다. 코드가 Connector에 넣는 상태는 `NOT CONNECTED`와 `PARTIAL` 둘뿐이다.

### 2.5 읽기 전용 파일 반입

관리자는 제품 연동 → 제품군 이벤트(`/integrations/events`)에서 형식과 출처를 고르고 UTF-8 파일(1 MiB, 1,000건 이하)을 올린다. 미리보기는 앞 10건과 오류별 건수를 보여 준다. 유효 행이 있는 미리보기는 계정당 최신 하나만 10분간 유효하다. 확인 시 DB 쓰기 트랜잭션 안에서 세션·관리자 권한·출처 키·수집 허용·설정 차수를 다시 확인한다. 재시작해도 만료 전에는 한 번만 소비한다. 저장 실패 시 롤백하므로 다시 시도할 수 있다. 원문과 인증 자료는 보관하지 않는다.

| 제품과 확인한 커밋 | 근거 코드 | 읽는 형식 |
|---|---|---|
| FAC 342a5ca 및 v0.6.0 | `backend/fac/engine/ids.py`, `backend/fac/engine/system.py`, `backend/fac/compiler/nft.py` | Suricata EVE JSONL 중 alert, short-iso 형식 FAC 차단 D·R 또는 `GET /api/logs/firewall` 응답의 entries[].raw |
| LAC 2fea394 및 v1.3.0 | `lac/core/audit.py`, `lac/web/app.py` | `GET /api/audit` JSON의 items. id, ts(초), target, action, status만 사용 |
| KSC bf6ce35, v1.6.1, v1.7.0, v1.7.1, 교육 브랜치 59861a9 | `ksc/reports.py` | generator가 `Kali Security Center`와 버전(1.6.1, 1.7.0~1.7.2, 1.8.0)을 공백으로 연결한 JSON의 findings 또는 FIELDS와 같은 순서의 CSV. last_seen은 마지막 관측 시각 |

위 버전의 소스와 합성 파일로 대조했다. 4차에는 로컬의 FAC `342a5ca`와 LAC `2fea394`에서 선택한 정의만 실행했다. `python -m scripts.product_contract --fac <FAC 저장소> --lac <LAC 저장소>`는 Git 객체를 읽고 시험 자료와 임시 DB만 사용한다. FAC는 합성 문자열을 반환하는 대역을 사용해 방화벽 응답을 생성했다. EVE는 같은 합성 행을 FAC와 SOC가 각각 해석했다. LAC는 감사 기록·조회와 응답 함수로 여덟 상태를 대조했다. 지원하지 않는 작업(`unsupported`)과 변경 충돌(`conflict`)도 보존한다. KSC는 이번에 원본 내보내기 코드를 확보하지 못해 기존 계약 기반 합성 회귀만 실행했다. 개별 장비에서 생성한 자료와 네트워크 통신은 **NOT RUN**이다. FAC는 시간대를 포함한 완전한 시각만 인정한다. 연도·시간대를 생략한 커널 로그를 현재 연도로 추정하지 않는다. LAC와 KSC는 epoch 초를 읽는다. 필수 값 오류와 지원하지 않는 버전은 저장하지 않는다. 허용 목록 밖의 자유 서술·명령·증거 본문은 버린다.

설치본마다 이름과 별개인 128비트 무작위 키를 등록 시 발급한다. 같은 설치본은 편집으로 이름·주소를 변경한다. 삭제하고 다시 등록하면 같은 이름·숫자 ID라도 다른 설치본이다. 기존 DB의 출처 문자·사건 연결·감사 이력은 보존하되 등록과의 관계는 미확인으로 남긴다. 이전 형식의 미리보기는 폐기한다. 이관 중 실패하면 스키마와 자료가 함께 롤백되고 다음 DB 열기에서 재시도한다. 복귀가 필요하면 쓰기를 중지하고 업그레이드 전 일관된 DB 백업을 사용한다. 복귀 후 신규 자료는 원본 파일에서 별도로 조정해야 한다.

설치본을 선택하지 않은 수동 파일은 공통 영역이다. 서로 다른 설치본은 구분해서 등록해야 한다. 설치본 키와 형식이 같으면 수동·자동 경로에서 같은 지문을 공유한다. 이전 출처 미확인 자료와 지정한 설치본 사이의 동일성을 추측하지 않아 재반입 시 별도 행이 생길 수 있다. 원본에 이벤트 고유 번호가 없는 FAC는 식별 필드 또는 행의 지문으로 재반입을 거른다. 같은 초의 동일한 방화벽 행은 구별할 수 없다. KSC는 같은 ID라도 관측 시각·상태·심각도가 달라지면 별도 관측이다. 형식·시각·버전·필수 값 오류는 미리보기에서 제외한다. CSV처럼 버전 정보가 없는 형식은 지정한 열과 값만 확인한다.

제품별 신규 반입량과 전일 대비는 수집 시각으로 센다. 전체 중복인 정상 파일은 마지막 정상 반입 시각만 갱신한다. 실시간 연결은 확인 불가다. 발생 시각 전후 5분 경보를 열거나 조사자가 열린 사건을 지정해 연관 가능성으로 남길 수 있다. 타임라인과 증거 탭에서 이 연결을 확인한다. Wazuh 원본 증거 사본, 자동 상관분석, 차단의 입력에는 넣지 않는다.

타임라인에서 발생 순서와 반입 순서를 전환한다. Wazuh는 Manager 처리 시각을 기준으로 하며, 같은 UID·시각·원문이 남아 있을 때만 반입 시각을 표시한다. 사람이 작성한 메모·의견·미확인 사항·반증 근거는 기록 시각을 유지한다. Academy의 수집 공백과 증거 비교 수업은 링크로만 연결한다.

### 2.6 선택형 전용 폴더

기본값은 `product_inboxes: []`다. 관리자가 제품 연동에서 수집 소스를 등록하고 설치본 편집에 표시되는 키를 확인한다. 설정 파일의 최상위에 아래와 같이 지정하면 웹 프로세스가 다음 시작 때 읽는다. 예시 키와 경로는 설치본마다 교체한다. 웹 입력으로 경로를 바꿀 수 없다.

```yaml
product_inboxes:
  - enabled: true
    source_key: "0123456789abcdef0123456789abcdef"
    kind: lac
    directory: /example/soc-inbox/lac-01
```

| kind | 전용 폴더 파일 | 완결 조건 |
|---|---|---|
| eve | .jsonl 또는 eve.json 등 .json | EVE 한 행마다 LF |
| nft | .log / .json | short-iso 차단 로그는 LF, entries 응답은 완결된 JSON |
| lac | .json | items 응답 |
| ksc | .json / .csv | 보고서 JSON 또는 정해진 헤더와 마지막 개행을 갖춘 CSV |

- 폴더 하나에 출처와 종류를 하나만 지정한다. 같은 경로를 중복 설정하면 모두 제외한다. 상위 경로부터 링크를 따라가지 않는다. 직속 일반 파일만 읽고 하드링크와 특수 파일은 거절한다. 하위 디렉터리로 들어가지 않는다. 원본을 지우거나 이동하지 않는다. 숨김·.tmp·.part 파일은 제외한다. 숫자 회전 접미사(.1 등)도 인식한다. 한 번에 최대 1,024개 이름을 해시 순서로 선택하고 처리한 경계를 DB에 저장한다. 다음 순회에서는 그 뒤부터 확인하고 마지막에 도달하면 처음으로 돌아온다. 이름을 선택하려고 폴더 항목 전체를 열거하므로 파일 수에 따른 비용은 남는다. 폴더 시작 순서를 매번 바꾼다. 256 KiB보다 큰 파일 바로 뒤에 64 KiB 이하의 작은 파일이 이어지면 최대 8개를 먼저 처리하고 이 구간을 마친 뒤 폴더의 탐색 위치를 갱신한다. 폴더당 1초 또는 처리한 8 MiB, 전체 순회 2.4초가 목표 예산이다. 뒤쪽 폴더에도 최소 0.15초를 배정하며, 이미 시작한 구간과 검증·저장 비용 때문에 초과할 수 있다.
- 완성본은 별도 임시 이름으로 쓴 뒤 게시하는 것을 권장한다. JSON 문서와 CSV는 기본 3초 주기 두 번의 확인에서 크기·파일 정보가 같아야 하며 한 파일은 1 MiB, 1,000건 이하다. 정지한 작성자가 남긴 문법상 완전한 중간본은 구분할 수 없다. 빈 파일·손상·버전·잘못된 형식은 상태와 반입 이력에서 확인한다.
- EVE와 nftables .log는 작성 중에도 순회 시작 시의 크기까지 개행이 끝난 행만 읽는다. 파일당 최대 4 MiB를 읽고 250행씩 나눈다. 한 묶음의 최대 크기는 1 MiB다. 처음에는 최대 16묶음을 처리한다. 파싱 750ms, 파일 재검증을 제외한 저장 150ms, 재검증을 포함한 저장 350ms를 조정 목표로 삼아 직전 측정치에 따라 다음 상한을 4~26묶음으로 조절한다. 한 번에 최대 6묶음씩 늘리며, 시간이 부족하면 한 묶음만 처리할 수도 있다. 고정된 해시 계산 비용만으로 묶음이 작아지는 악순환을 줄인다. 측정 목표는 한 번의 쓰기 지연 상한을 보장하지 않는다. 전용 쓰기 연결은 WAL 2,048페이지에서 자동 체크포인트를 시도하며 재사용 시 잔여 크기를 16 MiB로 제한한다. 장시간 읽기와 진행 중인 트랜잭션 때문에 실제 파일은 더 커질 수 있다. 한도를 초과한 단일 행은 건너뛰지 않고 그 위치에서 멈춘다.
- 기본 순회 간격은 3초다. 처리 가능한 행이 남은 스트림에서 진전이 있으면 다음 순회를 0.5~1초 간격으로 앞당긴다. 이미 처리 중인 입력이 파일 변경으로 보류되면 1초 후 다시 확인한다. 순회가 길어져도 최소 100ms를 쉰다. 처리 도중 추가된 꼬리와 미완성 행만으로는 앞당기지 않는다. 보충 순회에서도 새 JSON·CSV 문서의 안정화 대기는 3초다. 파일당 최대 처리량은 고정값으로 보장하지 않는다.
- 같은 장치·inode의 단일 링크 일반 파일만 허용한다. 경로 교체·축소·같은 길이의 변경은 해당 순회의 저장을 보류한다. 크기가 늘어도 기존 바이트를 신뢰하지 않는다. 연속 기록 중에는 직전 해시 상태를 복사해 계산한 후보와 실제 처리 위치까지의 SHA-256을 커밋 전에 대조한다. 일치하지 않으면 이벤트와 위치를 함께 롤백한다. 재시작하거나 캐시가 없을 때는 디스크에서 검증한다. 바이트를 바꿀 수 있는 일반 파일은 길이만으로 추가 기록과 중간 덮어쓰기를 구분할 수 없어 변경 시 앞부분을 읽는 비용이 남는다. 큰 파일에서는 커밋 대기와 다른 파일의 지연을 줄이기 위해 회전을 권장한다. 읽기 전에 사라진 파일은 복구할 수 없다.
- `product_offsets`는 파일명 해시·파일 상태·위치·접두부 해시를 기록한다. 같은 트랜잭션에서 설치본 변경·중단·선행 작업을 재검사하고 이벤트와 위치, 반입 통계를 함께 커밋한다. 원본 내용은 저장하지 않는다. `product_batches`의 신규·중복·실패는 처리한 행 또는 해석 실패 단위다. 폴더 확인 실패 횟수와 구분한다. 무변경 파일은 반입 성공 시각을 갱신하지 않는다.
- 제품군 이벤트에서 관리자가 일시정지·재개·재시도를 할 수 있다. 폴더 확인 오류는 3초부터 최대 192초, DB 오류는 2초부터 최대 300초까지 대기한다. 같은 상태로 반복 실패하는 파일은 대기하더라도 형제 파일의 확인은 계속한다. 폴더 자체를 열 수 없으면 해당 폴더만 대기한다.
- 수집 상태는 다시 열 때 갱신된다. 확인 시각은 실제 확인 순회, 처리 위치 갱신은 완결된 자료의 처리, 신규 반입은 처음 저장된 이벤트 기준이다. 최근 처리 지연은 신규 저장 묶음 중 가장 최근 발생 시각과 반입 시각의 차이다. 대기량은 마지막으로 확인한 미처리 바이트 합계로, 지금 파일에 추가된 모든 행 수를 뜻하지 않는다. 파일의 관측 시각·대기 지속 시간과 최근 처리 속도는 마지막 관측 표본에 근거한다. 최근 속도는 직전 폴더 관측부터의 경과 시간으로 이번 처리 바이트와 신규 저장 건수를 각각 나눈 값이다. 대기 파일은 파일명 해시의 앞 10자리로 구별하며 우선순위와 크기 순으로 최대 5개를 표시한다.
- 처리하면서 미처리 바이트가 연속 3회 이상, 9초 이상 늘면 대기 증가, 연속 5회 이상, 15초 이상 늘면 처리량 부족으로 표시한다. 한 번 밀리거나 처리 도중 새 행이 추가된 경우는 구분한다. 같은 입력을 파일 변경으로 보류하고 대기가 줄지 않았으면 직전 증가 추세를 유지하되 증가 횟수는 더하지 않는다. 진행하면서 대기량이 감소하면 복구 중으로 표시하고 모두 처리하면 관측 대기를 해제한다. 작은 증감이 섞이면 최근 18초의 최대 40개 관측 변화량을 추가로 확인한다. 가장 큰 증가 하나를 빼도 순증가이고, 최근 세 구간에 증가가 있으며, 같은 시간·증가 횟수 기준을 충족하면 경고한다. 한 번에 5% 이상 감소하거나 세 번 연속 감소하면 이전 추세를 지우고 복구로 판단한다. 파일 교체와 일시정지 후 재개에도 기존 추세를 이어 붙이지 않는다.
- 파일을 다시 확인했을 때 90초 이상 진행이 없으면 정체로 구분한다. 미완성 행이 늘어나는 동안은 작성 대기다. 일부를 처리해도 같은 파일의 대기가 계속되면 대기 시작은 보존한다. 재개 시에는 관측 구간을 새로 시작한다. 원본 발생·신규 저장·마지막 진행 시각과 처리 위치는 그대로 유지한다. 일시정지·비활성·수집기 확인 불가 상태에서는 정체 경고를 내지 않는다. 파일의 성공적인 반입은 제품의 현재 연결을 입증하지 않는다.

### 2.7 코드에 없는 것

- 외부 제품 API를 호출해 데이터를 가져오는 수집기.
- Connector를 거쳐 대응을 실행하는 Action. `soc/soar.py`의 `ACTIONS`에는 `enrich.search`, `notify.note`, `incident.update`, `wazuh.ar.firewall_drop`, `wazuh.ar.await_unblock` 다섯 개만 있다.
- `aegis.policy.apply`, `aegis.policy.rollback`. 명세와 화면 안내문에 이름만 나온다.
- Connector 인증 정보 저장, 제품별 디코더·규칙, 에이전트 `localfile` 배포 스크립트.

## 3. 제안 계약 — 수집 (PLANNED)

제품을 고치지 않고 감사 이벤트를 받는 방법이다. 제품이 JSONL 파일로 내보내면 그 호스트의 Wazuh Agent가 읽어 Manager로 보낸다. SOC에는 새 수집 경로를 만들지 않는다. 기존 경로(Agent → Manager → `archives.json` → `hnsoc-ingest`)를 그대로 쓴다.

### 3.1 JSONL 감사 이벤트 형식

한 줄에 JSON 객체 하나, UTF-8, 줄 끝은 개행. 아래 여덟 필드는 필수다.

| 필드 | 타입 | 의미 |
|---|---|---|
| `timestamp` | string | 이벤트 발생 시각. 시간대 오프셋이 있는 ISO 8601(예: `2026-12-10T15:07:08+09:00`) |
| `product` | string | 내보낸 제품 식별자(예: `fac-aegis`). 제품마다 고정 값 |
| `event_type` | string | 이벤트 종류. 제품이 정한 이름을 문서로 고정(예: `policy.apply`, `login`) |
| `actor` | string | 작업을 수행한 주체(사용자 이름, 서비스 계정, 자동화 이름) |
| `target` | string | 작업 대상(정책 ID, 호스트, 계정 등) |
| `result` | string | `success` / `failure` / `denied` 중 하나 |
| `severity` | string | `low` / `medium` / `high` / `critical` 중 하나. 제품 쪽 판단 |
| `raw` | object 또는 string | 제품 원본 레코드. SOC는 해석하지 않고 보존만 한다 |

지켜야 할 것:

- 비밀번호, 토큰, 키 같은 비밀값을 어떤 필드에도 넣지 않는다. SOC가 표시·전송 때 마스킹하지만(`soc/masking.py`) 원본은 `events.raw`에 그대로 남는다.
- 한 번 쓴 줄은 고치지 않는다(추가만). 파일 회전은 제품 쪽 책임이다.
- 수집 계정(Wazuh Agent)은 이 파일을 읽기만 한다.
- 선택 필드를 더해도 된다. 필수 필드의 이름과 의미는 바꾸지 않는다.

예:

```json
{"timestamp":"2026-12-10T15:07:08+09:00","product":"fac-aegis","event_type":"policy.apply","actor":"admin","target":"policy:42","result":"success","severity":"medium","raw":{"policy_id":42}}
```

### 3.2 전달 방법

제품 호스트의 Wazuh Agent `ossec.conf`에 `localfile`을 추가한다. 경로는 예시다.

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/hacknyang/aegis-audit.jsonl</location>
</localfile>
```

### 3.3 현재 SOC 코드에서 이 이벤트가 어떻게 보일까

아래는 `soc/normalize.py`를 읽고 적은 예상이다. Wazuh의 JSON 디코더가 필드를 `data.*` 아래에 둔다는 전제에 기대고 있으며, 실제 Wazuh 연동 검증 전이다.

| 계약 필드 | SOC에서의 위치 |
|---|---|
| 줄 전체 | `events.message`(`full_log`)와 `events.raw`. 전문 검색 대상 |
| `timestamp` | `events.orig_ts`(`data.timestamp` 경로를 이미 읽는다). `events.ts`는 Manager 처리 시각 |
| `product`, `event_type`, `actor`, `target`, `result`, `severity` | 전용 컬럼이 없다. `raw` 안의 `data.*`로만 남는다 |

- 규칙이 없으면 이 이벤트는 `archives.json`에만 들어가 `kind=event`로 저장된다. 경보·상관분석·사건으로 이어지려면 Wazuh 사용자 규칙(ID 100000~120000, `deploy/wazuh/hacknyang_rules.xml`)을 따로 써야 한다. `rule_level`은 그 규칙의 level에서 오고 계약의 `severity`에서 오지 않는다.
- `actor`를 `events.user`로 보이게 하려면 `normalize.py`의 매핑을 고쳐야 한다. 지금은 `data.dstuser`, `data.srcuser`, `data.user` 등만 읽는다.

## 4. 제안 계약 — 대응 Action (PLANNED)

Connector를 통한 대응도 기존 Action 레지스트리의 한 항목으로 등록한다. 플러그인 로더나 동적 등록은 만들지 않는다. 각 Action은 `soc/soar.py` `ACTIONS`의 기존 항목과 같은 필드를 선언해야 한다.

| 선언 항목 | `ACTIONS` 키 | 요구 |
|---|---|---|
| 대상 | `target` | 무엇에 작용하는지(예: `firewall-policy`). 대상 범위는 입력 스키마로 좁힌다 |
| 예상 효과 | `effect` | 실행하면 무엇이 달라지는지 한 문장 |
| 권한 | `permission` | `auto` 또는 `approval`. 외부 제품의 상태를 바꾸는 Action은 `approval` |
| 가역성 | `reversible` | 되돌릴 수 있는지와 그 방법. 확인하지 못했으면 가역이라고 쓰지 않는다 |
| 실행 방법 | `method`, `execute` | 실제로 부르는 API(메서드, 경로, 사용 계정) |
| 검증 | `verify_desc`, `verify`, `verify_timeout` | 독립 관측으로 효과를 확인하는 방법. API 응답 코드는 검증이 아니다 |
| 롤백 | `rollback_desc` | 복구 방법과, 복구되었음을 확인하는 방법 |
| 입력 | `schema` | 타입(`int`/`str`/`ip`/`list`), `required`, `default`, `min`/`max`, `choices`, `pattern` |

추가 요구:

- **독립 관측**: 검증은 실행에 쓴 호출과 다른 경로로 한다. 기존 예로 `wazuh.ar.firewall_drop`은 API 응답이 아니라 대상 에이전트가 올린 규칙 651 경보를 `events.db`에서 찾는다. Connector Action도 제품의 감사 이벤트(3절)나 별도 상태 조회로 확인한다. 확인하지 못한 실행은 `succeeded`가 되지 않는다.
- **승인**: `permission: approval`인 Action은 플레이북에서 앞 단계에 `type: approval`이 있어야 하고 해시가 일치해야 한다. 지금 실행기가 이미 강제한다(`docs/PLAYBOOKS.md`).
- **보호 대상**: 지금 요청 시점의 `protected_reason` 검사는 `wazuh.ar.*` Action이 든 플레이북에만 걸린다. Connector Action을 추가할 때는 그 Action의 `execute` 안에서 같은 검사를 하거나 요청 시점 조건을 넓혀야 한다.
- **URL**: 호출 주소는 등록된 Connector의 `base_url`만 쓴다. 플레이북 입력으로 URL을 받지 않는다. 호출 전에 `url_allowed`를 다시 통과해야 한다.
- **비밀값**: `secrets.env`(환경변수)로만 받는다. DB, 플레이북, 로그, 화면에 넣지 않는다.
- **소유권 구분**: 실행 결과에 SOC가 요청한 것임을 남긴다(기존 예: `owner: hnsoc-soar`, 실행 번호). 제품의 자체 자동 대응과 구분하기 위해서다.
- **이름**: `<제품>.<대상>.<동작>` 형식(예: `aegis.policy.apply`, `aegis.policy.rollback`). 이 두 이름은 예정된 이름일 뿐이고 구현이 아니다.

## 5. 대응을 켜는 조건

Connector를 통한 대응은 아래를 **모두** 실제 환경에서 확인하기 전에는 비활성으로 둔다. 지금은 하나도 확인하지 않았고, 확인할 Aegis 환경도 제공되지 않았다.

1. 실제 API: 엔드포인트, 요청·응답 형식, 오류 동작을 대상 제품의 실제 인스턴스에서 호출해 확인한다. 문서나 추측만으로 등록하지 않는다.
2. 권한: 그 Action에 필요한 만큼만 가진 전용 계정으로 동작하는지, 그 밖의 작업은 거부되는지 확인한다.
3. 작업 범위: 작용할 수 있는 대상의 범위와 보호 대상(관리 경로) 제외를 확인한다.
4. 검증: 독립 관측으로 효과를 확인하는 경로가 실제로 동작한다.
5. 롤백: 복구 절차를 한 번 실행하고 복구된 상태를 확인한다.
6. 증거: 위 결과를 `evidence/`에 남긴다. 그 뒤에야 해당 항목을 **VERIFIED**로 바꾼다.

수집과 대응은 따로 판정한다. 수집(3절)이 확인되어도 대응은 위 조건을 별도로 채워야 한다. 기존 제품을 고쳐야 한다면 별도로 승인받은 작업으로 분리한다.

## 6. 선택적으로 URL 도달성을 시험하는 절차

1. root가 `/etc/hacknyang-soc/soc.yaml`의 `connectors.allowed_hosts`에 호스트 이름을 넣고 `sudo soc-ctl restart`.
2. admin이 `/integrations`에서 이름, 유형, `https://` URL을 등록한다. 처음 등록하면 상태는 `NOT CONNECTED`다.
3. "연결 테스트"를 누른다. 도달하면 `PARTIAL`이 된다. 이 상태는 "HTTPS로 닿는다"만 뜻한다.

이 절차는 도달성만 확인한다. 2절의 파일 수집에는 URL이나 도달성 시험이 필요하지 않다.

## STEP 09 · 오프라인 공급원

관리자가 **위협 인텔 피드**에서 검증한 파일을 직접 반입한다. 외부 주소 접속이나 역조회가 없다. 아래는 SOC 전용 묶음 예시다. 공급원 이름은 한 설치본·한 자료 종류에 고정하고 시각은 실제 발행 시점으로 바꾼다. 숫자는 UTC epoch 밀리초다.

```json
{
  "format":"soc-intel/1", "source":"training-feed", "basis":"lab-reviewed",
  "issued":1798761600000, "expires":1798848000000,
  "items":[
    {"type":"ip","value":"192.0.2.12","state":"active"},
    {"type":"domain","value":"demo.example","state":"benign"},
    {"type":"cve","value":"CVE-2025-10001","asset":"012","host":"node-012",
     "package":"demo","version":"1.2","observed":1798761500000,"state":"active"}
  ]
}
```

- 한 파일은 512,000자, 2,000행, 유효 기간 90일 이내다. 같은 공급원의 새 발행 시각은 이전보다 커야 한다. 전체 교체이며 빈 목록은 해당 공급원의 자료를 모두 철회한다. 완전 중복은 하나로 합치며 상충, 형식 오류, 저장 실패 시 이전 판을 보존한다. 출처와 근거는 짧은 식별자만 쓴다. 서명 인증은 하지 않으므로 공급원과 범위는 관리자가 먼저 확인한다.
- IPv4·IPv6, ASCII 도메인, SHA-256 64자리 지표를 각각 정규화한 주소, `data.dns.rrname`, `syscheck.sha256_after`와 대조한다. 지표 상태는 active, withdrawn, benign이다. 유효한 공급원 사이에 반대 판정이 있으면 가점하지 않는다. [Suricata의 자료 집합](https://docs.suricata.io/en/latest/rules/datasets.html)과 달리 이 경로는 센서 규칙을 갱신하지 않는다.
- CVE는 active, resolved, unknown을 구분한다. 자산 ID와 이름, 패키지·버전 및 관측 시각이 필요하다. 경보에서 인용된 CVE와 동일 자산의 유효한 확인 결과가 함께 있어야 한다. 설정 점검만으로는 가점하지 않는다. 보고서 누락은 취약점이 없다는 근거가 아니다. ID와 이름을 모두 재사용한 재설치는 자동으로 구별할 수 없으므로 피드를 교체하고 자산 이력을 먼저 대조한다.
- `wazuh-inventory/1`은 같은 SOC 묶음에 [Wazuh 상태 문서](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/wcs-field-reference/state-vulnerabilities.html)를 넣는다. 각 항목 또는 그 `_source`에서 agent.id/name 또는 wazuh.agent.id/name, vulnerability.id/severity/detected_at, package.name/version을 읽는다. 중첩형 스키마 버전은 명시 시 1.0.0만 허용한다. `wazuh-findings/1`은 [발견·해결 이력](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html)의 event.action이 vulnerability-detected 또는 vulnerability-resolved이고 @timestamp에 시간대가 있는 자료다. 이력은 공급자가 최신 상태로 정리해 내보낸다. 등급 미평가(-)나 기본 점수 -1은 미확인이다. SOC가 Indexer에 접속하거나 패키지를 직접 검사하지 않는다. 두 형식은 합성 표본으로 확인했다.

### 제품 계약 시험 환경

`scripts/product_contract.py`는 지정한 Git 객체에서 선별한 정의를 bwrap 안에서 실행한다. 네트워크와 홈을 연결하지 않고 임시 메모리 파일만 사용한다. bwrap과 사용자 이름공간이 없으면 중단한다. 변경한 격리 실행기는 대역 함수로 확인했다. 위 STEP 08 당시 실제 함수 대조와 구분한다.
