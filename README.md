<div align="center">
  <img src="assets/brand/sentinel.png" width="140" alt="HackNyang SOC Sentinel 의 고양이 Sentinel(센티넬): 분홍 고글을 쓰고 경광등과 모니터를 든 모습">
  <h1>HackNyang SOC Sentinel (센티넬)</h1>
  <p><strong>Security Operations Center · SIEM + SOAR + AI Analysis</strong></p>
  <p>실제 Wazuh Manager 위에서, RAM 4 GiB VM 한 대로 로그 수집부터 탐지·사건 조사·승인 대응·AI 분석까지 한 콘솔에서 하는 보안 관제 콘솔 겸 실습 환경</p>
  <p>
    <img src="https://img.shields.io/badge/version-v1.5.0_Lab_Edition-E6218F" alt="v1.5.0 Lab Edition">
    <img src="https://img.shields.io/badge/Ubuntu-22.04_LTS-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 22.04 LTS">
    <img src="https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white" alt="Python 3.10+">
    <img src="https://img.shields.io/badge/FastAPI-server_rendered-009688?logo=fastapi&logoColor=white" alt="FastAPI, 서버 렌더링">
    <img src="https://img.shields.io/badge/Wazuh_Manager-4.14.x-3D8BFD" alt="Wazuh Manager 4.14.x">
    <img src="https://img.shields.io/badge/SQLite-FTS5-003B57?logo=sqlite&logoColor=white" alt="SQLite FTS5">
    <img src="https://img.shields.io/badge/한국어_%2F_English-Light_%2F_Dark-040E1D" alt="한국어와 영어, 라이트와 다크 테마">
    <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache License 2.0">
  </p>
  <p><a href="#무엇이-다른가">무엇이 다른가</a> · <a href="#주요-기능">주요 기능</a> · <a href="#화면-갤러리">화면</a> · <a href="#아키텍처">아키텍처</a> · <a href="#검증-기록">검증 기록</a> · <a href="#security--trust">Security &amp; Trust</a> · <a href="#개발-여정">개발 여정</a> · <a href="#개발-진행도와-로드맵">로드맵</a> · <a href="#시스템-요구-사항">요구 사항</a> · <a href="#빠른-시작">빠른 시작</a></p>
</div>

<br>

HackNyang SOC Sentinel(센티넬)은 Wazuh 에이전트·Syslog·JSON 파일로 들어온 로그를 **실제 Wazuh Manager**가 탐지하게 하고, 그 결과를 SQLite에 반입해 검색·상관분석·사건 조사·대응 화면으로 보여 줍니다. Wazuh Indexer와 Dashboard는 설치하지 않습니다. 다른 HackNyang 제품(FAC Aegis, LAC 등) 없이 단독으로 동작하며, 그 제품들은 선택 연동 대상입니다.

## v1.5.0 Lab Edition

[릴리스와 SHA256SUMS](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.0) · [설치](#빠른-시작) · [검사 결과](VERIFICATION.md)

로그인 이동과 분산 인증 시도의 증거를 분리했습니다. 같은 정답으로 채점한 3,000개 합성 이야기에서 혼합 3건, 분할 2건과 증거 누락 52건이 모두 해소됐습니다. 별도의 500개 이야기에서는 공격 574개 중 573개를 찾았고 오탐 49건이 남았습니다. 실제 업무에서는 수집 공백과 승인된 정기 작업을 함께 확인하세요.

**탐지·검색 → Sigma 규칙 변환**에서 예약 작업 실패와 미등록 계정 시도를 비교하세요. 먼저 오탐을 예상하고 예시를 재생한 뒤, 사건 상세의 **사건 재생**에서 같은 규칙으로 보존된 증거를 확인할 수 있습니다. 미분류 사건과 자료 부족은 따로 표시합니다. 원본 접근과 실제 업무 권한은 Academy 레벨과 무관합니다.

- [규칙과 재생 방법](docs/RULES.md) · [오프라인 지표 및 자산별 확인 자료](docs/CONNECTOR_CONTRACT.md) · [대응 순서 편집과 검토](docs/PLAYBOOKS.md)
- [실측과 미실시 항목](VERIFICATION.md) · [정식 발행 전 확인](docs/TO_VERIFY.md) · [변경 내역](CHANGELOG.md)

**사건 센터에서 조사하기**
집중된 실패와 장시간 분산된 실패를 구분해 엽니다. 먼저 대상 자산·계정과 사건의 첫 시각을 확인한 뒤, 타임라인에서 발생 순서와 반입 순서를 비교하세요. 증거에서 로그인 성공의 출발 노드와 직전 계정을 대조합니다. 관리자 작업, 주소 공유, 수집 중단 가능성이 남으면 판단을 보류하세요.

**제품 연동에서 밀림 확인하기**
자동 반입은 기본적으로 꺼져 있습니다. 관리자가 전용 폴더를 등록하면 마지막 확인과 마지막 신규 저장을 따로 표시합니다. 처리 중에도 대기가 늘면 수집 중단 여부와 함께 입력 속도·여유 공간을 확인하세요. 한 파일이 계속 커지는 환경에서는 생산자가 완성된 파일을 나누어 게시하는 편이 유리합니다. SOC는 원본을 자르거나 이동하지 않습니다.

**로그 회전과 보관**
새 파일의 첫 줄과 마지막 처리 위치를 확인합니다. 생산자의 로그 회전 설정에서 읽기 전에 원본이 삭제되지 않도록 보관 기간을 확보하세요. 수집 오류가 있으면 마지막 반입 시각과 원본의 첫 시각을 대조해 공백을 확인하세요.

STEP 08 파일 수집과 24단원 Academy도 이 판에 포함됩니다. 실제 제품 간 통신, 외부 피드 자동 갱신과 실장비 확인은 남아 있습니다. 기존 v1.4.0에서 올릴 때는 먼저 백업하세요.

> [!NOTE]
> **v1.1.0 Lab Edition은 안정 기준선(Stable Baseline)입니다.** 기능 검증과 보안 검증을 마친 독립형 제품이고, 화면은 HackNyang 공통 디자인 체계 위에 있으며(그때는 HADS 1.0.0, 지금은 HSF 1.3.0), 의존성은 버전과 해시로 고정돼 있습니다. 제품군 연동과 AI 에이전트 연동(로드맵 08·10)은 이 기준선 위에서 진행합니다. 아래 수치는 실습망의 VM 3대에서 잰 값이고, 운영 환경을 보증하지 않습니다.
>
> **v1.4.0 당시의 결과입니다.** 새 기능 없이 정확성을 높였습니다. 정답을 먼저 적어 둔 공격 3,202개로 채점하니 놓친 공격이 731 → 169개, 잘못 울린 사건이 1,750 → 243건으로 줄었습니다. 만들어 낸 Wazuh 경보로 사건을 묶는 몫만 잰 것이라 **실제 탐지율은 아닙니다.** 로그가 끊기거나 빠졌으면 "이상 없음"이라고 하지 않고, 차단이 풀린 것을 확인하지 못하면 그렇게 말합니다. 로그 100만 건에서 흔한 단어 검색은 두 배쯤 빨라졌습니다.
>
> 무엇을 지키는지는 [규칙](docs/RULES.md), 채점표와 속도, 느려진 것은 [숫자](docs/PERFORMANCE_v1.4.0.md), 어떤 약점을 어떻게 찾아 고쳤는지는 [보안 점검 기록](docs/SECURITY_LESSONS.md), 어디까지 확인했는지는 [VERIFICATION](VERIFICATION.md)에 있습니다. 올린 뒤 `sudo soc-ctl status`와 `sudo soc-ctl verify`로 확인하고, 문제가 있으면 `sudo soc-ctl rollback`으로 되돌리세요. **달라지는 것**은 [CHANGELOG](CHANGELOG.md)에 있습니다.

![보안 개요 화면. 마스코트가 있는 "지금 처리할 일" 카드와 세 칸, 열린 사건 목록, 수집 이상, 연결 비율 고리와 경보 추이 선이 든 숫자 타일](docs/screenshots/readme/dashboard.png)

## 무엇이 다른가

Wazuh Dashboard나 다른 SIEM처럼 경보를 모아 보여 줍니다. 다른 점은 **화면이 근거를 같이 보여 주고, 확인하지 못한 것을 확인한 것처럼 말하지 않는다**는 것입니다.

| | |
|---|---|
| **로그를 사람 말로** | 규칙이 붙은 로그를 "어디서 어디에 무엇이 일어났는지" 한 줄 문장으로 보여 주고, 행을 누르면 규칙과 원본 로그가 열립니다. 문장은 규칙별로 정해 둔 틀에서 나오며 AI를 쓰지 않습니다. |
| **대응은 승인 뒤에만** | 차단처럼 상태를 바꾸는 조치는 사람이 승인한 내용 그대로만 실행합니다(내용 해시 대조). 실행 결과는 Wazuh가 따로 보고한 경보로 다시 확인하고, 정한 시간이 지나면 스스로 풉니다. Manager 자신과 관리 주소는 서버가 거부합니다. |
| **AI는 읽기만** | 사건 증거의 마스킹 사본만 보내고, 분석이 근거로 든 증거 ID가 실제 증거에 있는지 서버가 검증합니다. AI에게는 도구 실행 권한이 없고 결과는 제안으로만 저장됩니다. |
| **확인한 것만 확인했다고** | 기능마다 `VERIFIED` · `PARTIAL` · `NOT TESTED` · `PLANNED` 라벨이 붙어 있고, 콘솔의 "검증 상태" 화면이 보안 검사 176항목의 결과를 그대로 보여 줍니다. |
| **4 GiB 한 대로** | Wazuh Manager와 프로세스 두 개(`hnsoc-ingest`, `hnsoc-web`), SQLite. 번들러·CDN 없이 서버 렌더링이고 글꼴도 제품에 들어 있어, 인터넷이 없는 실습망에서 그대로 동작합니다. |

## 주요 기능

| 영역 | 하는 일 | 엔진 | 상태 |
| --- | --- | --- | --- |
| 로그 수집 | Linux·Windows 에이전트, Syslog(514), JSON 파일. 경보(`alerts.json`)와 전체 이벤트(`archives.json`)를 따로 반입 | Wazuh Manager | 확인 (실제 센서 장비 없이 `logger`와 샘플 줄로 확인) |
| 검색 | 전체 로그 검색, 필터·집계, 저장한 검색, 위협 헌팅. 이벤트 7일·경보 30일 보존 | SQLite FTS5 | 확인 |
| 탐지 | Wazuh 규칙 조회와 탐지 이력, 규칙 로그 테스트, 자체 규칙 배포, MITRE ATT&CK(관측된 매핑만) | Wazuh 규칙 | 확인 |
| 한 줄 문장 | 경보와 사건 제목을 사람이 읽는 문장으로 | 규칙별 틀 | 일부 (실데이터에 나온 Linux 23종·Windows 8종) |
| 상관분석·사건 | 반복 인증 실패, 실패 뒤 성공, 천천히 이어지는 실패, 주소를 바꿔 가며 한 계정을 두드리기, 고위험 단일 경보, 한 자산의 다중 신호 → 사건. 증거 스냅샷(SHA-256), 타임라인, IOC, 보고서 | 자체 | 확인 |
| 위험 점수 | 규칙 심각도·공격 단계·위협 정보·자산 중요도·취약점 가점의 합, 구성 요소를 화면에 표시 | 자체 | 일부 (자산 중요도·취약점 가점은 자동 테스트만) |
| SOAR | YAML 플레이북, 승인, 출발지 IP 시간 제한 차단(Linux·Windows), 자동 해제, 독립 관측 검증 | Wazuh Active Response | 확인 |
| AI 분석 | 사건 분석, 근거 증거 ID 검증, 조건부 자동 분석(대응 없음), 분석 평가 | Claude Code CLI | 확인 (Anthropic API·OpenAI 호환 Provider는 미확인) |
| 관제 | 보안 개요, 실시간 이벤트, SOC 지표(MTTD·MTTA·MTTR), 엔터티 관계, 워치리스트, 경보 튜닝·억제 | 자체 | 확인 |
| 계정·감사 | 역할(viewer·analyst·admin)과 승인 권한, 마스킹, 고치거나 지울 수 없는 감사 기록 | 자체 | 확인 |
| 운영 | 설치·업데이트·백업·복구·비밀번호 재설정(`soc-ctl`), 엔진 상태, 데이터 소스 상태 | systemd | 확인 |
| 학습 | 학습 센터, 실습 랩(Scenario 01A·01B·03) | 자체 | 확인 (Scenario 02는 일부) |
| 개발 브랜치 · SOC Academy | 학습 센터 → 24단원 · 조건별 평가 · 종합 프로젝트 | 교육용 예시 | 기존 실습 진도와 계정 권한은 별도 |
| 개발 브랜치 · 제품군 이벤트 | 제품 연동 → FAC·LAC·KSC 수동 미리보기·반입, 전용 폴더 자동 수집(기본 꺼짐), 연속 로그의 완결 행 반입·대기 증가·처리량 부족·정체·복구 확인, 사건별 시간 비교 | [지원 계약](docs/CONNECTOR_CONTRACT.md) | 합성 파일로 확인, 제품 간 통신 미실행 |
| 개발판 | 제한형 Sigma 변환·사건 재생, 오프라인 위협 지표·자산 취약점 연계, 플레이북 편집기, FAC·LAC·KSC 파일 반입 | | 후보판 |
| 추가 검증 | 실제 장비, 외부 제품 간 통신, 공급원 자동 갱신 | | 미완료 |

기능 67행의 상태와 증거 위치는 [기능 인벤토리](docs/FEATURE_INVENTORY.md)에 있습니다(56행 `VERIFIED`).

## 화면 갤러리

실제 콘솔(v1.1.0)을 1366×768로 촬영한 뒤 마스코트 자리만 v1.3.1의 그림으로 바꿨습니다. 실습망 주소·호스트 이름·계정은 촬영 직전에 화면 글자만 문서용 값으로 바꿨습니다(주소는 RFC 5737 대역, 호스트는 `soc-01`·`lab-01`·`lab-02`, 계정은 `student`). 건수·시각·규칙·문장은 그대로입니다 — [촬영 도구](scripts/capture/gallery.js).

### 관제와 검색

| 경보 센터 | 로그 탐색 |
| --- | --- |
| ![다크 테마의 경보 센터. 막대 수로 나타낸 규칙 수준 배지와 함께 "lab-02의 보안 설정 점검 점수가 기준에 못 미칩니다" 같은 한 줄 문장이 규칙·자산 묶음으로 나열되고, 위에 필터와 선택한 경보를 사건에 연결하는 줄이 있음](docs/screenshots/readme/alerts.png) | ![다크 테마의 로그 탐색. 검색어로 찾은 24건, 눈금이 있는 시간대 막대, 자산·규칙·출발지 IP·사용자별 집계, 문장과 원본 로그](docs/screenshots/readme/explorer.png) |

### 사건 조사

| 사건 개요와 위험 점수 | 타임라인 (Windows 사건) |
| --- | --- |
| ![사건 상세 화면. 상태·호스트·증거·관측 구간·담당 띠, 위험 점수 67의 고리 게이지와 등급 눈금이 있는 0~100 자, 구성 요소 다섯 줄, 유형 아이콘이 붙은 엔터티 목록](docs/screenshots/readme/incident.png) | ![다크 테마의 사건 타임라인. Windows 로그온 실패 경보가 증거 번호와 함께 시간순으로 나열되고 상관분석이 사건을 만든 시점이 표시됨](docs/screenshots/readme/incident-timeline.png) |

### AI 분석과 대응

| AI 분석 | 대응 |
| --- | --- |
| ![다크 테마의 AI 분석 탭. 판단과 신뢰도, 근거로 든 증거 번호 배지, 판단 근거 목록, 오른쪽에 엔터티 목록](docs/screenshots/readme/incident-ai.png) | ![대응 탭. 플레이북 선택과 실행 요청 칸, 실행 이력 표: 차단 요청과 승인자, 시작과 종료 시각, 취소된 요청](docs/screenshots/readme/incident-response.png) |

### 탐지 매핑, 검증 상태, 로그인

| MITRE ATT&CK | 검증 상태 |
| --- | --- |
| ![MITRE ATT&CK 화면. 전술별 열에 관측된 기법, 경보 수, 규칙 번호](docs/screenshots/readme/mitre.png) | ![검증 상태 화면. 보안 검사 PASS 152, 수정함 17, FAIL 0, 미확인 7 숫자 타일과 분야별로 접힌 항목 수](docs/screenshots/readme/trust.png) |

![로그인 화면. 왼쪽 남색 면에 마스코트와 제품 이름, 레이더 무늬, 제품이 하는 일 네 줄. 오른쪽에 로그인 칸](docs/screenshots/readme/login.png)

## 아키텍처

```mermaid
flowchart LR
    LA["Linux 에이전트"] -->|"1514/tcp"| M
    WA["Windows 에이전트"] -->|"1514/tcp"| M
    SY["Syslog 장비 · JSON 파일"] -->|"514 · localfile"| M
    M["Wazuh Manager 4.14<br/>디코더 · 규칙 · Active Response"] --> LOG["alerts.json<br/>archives.json"]
    LOG -->|"읽기 전용 ACL"| ING["hnsoc-ingest<br/>반입 · 정규화 · 보존"]
    ING --> EDB[("events.db<br/>SQLite + FTS5")]
    EDB -->|"읽기 전용 ATTACH"| WEB["hnsoc-web<br/>콘솔 · 상관분석 · SOAR · AI"]
    WEB --> SDB[("soc.db<br/>사건 · 증거 · 감사")]
    WEB -->|"Server API, 127.0.0.1"| M
    WEB -.->|"마스킹한 증거"| AI["AI Provider (선택)"]
    U["분석가 브라우저"] -->|"HTTPS 8443"| WEB
```

- **Lab Edition**: Wazuh Manager만 설치합니다. Indexer·Dashboard·Filebeat에 의존하는 기능(취약점 탐지 등)은 지원하지 않는다고 화면에 표시합니다.
- **프로세스 둘, 서비스 계정 하나**: `hnsoc-ingest`와 `hnsoc-web`은 로그인할 수 없는 계정 `hnsoc`로 돌고 root가 아닙니다. 반입기는 Wazuh 로그를 읽기만 하고, 웹은 이벤트 DB를 읽기 전용으로 붙입니다.
- **Wazuh 계정 분리**: SOC 설정에는 Wazuh 관리자 계정이 없습니다. 조회 계정과 대응 계정을 나누고, 대응 계정은 Manager 자신(agent 000)에 대한 Active Response가 거부됩니다.
- **프런트엔드**: Jinja2 서버 렌더링과 순수 JS/CSS. 화면 틀과 부품은 HackNyang 공통 디자인 체계(HSF 1.3.0)를 그대로 쓰고, 글꼴(Pretendard, JetBrains Mono)을 제품에 실었습니다. 외부 스크립트·글꼴·CDN을 부르지 않습니다. 기본 디자인은 클래식이고, 상단의 화면 모드에서 Ember(따뜻한 바탕색과 아이콘 메뉴), 아레나(각진 모양), 한 화면(촘촘한 간격)으로 바꿀 수 있습니다. 넷 다 라이트와 다크가 있습니다.

설계 근거는 [ARCHITECTURE](docs/ARCHITECTURE.md), [DATA_MODEL](docs/DATA_MODEL.md), [DECISIONS](docs/DECISIONS.md)에 있습니다.

## 검증 기록

검증은 **서로 다른 날짜와 커밋에서** 실행했습니다. 아래 수치를 한 빌드에 대한 한 번의 검사로 읽지 마세요. 환경은 VMware의 Ubuntu 22.04.5 VM(3.8 GiB RAM, 2 vCPU)에 실제 Wazuh Manager 4.14.11, Linux 에이전트 1대, Windows 에이전트 1대입니다.

| 단계 | 일자 · 커밋 | 결과 |
| --- | --- | --- |
| 핵심 흐름 실증 | 2026-12-11 · `cab2930` | 원본 줄 수 = DB 건수(회전·압축본 포함). 50 EPS 부하 중 `kill -9` 두 번, 서비스가 꺼진 채 자정 회전을 넘긴 뒤에도 유실 0·중복 0. Scenario 01B에서 실제 차단 → 독립 검증 → **176초 뒤 자동 해제**. AI 실분석과 근거 ID 검증 |
| 4 GiB 자원 측정 | 2026-12-11 · `cab2930` | **65분 연속**: 가용 메모리 최저 1.8 GiB, OOM 0. 300 EPS까지 유실 0, 500 EPS에서 0.49% 유실. 먼저 닿는 한계는 CPU와 Wazuh 수집 큐 |
| 검색 벤치(합성 데이터) | 2026-12-11 · `cab2930` | 10만 건 최악 p95 488 ms, 100만 건 1,943 ms |
| 화면 전수·동작 점검 | 2026-12-11 · `97f03eb` | 41개 화면 × 8개 조합(1366·1920 × Light/Dark × 한/영) 지적 498 → 0. 버튼·폼 동작 100개, 확인 **207건 통과** |
| 수집 범위 확장 | 2026-12-14 · `949c462` | Windows 4625·4720·4732가 문장·사건으로, 승인 뒤 Windows 방화벽 차단과 180초 뒤 자동 해제(85건 중 84 통과, 1건은 수정 뒤 재확인). Syslog 36줄·JSON 3줄 실수신. 제품이 없는 새 VM에 저장소만으로 약 5분 설치 |
| 3노드 측정 | 2026-12-14 · `949c462` | SOC + Linux + Windows 5분: 가용 메모리 최저 1,823 MiB, OOM 0, 반입 지연 p95 1.3초 (부하 한계는 재지 않음) |
| 기능 전수 검증 | 2026-12-14 · `ef5092f` | 미검증 행을 실제 엔진·로그로 실검증 **57건 통과**, 결함 4건 수정. 67행 중 56행 `VERIFIED` |
| 보안 검증 | 2026-12-15 · `0ba90ab` | **176항목: PASS 152 · 수정함 17 · FAIL 0 · 미확인 7** (12-14에 처음 실행, v1.1.0 설치본에서 전 항목 다시 실행. 재실행한 소스 점검이 검증 도구의 고정 임시 파일 경로 1건을 찾아 고쳐서 "수정함"이 하나 늘었습니다) |
| UI/UX 재설계 회귀 | 2026-12-14 · `56a9fb1` | 화면 감사 지적 30묶음 → 2(둘 다 로그 원문에 든 한글), 동작 회귀 207/207, 자동 테스트 80건 |
| 릴리스 점검 | 2026-12-15 · `v1.0.0` | 실제 0.1.0 설치본을 1.0.0으로 올림 → 무결성 확인(166개 파일) → 되돌리기. 고친 파일·낯선 파일 감지. 동작 회귀 207/207, 화면 감사 결함 0, 자동 테스트 80건 |
| Sentinel 화면 회귀 | 2026-12-15 · `286345a` | 공통 디자인 체계(HADS 1.0.0)로 화면을 바꾼 설치본 v1.1.0에서 동작 회귀 207/207, 화면 감사(41개 화면 × 8개 조합) 지적 0, 자동 테스트 84건, 설치 점검 14 PASS. 회귀가 찾은 결함 3건(탐지 규칙 화면이 비던 것 등) 수정 |
| v1.1.0 릴리스 점검 | 2026-12-15 · `0ba90ab` | 동작 회귀 207/207과 화면 감사 지적 0을 다시 확인(`7d72e7c`, 제품 코드는 같음). 보안 176항목 재실행, 자동 테스트 84건, 무결성 확인(195개 파일), 전체 이력 gitleaks 유출 0. 디스크·메모리·화면 로딩 실측([시스템 요구 사항](#시스템-요구-사항)) |
| 안정화·정확성 (v1.1.1) | 2026-12-23 | 격리된 시험 환경의 실제 Wazuh에서 로그인·차단·승인 흐름 85/85, 동작 회귀 207/207, 탐지 정확성 32/32, 자동 테스트 277건. 연속 수집은 **79분만** 측정(가상 머신이 멈춰 중단, 앞선 후보 판): 193,291줄에서 유실·중복 0. 설치본에서는 확인하지 않음([기록](VERIFICATION.md)) |
| 집계·내구 (v1.1.2) | 2026-12-24 | 격리된 시험 환경의 실제 Wazuh에서 8시간 연속 수집 1,209,585줄 유실·중복·순서 뒤바뀜 0, 보존 기한이 지난 240,187건 삭제, 한 VM 안의 에이전트 10대. 자동 테스트 289건. 개요 화면은 하루 100만 건에서 2.4 → 0.74초. 설치본에서는 확인하지 않음([기록](VERIFICATION.md)) |
| 증거 보강·보안 점검 (v1.2.0) | 2026-12-25 | 격리된 시험 환경의 실제 Wazuh와 sshd에서 같은 공격을 두 판에 해 봄: 상관없는 노드의 기록이 사건에 섞인 것 v1.1.2는 14건, v1.2.0은 0건. A → B → C로 옮겨 간 로그인이 한 사건에 붙고 배포 서버의 로그인은 붙지 않음. 자동 테스트 435건. 설치본에서는 확인하지 않음([기록](VERIFICATION.md)) |
| 디자인 네 개·남은 약점 (v1.3.0) | 2026-12-25 | **설치본에서 확인**: 우분투 22.04에 실제 Wazuh Manager와 v1.2.0을 깔고 v1.3.0으로 올림 → 없어지거나 달라진 행 0, 되돌리기와 백업·복구 통과. 네 디자인 × 라이트·다크 × 1366·390px을 Chromium과 Firefox로 304장. 로그 100만 건에서 viewer의 7일 검색 1초 안(예전 로그를 확인하는 약 2분 뒤). 자동 테스트 598건. 에이전트를 붙인 다른 컴퓨터, Safari, 실제 AI는 확인하지 않음([기록](VERIFICATION.md)) |
| 정확성·정직함 (v1.4.0) | 2026-12-27 | **설치본에서 확인**: 실제 Wazuh를 깐 우분투에서 새 설치, v1.3.1 → v1.4.0(없어지거나 달라진 행 0), 일부러 실패시킨 뒤 되돌리기. 진짜 에이전트의 방화벽에 차단을 걸고 콘솔 강제 종료, 에이전트 멈춤, 동시 승인. 이야기 3,000개 채점과 장애를 겹친 40분 시험. 실습망의 SOC VM, 서로 다른 컴퓨터의 노드, 실제 AI는 확인하지 않음([기록](VERIFICATION.md)) |
| STEP 08·09와 Academy (v1.5.0) | 2027-01-01 | Ubuntu 두 판에서 962개씩 통과. 격리 Ubuntu의 실제 Wazuh에서 새 설치·업데이트·복원·복귀 확인. 세 브라우저 24단원과 LV8. [부하와 한계](VERIFICATION.md) |

**검증하지 않은 것**: 실제 외부 센서(Suricata·방화벽 장비), Sysmon 이벤트 수집(설치 부담만 측정), 외부 제품 연동, Anthropic API·OpenAI 호환 Provider, 서로 다른 컴퓨터에 둔 노드 5~10대, 재부팅 뒤 복원, 3노드 부하 한계, 방화벽이 꺼진 Windows에서의 차단 판정, 수동 침투 테스트·외부 감사.

단계별 보고서: [STEP 01 최종 보고](docs/FINAL_REPORT_STEP01.md) · [화면 동작](docs/STEP02_REPORT.md) · [수집 확장](docs/STEP03_REPORT.md) · [기능 전수](docs/STEP04_REPORT.md) · [보안](docs/STEP05_REPORT.md) · [UI 전·후](docs/UI_BEFORE_AFTER.md) · [v1.0.0 릴리스](docs/STEP06_REPORT.md)

## Security & Trust

보안 검사 결과를 점수 하나로 요약하지 않고, **무엇을 검사했고 무엇을 고쳤으며 무엇을 검사하지 못했는지** 공개합니다. 이 기록은 안전을 보장하는 인증이 아닙니다.

- **v1.5.0 [보안 검사](docs/SECURITY_CHECKS.md)** 190개 중 PASS 182, 수정 후 통과 1, 미확인 7, FAIL 0입니다. 기본 러너에서 실패한 방화벽 검사는 수신 기본 차단을 적용한 일회용 GitHub 호스팅 러너에서 다시 실행했습니다. 설치 프로그램은 호스트 방화벽 정책을 바꾸지 않습니다.
- **v1.1.0 당시의 검사 범위(176항목)**: 접근(권한·세션·로그인·CSRF) 45, 입력 검증 18, 실행 중 콘솔에 보낸 요청 20, 비밀값 23, 의존성 2, 소스 점검 15, 악성코드·파일 목록 6, 네트워크 7, 서비스 권한 10, 무결성 7, SOC 특화 23(데이터 6·SOAR 10·AI 7).
- **판정(2026-12-15, 커밋 `0ba90ab`의 v1.1.0 설치본에서 전 항목 재실행)**: PASS 152, 수정함 17, FAIL 0, 미확인 7. pip-audit는 설치된 패키지 33개에서 알려진 취약점 0, bandit는 HIGH 0(MEDIUM 21건은 전수 판정), gitleaks는 전체 커밋 이력에서 유출 0이었습니다.
- **고친 것**: 검증 도구가 비밀번호를 sudo 로그에 남기던 것(값 교체로 무효화), 차단 대상 검사 우회(`0`·`00`·`all`·IPv4 매핑 주소), 요청 본문 크기 제한 없음, 저장 뒤 바깥 주소로 이동, 숫자 자리의 잘못된 값에 500, systemd 격리 부족, 고칠 수 있던 감사 기록, 꺼져 있던 호스트 방화벽, 범위로만 적혀 있던 의존성(버전과 sha256 해시로 고정), 검증 도구가 root로 `/tmp`의 고정 경로에 쓰던 임시 파일(v1.1.0 재점검).
- **SOC 특화 확인**: 로그에 심은 지시문이 AI 분석을 거쳐 대응을 일으키지 못함(문구 1종, Provider 1개로 확인). 승인 뒤 실행 대상을 바꾸면 실행이 거부됨. viewer는 원본 로그를 볼 수 없고 원본 열람은 감사 기록에 남음.
- **확인하지 못한 것(7건)**: 백신 검사, 자동 스캐너(ZAP 등), Connector 주소 검사와 접속 사이의 DNS 변경, 다른 장비에서 본 열린 포트, DB 파일을 직접 고친 경우의 감지, 다른 주입 문구·다른 모델, 여러 주소에서 나눠 보내는 비밀번호 대입.

기본 원칙:

- 웹과 Wazuh API를 `0.0.0.0`에 열지 않습니다. API는 127.0.0.1, 웹은 실습망 주소에만 바인딩합니다.
- 화면·보고서·AI 전송에는 마스킹 사본을 씁니다. 원본 보기는 분석가 이상만 가능하고 감사 기록에 남습니다.
- 대응은 등록된 Action만, 상태를 바꾸는 Action은 승인 뒤에만 실행합니다. 범용 원격 셸은 없습니다.
- 비밀번호는 Argon2로 저장하고, 로그인 5회 실패 시 5분 잠급니다. 응답에는 CSP(`default-src 'self'`)와 HSTS를 붙입니다.

항목별 결과: [SECURITY_CHECKS](docs/SECURITY_CHECKS.md) · 상세 보고: [STEP05_REPORT](docs/STEP05_REPORT.md)

## 개발 여정

HackNyang SOC Sentinel은 2026-12-10에 개발 지시서(v1.3)에서 시작했습니다. SOC Nexus는 12-14까지의 제품명입니다. 아래는 저장소 기록에 남은 흐름이며, 수치는 **각 시점의 결과**입니다.

| 시기 | 한 일 | 그때의 성과·확인 |
|---|---|---|
| **12-10** 핵심 제품 | Wazuh Manager 단독 설치와 API 보안, 반입기, SQLite 저장·검색, 사건·상관분석, SOAR, AI 분석, 설치·백업·복구 | 50 EPS 부하 중 강제 종료 두 번 뒤 유실·중복 0, 재설치 실증 |
| **12-11** STEP 01 마무리 | 자정 회전 뒤 복구, Scenario 01A·01B, AI 실분석, 4 GiB 연속 측정, 최종 보고 | 완료 기준 D1~D13 실증(일부 조건 제외), 65분 측정 |
| **12-11** 화면 동작 검증 | 41개 화면 전수 점검, 버튼·폼 동작 점검, 로그를 사람 말로 | 지적 498 → 0, 동작 확인 207건 |
| **12-14** 수집 확장 | Windows 에이전트, Syslog·JSON, 새 VM 설치, 3노드 측정, Sysmon 설치 부담 측정 | Windows 방화벽 차단과 자동 해제, 새 설치 약 5분 |
| **12-14** 기능 전수 검증 | 미검증 23행을 실제 엔진으로 확인 | 23행 → 11행, 결함 4건 수정 |
| **12-14** 보안 검증 | 13개 분야 176항목, 검증 상태 화면 | 결함 7건과 호스트 방화벽 수정, FAIL 0 |
| **12-14** 개발 도구 보완 | 의존성 33개를 버전·해시로 고정, 개발·검증 도구 문서 | 새 환경에 해시 검증 설치 뒤 테스트 80건, 해시를 바꾼 파일은 설치 거부 |
| **12-14** UI/UX 재설계 | 로그인 화면, 화면 감사, 상단·메뉴 브랜드 통일, 개요 화면 재배치 | 감사 지적 30묶음 → 2, 회귀 207/207 |
| **12-14** GitHub 공개 | gitleaks로 전체 이력 검사 뒤 공개, README 정리 | 유출 0 |
| **12-15** 안정 기준선 v1.0.0 | 무결성 목록과 `soc-ctl verify`, 직전 코드 보관과 `soc-ctl rollback`, 릴리스 전 전체 재점검 | 실제 0.1.0 → 1.0.0 업그레이드, 보안 176항목 FAIL 0 (게시하지 않음) |
| **12-15** Sentinel v1.1.0 | Sentinel 브랜드 전환(분홍, 새 마스코트), 공통 디자인 체계 HADS 1.0.0으로 전체 UI 재설계, 글꼴 내장, 회귀·감사가 찾은 결함 3건 수정, 시스템 요구 사항 실측 | 회귀 207/207, 화면 감사 지적 0, 보안 176항목 재실행 FAIL 0 |
| **12-22~23** 안정화·정확성 (v1.1.1) | 새 기능 없이 수집 복구, SSH 출발지 위조, 상관분석, SOAR 상태, 화면 정확성의 결함 수정, 조회·유휴 부담 감소, 선택 디자인 Ember | 자동 테스트 84 → 277건, 실제 Wazuh로 회전 중 강제 종료·DB 잠금·79분 연속 수집(앞선 후보 판)에서 유실·중복 0 ([결과](SOC-RESULT.md)) |
| **12-23~24** 개요 집계·내구 확인 (v1.1.2) | 새 기능 없이 데이터 소스 요약을 시간별 집계로 바꿈. 8시간 연속 수집, 보존 삭제, 에이전트 10대 확인 | 자동 테스트 289건, 8시간 수집에서 유실·중복 0 ([기록](VERIFICATION.md)) |
| **12-24~25** 증거 보강 결함·보안 점검 (v1.2.0) | 사건에 로그를 묶는 기준을 노드·시간·주소로 바꿈, 노드 사이 이동 탐지, 로그·비밀값·로그인·대응 쪽 약점 수정, 학생용 [보안 점검 기록](docs/SECURITY_LESSONS.md) | 자동 테스트 435건, 실제 Wazuh에서 확인 ([기록](VERIFICATION.md)) |
| **12-25** 디자인 네 개·남은 약점 (v1.3.0) | 공통 디자인 체계 HSF 1.3.0으로 클래식(기본)·Ember·아레나·한 화면, viewer의 느린 검색과 필터로 맞히기, 자기 승인, 느린 연결 등 수정, [개발 기록](docs/DEVELOPMENT_LOG.md) | 자동 테스트 435 → 598건. 실제 Wazuh를 깐 우분투에서 설치본 v1.2.0 → v1.3.0, Chromium과 Firefox ([기록](VERIFICATION.md)) |
| **12-26** 마스코트 (v1.3.1) | Sentinel 그림을 홈페이지의 고양이로 바꿈. 기능 변화 없음 | 자동 테스트, 시험 서버의 화면 확인. 설치본 확인은 안 함 |
| **12-27** 정확성·정직함 (v1.4.0) | 새 기능 없이 [지키는 규칙](docs/RULES.md)을 적고, 정답을 먼저 적은 이야기로 채점하고, 장애를 겹쳐 깨 보며 고침. 흔한 단어 검색 두 배 | 놓친 공격 731 → 169, 잘못 울린 사건 1,750 → 243([숫자](docs/PERFORMANCE_v1.4.0.md)), 실제 Wazuh와 설치본 ([기록](VERIFICATION.md)) |
| **01-01** 관제와 교육 (v1.5.0) | 제품 파일 수집과 대기 진단, 탐지 규칙 비교, 위험도 근거와 플레이북 미리보기 | [검증 기록](VERIFICATION.md)과 [개발 기록](docs/DEVELOPMENT_LOG.md) |

개발 중 단계 이름과 실제 작업이 어긋난 적이 있습니다. "STEP 02"와 "STEP 03"이라는 이름으로 한 일은 각각 화면 동작 검증과 수집 범위 확장이었고, 지시서의 STEP 03(UI/UX 재설계)은 STEP 05 뒤에 했습니다. 위 표와 아래 로드맵은 지시서의 단계 이름을 기준으로 적었습니다. 날짜별 기록은 [PROJECT_STATUS](PROJECT_STATUS.md)에 있습니다.

## 개발 진행도와 로드맵

**STEP 01~13 · 완료 7 / 13 (54%)**

01~07 완료 · 08 파일 연동 구현 · 09 탐지·재생 제공 · 10~13 후속

| 단계 | 작업 | 상태 |
| --- | --- | --- |
| 01 | Core Product Development | Completed |
| 02 | Development Environment | Completed (필요한 것만: 의존성 고정, 개발·검증 도구 문서. CI는 없음) |
| 03 | Enterprise UI/UX Redesign | Completed (12-15 Sentinel 재설계: HADS 1.0.0, Pretendard) |
| 04 | Deep Functional Audit & Remediation | Completed |
| 05 | Security Assurance & Trust Center | Completed |
| 06 | Stable Baseline Release (v1.1.0) | Completed (v1.0.0은 게시하지 않고 v1.1.0을 기준선으로 함) |
| 07 | GitHub 공개 & README | Completed (06보다 먼저 수행) |
| 08 | HackNyang 제품군 연동 (FAC Aegis, LAC, KSC Scout) | 수동·자동 파일 반입 구현, 실제 장비 간 연동 미검증 |
| 09 | Detection Engineering (Sigma, 위협 인텔, 자산별 취약점 연계, 시각 편집기) | 제한형 Sigma와 오프라인 자료 연계, 실시간 평가와 사건 재생 구현 |
| 10 | AI Agent Boarding (+ 10-A AI 보안 회귀) | Planned |
| 11 | Soak & Scale (8시간 연속, 보존 실삭제, 노드 5~10대) | Planned (일부를 12-24에 격리 환경에서 확인) |
| 12 | Red Team / Blue Team 통합 실증 | Planned |
| 13 | Final Security & Regression → AI-Integrated Release (v2.0) | Planned |

단계 밖에서 한 일: 수집 범위 확장(Windows, Syslog·JSON, 새 설치, 3노드 측정) — Completed, 안정화·경량화·디자인 개선(12-22~23) — Completed(v1.1.1), 개요 화면 집계(12-23~24) — Completed(v1.1.2), 증거 보강 결함과 두 번째 보안 점검(12-24~25) — Completed(v1.2.0), 디자인 네 개와 남은 약점(12-25) — Completed(v1.3.0), 정확성과 정직함(12-27) — Completed(v1.4.0). 단계별 범위는 [ROADMAP](docs/ROADMAP.md)에 있습니다. SOC는 다른 HackNyang 제품의 로그와 경보를 모으는 허브라서, AI를 붙이기 전에 제품군 연동(08)이 먼저입니다.

## 시스템 요구 사항

**실측**은 이 저장소의 실습 환경(VMware의 Ubuntu 22.04.5 VM, RAM 3.8 GiB, 2 vCPU, 디스크 39 GiB)에서 잰 값이고, **추정**은 그 값에서 미룬 것으로 직접 재지 않았습니다. 운영 환경을 보증하는 값이 아닙니다.

| 항목 | 최소 | 권장 | 근거 |
| --- | --- | --- | --- |
| OS | Ubuntu 22.04 LTS (x86_64) | 같음 | **실측**: 22.04.5에서만 설치·검증했습니다. 다른 배포판과 버전은 확인하지 않았습니다 |
| RAM | 4 GiB | 4 GiB (노드 3대 이하 실습) · 8 GiB (노드가 더 많거나 부하가 이어질 때) | 4 GiB는 **실측**: 65분 부하(최대 500 EPS) 중 가용 메모리 최저 1.8 GiB, v1.1.0에서 13분 화면 작업 중 최저 1.4 GiB, 둘 다 OOM 0. 4 GiB 미만과 8 GiB는 재지 않았습니다(**추정**) |
| CPU | 2 vCPU | 4 vCPU | 2 vCPU는 **실측**: 300 EPS까지 유실 0, 300~500 EPS 단계에서 load 최대 5.7~6.7. 먼저 닿는 한계가 메모리가 아니라 CPU와 Wazuh 수집 큐였습니다. 4 vCPU는 그 결과에서 미룬 **추정**입니다 |
| 디스크 | 20 GiB | 40 GiB 이상 | 구성 요소별 크기는 **실측**(아래 표). 합계는 **추정**: OS 크기를 깨끗한 서버 설치에서 재지 못했습니다. 40 GiB는 검증에 쓴 VM의 크기입니다 |
| 브라우저 | Chromium 계열 최신 | 같음, 화면 폭 1366 px 이상 | **실측**: Chromium 159로 1366·1920·390 폭, Firefox 159로 1366·390 폭을 점검했습니다. Safari는 확인하지 않았습니다 |
| 네트워크 | 콘솔 8443/tcp, 에이전트 1514·1515/tcp | Syslog를 받으면 514 | 설치할 때만 인터넷(Wazuh 저장소, PyPI)이 필요합니다. 콘솔 화면은 외부 주소를 부르지 않습니다 |

### 디스크 실측 (2026-12-15, v1.1.0 설치본)

| 구성 요소 | 크기 | 비고 |
| --- | --- | --- |
| Wazuh Manager 4.14.11 (`/var/ossec`) | 1.23 GiB | 실행 파일·규칙·API. 로그 27 MiB 포함 |
| 제품 (`/opt/hacknyang-soc`) | 74 MiB | 가상환경 52 MiB, 문서와 그림 9 MiB, 글꼴 2.2 MiB. `soc-ctl update`가 남기는 직전 코드 22 MiB가 따로 듭니다 |
| 이벤트 DB (`events.db`) | 이벤트 1건에 1.42 KiB | 546,374건에 760 MiB (검색 색인 포함) |
| Wazuh 원본 로그 (`archives.json`) | 이벤트 1건에 0.57 KiB | 그날 파일 기준. 지난 날짜는 gzip으로 줄어듭니다(12-14분은 건당 35 B) |
| 사건 DB (`soc.db`) | 5.7 MiB | 사건 80여 건과 증거·감사 기록. 배포 직전 백업은 0.6 MiB씩 최근 5개 |

- **실습 규모(실측)**: 노드 3대의 자연 로그는 하루 약 4만 건(12-14)이었고, 이벤트 DB가 하루 약 55 MiB 늡니다. 기본 보존(이벤트 7일)이면 0.4 GiB쯤에서 멈춥니다.
- **부하가 이어질 때(추정, 건당 크기에서 계산)**: 지속 1 EPS마다 하루 약 120 MiB, 7일 보존이면 약 0.8 GiB가 듭니다. 300 EPS가 하루 종일 이어지면 하루 약 35 GiB라 40 GiB 디스크로는 감당하지 못합니다.
- **최소 20 GiB의 구성(추정)**: OS 약 6 GiB + Wazuh 1.3 GiB + 제품 0.1 GiB + 실습 규모 데이터 1 GiB 미만 + swap 4 GiB + 여유. 검증한 VM은 swap 3.9 GiB를 쓰고 있었고 swap 없이는 재지 않았습니다.
- 보존 기한이 지난 실제 로그가 지워지는 것은 아직 실데이터로 확인하지 못했습니다(시험 행으로만 확인).

### 화면 개편(v1.1.0) 뒤의 메모리와 화면 로딩 (실측, 2026-12-15)

| 재는 것 | v1.0.0 | v1.1.0 | 조건 |
| --- | --- | --- | --- |
| 첫 방문에 받는 양 (로그인 화면, 빈 캐시) | 66 KiB | 2,178 KiB | 대부분 Pretendard 글꼴 2,010 KiB. 한 번 받으면 브라우저 캐시에서 나옵니다 |
| 화면 하나가 뜨는 시간 (load, 10개 화면의 중앙값) | 0.23초 | 0.39초 | 같은 샘플 데이터, 같은 VM의 루프백, 화면마다 7회. 글꼴만 뺀 v1.1.0은 0.31초 |
| 설치된 콘솔의 화면 로딩 (실데이터 54만 건) | 재지 않음 | 0.25~0.79초, 개요 1.25초 | 화면 12개의 load 중앙값. 개요는 서버 응답이 0.94초입니다. 첫 방문은 0.84초 |
| 웹 프로세스 메모리 (RSS) | 87 MiB | 95 MiB | 위 루프백 비교에서 같은 화면을 같은 횟수만큼 연 뒤 |
| 설치된 콘솔의 메모리 (13분 화면 작업) | — | 가용 최저 1,436 MiB, 웹 최대 153 MiB, Wazuh 최대 470 MiB, 반입기 31 MiB, OOM 0 | 화면 동작 회귀 207건과 화면 감사를 같은 VM의 브라우저로 돌리는 동안. 브라우저도 이 VM의 메모리를 씁니다 |

화면 개편으로 화면당 약 0.16초가 늘었고 그 절반쯤이 글꼴입니다. 서버 응답 시간은 두 버전이 같습니다. 측정 원본은 `evidence/release-1.1.0/`에 있습니다.

## 빠른 시작

Ubuntu 22.04, RAM 4 GiB, 2 vCPU 이상에서 실행합니다([시스템 요구 사항](#시스템-요구-사항)). 아래 절차는 Ubuntu 22.04.5에서 실행해 확인했고, 2026-12-14에는 제품이 없는 새 VM에서 저장소만 가지고 약 5분 만에 점검까지 통과했습니다.

### 기존 설치에서 올리기

v1.4.0을 사용 중이면 [v1.5.0 배포 파일](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.0) 두 개를 빈 폴더에 받으세요. 먼저 백업 공간을 확인하고 오류가 나면 다음 명령으로 진행하지 마세요.

```bash
sha256sum -c SHA256SUMS
tar xzf hacknyang-soc-sentinel-1.5.0.tar.gz
cd hacknyang-soc-sentinel-1.5.0
sudo soc-ctl backup --with-events
sudo soc-ctl update "$PWD"
sudo soc-ctl verify
sudo bash scripts/verify_install.sh
```

올린 뒤 다시 로그인해 사건과 증거, 연결된 노드, 수집 시각과 권한을 확인하세요. `sudo soc-ctl rollback`은 직전 코드로 돌립니다. DB와 설정 복구는 별도 절차입니다. 로그 반입기와 콘솔의 SQLite 임시 파일을 서비스 전용 폴더에 두므로 해당 디스크의 여유 공간을 확인하세요.

### 1. 새 설치

```bash
# 릴리스에서 tar.gz와 SHA256SUMS를 같은 폴더에 내려받은 뒤
sha256sum -c SHA256SUMS && tar xzf hacknyang-soc-sentinel-1.5.0.tar.gz
cd hacknyang-soc-sentinel-1.5.0

# 1) Wazuh Manager 4.14.x (공식 저장소, Manager만)
sudo apt-get install -y gnupg apt-transport-https curl
sudo bash deploy/wazuh/add-key.sh             # 서명 키를 받아 지문을 확인하고 등록. 지문이 다르면 멈춘다
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo apt-get install -y wazuh-manager=4.14.11-1 && sudo apt-mark hold wazuh-manager
sudo systemctl enable --now wazuh-manager

# 2) Lab Edition 설정, API 보안 계정
sudo bash deploy/wazuh/apply-lab-config.sh
sudo bash scripts/install.sh --no-start        # 계정·디렉터리·설정 파일
sudo bash deploy/wazuh/setup-api.sh            # 기본 비밀번호 변경, RBAC 계정, 인증서 고정

# 3) 서비스 시작과 점검
sudo soc-ctl start
sudo bash scripts/verify_install.sh     # 서비스·권한·바인딩·무결성 목록 점검
```

### 2. 최초 로그인

```bash
sudo cat /var/lib/hacknyang-soc/initial-admin-password   # "admin <비밀번호>" 한 줄
```

`https://<SOC VM 주소>:8443`에서 `admin`으로 로그인하면 비밀번호 변경을 요구합니다. 인증서는 설치 때 만든 자체 서명 인증서입니다. 비밀번호를 잃었다면 서버에서 `sudo soc-ctl passwd admin`으로 다시 정합니다(값은 화면에 보이지 않고 감사 기록에 남습니다).

### 3. 에이전트와 로그 소스

- **Linux**: 대상 VM에서 `sudo bash deploy/agents/install-linux-agent.sh <SOC 주소>`. 등록 비밀번호는 실행 중에 보이지 않게 입력합니다(이 방식은 실제 VM에서 아직 확인하지 않음, [TO_VERIFY](docs/TO_VERIFY.md))
- **Windows**: 관리자 PowerShell에서 `.\install-windows-agent.ps1 -Manager <SOC 주소>`. 등록 비밀번호는 실행 중에 보이지 않게 입력합니다. Sysmon은 선택입니다.
- **Syslog·JSON 파일**: [DATA_SOURCES](docs/DATA_SOURCES.md)

호스트 방화벽은 제품이 건드리지 않습니다. 켠다면 규칙을 먼저 넣고 켭니다(주소는 환경에 맞게 바꿉니다).

```bash
sudo ufw default deny incoming && sudo ufw default allow outgoing
for p in 22 8443 1514 1515; do sudo ufw allow from 192.0.2.0/24 to any port $p proto tcp; done   # SSH, 콘솔, 에이전트
sudo ufw allow from 192.0.2.30 to any port 514    # Syslog를 받을 때만, 보내는 장비 주소로
sudo ufw enable
```

### 운영 명령

| 명령 | 설명 |
|---|---|
| `soc-ctl status` | 서비스·포트·메모리·디스크 |
| `sudo soc-ctl update <저장소 경로>` | DB 백업과 직전 코드 보관 뒤 설치본 교체, 서비스 재시작 |
| `sudo soc-ctl rollback` | 직전 update 이전의 코드로 되돌림(설정·데이터는 그대로) |
| `sudo soc-ctl verify` | 설치본이 설치 때 기록한 sha256 목록과 같은지 확인 |
| `sudo soc-ctl passwd <아이디>` | 콘솔 계정의 비밀번호를 서버에서 다시 정함 |
| `soc-ctl backup [--with-events]` / `soc-ctl restore <파일>` | SQLite 온라인 백업과 복구(복구 전 상태는 보관) |
| `scripts/verify_slice.sh` | 실제 로그 한 줄이 이벤트·경보로 들어오는지 확인 |
| `sudo python3 scripts/verify_counts.py` | Wazuh가 쓴 줄 수(회전·압축본 포함)와 DB 건수 대조 |
| `sudo env HNSOC_SECRETS=/etc/hacknyang-soc/secrets.env .venv/bin/python scripts/verify_detection.py` | 로그 32종을 실제 규칙 엔진에 넣어 규칙 번호, 출발지, 계정, 한 줄 문장 대조(경보를 남기지 않음) |
| `scripts/loadgen.py --eps 50 --seconds 900 --verify` | 실제 수집 경로로 부하를 흘리고 유실·중복 확인 |
| `scripts/measure --label S1 --seconds 900` | RAM·swap·프로세스 RSS·반입 지연·OOM 측정 |

### 개발 실행

```bash
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.txt && .venv/bin/pip install pytest
.venv/bin/python -m pytest tests -q                       # Fixture 기반 테스트(실연동 증거 아님)

# 개발 서버(https://127.0.0.1:8443). var/는 저장소에 없으므로 인증서와 설정을 먼저 만든다
bash scripts/gen-tls.sh var/tls
printf 'web: {tls_cert: %s/var/tls/server.crt, tls_key: %s/var/tls/server.key}\n' "$PWD" "$PWD" > var/dev.yaml
HNSOC_CONFIG=$PWD/var/dev.yaml .venv/bin/python -m soc.web  # 첫 실행 때 var/initial-admin-password가 생긴다
```

## 문서

| 문서 | 내용 |
| --- | --- |
| [프로젝트 상태](PROJECT_STATUS.md) · [변경 이력](CHANGELOG.md) · [로드맵](docs/ROADMAP.md) | 구현 현황, 날짜별 기록, 단계별 범위 |
| [아키텍처](docs/ARCHITECTURE.md) · [데이터 모델](docs/DATA_MODEL.md) · [설계 결정](docs/DECISIONS.md) · [참고 아키텍처](docs/REFERENCE_ARCHITECTURE.md) | 구조, DB, 결정과 그 비용 |
| [기능 인벤토리](docs/FEATURE_INVENTORY.md) · [테스트 보고](docs/TEST_REPORT.md) | 기능별 상태와 증거 위치 |
| [보안 점검 기록(학생용)](docs/SECURITY_LESSONS.md) · [직접 확인할 항목](docs/TO_VERIFY.md) | 약점을 어떻게 찾고 고쳤는지, 실제 환경에서 볼 것 |
| [보안 검사 항목](docs/SECURITY_CHECKS.md) · [보안 보고](docs/STEP05_REPORT.md) | 176항목 결과, 고친 것, 남긴 것 |
| [데이터 소스](docs/DATA_SOURCES.md) · [플레이북](docs/PLAYBOOKS.md) · [Connector 계약](docs/CONNECTOR_CONTRACT.md) | 로그 소스 연결, 대응 정의, 외부 제품 연동 규격 |
| [개발과 검증 도구](docs/DEVELOPMENT.md) · [환경](docs/ENVIRONMENT.md) · [UI 전·후](docs/UI_BEFORE_AFTER.md) · [개발 지시서 v1.3](docs/HackNyang_SOC_Core_Product_Build_Spec_v1.3.md) | 개발 준비와 점검 도구, 실습 환경, 화면 변경 기록, 요구사항 |

`evidence/`에는 검증 때 남긴 출력과 화면이 있습니다. 실습망의 사설 주소(192.168.111.0/24), VM 호스트 이름, 시험 계정으로 만든 로그 발췌가 들어 있고 비밀값은 없습니다.

## 라이선스와 고지

HackNyang SOC Sentinel은 [Apache License 2.0](LICENSE)으로 배포합니다. 서드파티 구성 요소는 각자의 라이선스를 따르며, 목록과 상표 고지는 [NOTICE](NOTICE)에 있습니다.

- **Wazuh**는 GNU GPL v2로 배포됩니다. 이 저장소는 Wazuh를 포함하거나 재배포하지 않으며, 설치 절차가 Wazuh 공식 저장소에서 Manager와 에이전트를 내려받습니다. HackNyang SOC Sentinel은 Wazuh가 쓴 로그 파일과 Server API를 통해서만 Wazuh와 통신합니다.
- Wazuh, Microsoft Windows·Sysmon, Ubuntu, Claude·Anthropic, MITRE ATT&CK, Suricata 등 이 문서에 나온 이름은 각 소유자의 상표입니다. HackNyang SOC Sentinel은 이들과 제휴·후원 관계가 없습니다.

<div align="center">
  <img src="web/static/brand/sentinel-96.png" width="40" alt=""><br><sub>HackNyang SOC Sentinel · Product design by HackNyang</sub>
</div>
