# 직접 확인할 항목 (v1.3.0)

자동 시험은 만들어 낸 로그와 가짜 Wazuh 응답으로 했다. 아래는 실제 환경에서 해 봐야 아는 것이다. 결과 칸의 날짜는 모두 2026-12-25이고, 환경은 둘이다.

- **시험망**: 한 VM 안의 네트워크 이름공간에서 실제 Wazuh Manager 4.14.11, 실제 에이전트 6대, 실제 sshd가 도는 환경. systemd와 `/opt` 설치본이 아니다. v1.2.0을 확인했다.
- **Actions**: GitHub Actions의 우분투 22.04 VM에 실제 Wazuh Manager 4.14.11과 제품을 README대로 설치한 것. systemd와 `/opt` 설치본이 맞다. 에이전트를 붙인 다른 컴퓨터는 없다. v1.3.0을 확인했다.

자세한 기록은 [`VERIFICATION.md`](../VERIFICATION.md)에 있다. **NOT RUN**은 아직 아무도 해 보지 않은 것이다. 실습용 VM에서만 하고, 확인한 뒤에는 결과(PASS, FAIL, 날짜)를 이 표와 `VERIFICATION.md`에 적는다.

## 0. 먼저

| 할 일 | 나와야 하는 결과 | 결과 |
|---|---|---|
| `sudo soc-ctl backup` 뒤 새 소스 폴더에서 `sudo soc-ctl update "$PWD"` → `sudo soc-ctl verify` → `sudo bash scripts/verify_install.sh` | 모두 OK. 계정, 사건, 설정, 플레이북이 그대로 | PASS (Actions, v1.2.0 → v1.3.0). 없어지거나 달라진 행 0. 실습망의 SOC VM에서는 **NOT RUN** |
| 네 역할(viewer, analyst, responder, admin)로 로그인해 개요, 로그 탐색, 경보, 사건, 플레이북을 엶 | 모두 열림 | PASS (12-25) |
| 노드 A에 SSH로 틀린 비밀번호 5번(로그를 만들려고 A의 root로), 그동안 노드 B에서는 root cron이나 `sudo ls` | A의 사건이 생기고, 증거에 B의 root 기록이 **없음**. 실행 결과에 "이름만 같아 붙이지 않은 다른 노드의 기록" | PASS (12-25, cron과 sudo의 줄은 만들어 보냄). 같은 공격에서 v1.1.2는 14건이 섞임 |
| 바깥 PC에서 A에 세 번 틀리고 로그인 성공, 이어서 A에서 B로 SSH 로그인 성공 | A의 사건 증거에 B의 로그인이 "노드 사이 이동" 메모와 함께 붙음 | PASS (12-25) |
| 위에서 A 대신 평소의 배포·백업 서버가 B로 로그인 | 어떤 사건에도 붙지 않음 | PASS (12-25). 단, 그 서버의 로그인 성공을 사람이 어떤 사건에 증거로 넣어 두었으면 침입된 노드로 보아 붙는다 |

## 1. 자동 시험

| 할 일 | 나와야 하는 결과 | 결과 |
|---|---|---|
| Ubuntu 22.04(Python 3.10)에서 `python -m pytest -q` | 모두 통과 | PASS (Actions, 3.10과 3.13, 598건) |
| `scripts/verify_detection.py`(실제 규칙 엔진) | 32/32 | PASS (12-25, v1.2.0). 규칙과 문장 코드는 v1.3.0에서 바뀌지 않아 다시 돌리지 않음 |

## 2. 관련 로그와 노드 사이 이동 (실제 Wazuh)

| 할 일 | 나와야 하는 결과 | 결과 |
|---|---|---|
| Manager에서 `grep -B2 -A8 'id="40112"' /var/ossec/ruleset/rules/*.xml` | 레벨 12, "여러 번 실패한 뒤 성공". 규칙 번호나 뜻이 다르면 `soc/related.py`의 `SUCCESS_RULES`를 고쳐야 한다 | PASS (12-25). 레벨 12, 같은 주소의 `authentication_failures` 뒤 240초 안의 성공. 자기 그룹에 `authentication_success`가 없는 것도 확인 |
| 한 주소에서 노드 A와 B를 함께 두드림 | 두 노드의 실패가 한 사건에 있음 | PASS (12-25) |
| A → B → C로 차례로 로그인(A에 침입 증거가 있을 때) | B와 C의 로그인이 모두 붙음 | PASS (12-25). A의 로그인이 5715일 때와 40112일 때 모두 |
| 에이전트가 있는 노드에서 rsyslog로도 Manager에 보내며 위를 되풀이 | 똑같이 붙음 | PASS (12-25). rsyslog 대신 같은 형식의 UDP Syslog를 보냄 |
| 에이전트 없는 장비(Syslog)에서 A의 주소로 로그인 | 장비의 로그인도 붙음 | PASS (12-25). 장비의 로그인 줄은 만들어 보냄 |
| 컨테이너 안의 sshd 로그를 모으는 노드 둘 | 출발지가 둘 다 `172.17.0.1`이면 한 사건으로 묶일 수 있다. 얼마나 자주 있는지 적어 둔다 | 묶이는 것을 확인(12-25, 만든 줄로. 노드마다 3번씩 실패 → 사건 1건). 실제 컨테이너 환경에서 얼마나 자주인지는 **NOT RUN** |

## 3. 로그인과 권한

| 할 일 | 나와야 하는 결과 | 결과 |
|---|---|---|
| 다른 PC에서 admin을 여러 번 틀려 잠근 뒤, 늘 쓰던 PC에서 admin으로 로그인 | 들어가짐 | PASS (12-25, 한 VM의 서로 다른 주소로) |
| 비밀번호 변경 화면에서 현재 비밀번호를 계속 틀림 | 몇 번 뒤 잠김 문구. 감사 기록에 `password.fail` | PASS (12-25). 6번째부터 잠김, 기록 5건 |
| `logger 'test password=Hunter-9x'`를 노드에서 실행하고, viewer로 `Hunt*`와 `Hunt* OR masked`를 검색 | 둘 다 0건. analyst로는 가려진 줄이 나옴 | PASS (12-25) |
| viewer로 `sshd`를 7일 범위에서 검색 | 나옴. 걸린 시간을 적어 둔다(로그 양이 많으면 전보다 느릴 수 있다) | v1.2.0은 로그 183만 건에서 **25초**(analyst는 1초). v1.3.0은 만들어 낸 100만 건에서 1초 안. 7절 참고 |

## 4. 대응 조치 (실습용 에이전트에만)

| 할 일 | 나와야 하는 결과 | 결과 |
|---|---|---|
| `pb-block-ip` 실행 요청 뒤 승인 화면 | 차단할 주소와 에이전트 번호가 실제 값으로 보임 | PASS (12-25) |
| 승인 | 차단, 확인(651), 180초 뒤 해제(652)가 전처럼 됨 | PASS (12-25). v1.1.2에서 승인을 기다리던 실행도 올린 뒤 끝까지 됨 |
| SOC VM의 주소와 에이전트의 주소로 요청 | 거부 | PASS (12-25). `::ffff:`로 감싼 주소, `%`가 붙은 주소도 거부 |
| 직접 만든 플레이북이 있으면 화면에서 엶 | 오류 표시가 없음. 있으면 적힌 이유대로 고친다(형식 검사가 엄격해졌다) | PASS (12-25). v1.1.2에서 저장한 `retries: 5`는 "0~2 사이의 정수여야 합니다"로 나옴 |

## 5. 설치·백업 스크립트

| 할 일 | 나와야 하는 결과 | 결과 |
|---|---|---|
| 새 VM에서 `sudo bash install-linux-agent.sh <SOC 주소>` | 비밀번호를 묻고(화면에 안 보임), "Wazuh 서명 키를 등록했습니다"가 나오고, 등록됨. 끝난 뒤 `sudo ls /var/ossec/etc/authd.pass`는 파일 없음 | **NOT RUN** |
| 같은 명령에 비밀번호를 인자로 붙임 | 거절 | **NOT RUN**(자동 시험은 통과) |
| `sudo bash deploy/wazuh/add-key.sh`(실제 Wazuh 서버의 키로) | "Wazuh 서명 키를 등록했습니다"가 나오고 이어서 설치됨 | PASS (Actions) |
| `sudo soc-ctl backup` → 사건 하나 수정 → `sudo soc-ctl restore <백업>` | 수정 전으로 돌아감. 모두 로그아웃됨. 계정과 비밀번호도 백업한 때의 것 | PASS (Actions) |
| `sudo soc-ctl rollback` 뒤 다시 `update` | 두 번 다 `verify` 통과, 로그인됨 | PASS (Actions) |
| `/tmp`와 홈 폴더에서 `sudo soc-ctl status`, `sudo soc-ctl passwd <시험 계정>` | 전처럼 됨 | **NOT RUN** |
| `deploy/wazuh/setup-api.sh`, `apply-lab-config.sh`(시험용 Manager) | 전처럼 끝남 | PASS (Actions) |

## 6. AI (쓰는 경우)

전부 **NOT RUN**이다(실제 Provider가 필요).

| 할 일 | 나와야 하는 결과 |
|---|---|
| 실제 Provider로 사건 한 건 분석 | 결과와 근거 번호가 나옴 |
| 자동 분석을 켜고 `ai.monitoring_per_hour: 1`로 둔 뒤 사건 두 건 | 두 번째 사건의 타임라인에 "AI 자동 분석을 건너뜀" |

## 7. v1.3.0에서 바뀐 것 (디자인 네 개, 남은 약점)

| 할 일 | 나와야 하는 결과 | 결과 |
|---|---|---|
| v1.2.0을 쓰던 브라우저로 올린 판을 엶(Ember를 골라 둔 브라우저도) | 고르지 않았으면 클래식, Ember를 골랐으면 Ember. 라이트·다크, 언어, 메뉴 묶음의 여닫음이 전과 같음 | PASS (Actions, 같은 쿠키를 넣은 새 브라우저로). 실제로 쓰던 브라우저로는 **NOT RUN** |
| 상단의 화면 모드에서 네 디자인을 차례로, 라이트와 다크로 | 글자가 잘리거나 겹치지 않음. 경보, 사건 상세, 로그 탐색, 플레이북, 설정을 봄 | PASS (Actions, Chromium과 Firefox, 1366과 390px). 여섯 가지를 찾아 고친 뒤의 결과 |
| Ember와 아레나에서 왼쪽 아이콘 여섯 개에 마우스를 올림. Tab과 화살표 키로도 | 여섯 묶음 모두 목록이 펼쳐지고 화면 밖으로 나가지 않음 | PASS (Actions) |
| 클래식과 한 화면에서 메뉴 폭을 접음 | 모든 화면의 아이콘이 남음. 새로 열어도 접혀 있음 | PASS (Actions) |
| 휴대폰 폭(390px)에서 메뉴 버튼 | 서랍이 열리고 Esc나 바깥을 누르면 닫힘 | PASS (Actions, Esc까지). 실제 휴대폰으로는 **NOT RUN** |
| `scripts/capture/run.sh ux.js <폴더> keys design`, `check.js crawl`, `actions.js ui` | 모두 통과 | 앞의 둘은 PASS (Actions). `actions.js`는 에이전트가 있어야 되는 차단 요청 6건과 실제 AI가 있어야 되는 2건을 뺀 나머지 통과. 이 8건은 **NOT RUN** |
| Firefox와 Safari에서 개요와 사건 상세 | Chrome과 같은 배치 | Firefox PASS (Actions). Safari **NOT RUN** |
| 로그가 많은 설치본에서 올린 뒤 viewer로 `sshd` 7일 검색 | 처음에는 느리거나 "오래 걸려 멈췄습니다". 반입기가 예전 로그를 확인하고 나면 빨라짐 | PASS (Actions, 만들어 낸 100만 건, 저장소 폴더에서 띄움): 8초에 멈춤 → 약 2분 뒤 1초 안. 실제 로그가 쌓인 설치본에서는 **NOT RUN** |
| 올린 뒤 하루 동안 반입 지연과 반입기 메모리 | 전과 비슷함(메모리 상한 256 MB 안) | 예전 로그를 확인하는 약 2분 동안만 잼: 지연 최대 0.9초, 메모리 49 MB. 하루는 **NOT RUN** |
| 승인자가 한 명인 설치에서 차단 요청과 승인 | 전처럼 되고, 실행 기록에 "요청자 본인" | **NOT RUN**(자동 시험은 통과) |
| 승인자가 둘인 설치에서 자기 요청 승인. 이어서 설정의 승인 정책을 켜고 다시 | 처음에는 다른 사람을 기다린다고 나옴. 켜면 승인되고 둘 다 감사 기록에 남음 | PASS (Actions, 바깥에 영향이 없는 플레이북으로) |
| 콘솔에 `openssl s_client -connect <콘솔>:8443`으로 연결만 하고 아무것도 보내지 않음 | 약 10초 뒤 끊김 | PASS (Actions, 같은 VM에서). 다른 PC에서는 **NOT RUN** |
| 강의실 PC 여러 대로 함께 접속 | 끊기는 사람이 없음(한 주소에서 300개까지) | **NOT RUN** |
| 연동 화면에서 허용 목록에 있는 https 주소로 연결 테스트 | 전처럼 "HTTPS 도달 확인" | PASS (Actions, 실제 https 서버로) |
