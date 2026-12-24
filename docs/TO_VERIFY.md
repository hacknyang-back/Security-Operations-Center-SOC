# 직접 확인할 항목 (다음 버전)

자동 시험은 만들어 낸 로그와 가짜 Wazuh 응답으로 했다. 아래는 실제 VM에서 직접 해 봐야 아는 것이고 **전부 NOT RUN**이다.
실습용 VM에서만 한다. 확인한 뒤에는 결과(PASS, FAIL, 날짜)를 [`VERIFICATION.md`](../VERIFICATION.md)에 옮긴다.

## 0. 병합하고 내기 전에 먼저

| 할 일 | 나와야 하는 결과 |
|---|---|
| `sudo soc-ctl backup` 뒤 새 소스 폴더에서 `sudo soc-ctl update "$PWD"` → `sudo soc-ctl verify` → `sudo bash scripts/verify_install.sh` | 모두 OK. 계정, 사건, 설정, 플레이북이 그대로 |
| 네 역할(viewer, analyst, responder, admin)로 로그인해 개요, 로그 탐색, 경보, 사건, 플레이북을 엶 | 모두 열림 |
| 노드 A에 SSH로 틀린 비밀번호 5번(로그를 만들려고 A의 root로), 그동안 노드 B에서는 root cron이나 `sudo ls` | A의 사건이 생기고, 증거에 B의 root 기록이 **없음**. 실행 결과에 "이름만 같아 붙이지 않은 다른 노드의 기록" |
| 바깥 PC에서 A에 세 번 틀리고 로그인 성공, 이어서 A에서 B로 SSH 로그인 성공 | A의 사건 증거에 B의 로그인이 "노드 사이 이동" 메모와 함께 붙음 |
| 위에서 A 대신 평소의 배포·백업 서버가 B로 로그인 | 어떤 사건에도 붙지 않음 |

## 1. 자동 시험

| 할 일 | 나와야 하는 결과 |
|---|---|
| Ubuntu 22.04(Python 3.10)에서 `python -m pytest -q` | 모두 통과 |
| `scripts/verify_detection.py`(실제 규칙 엔진) | 32/32 |

## 2. 관련 로그와 노드 사이 이동 (실제 Wazuh)

| 할 일 | 나와야 하는 결과 |
|---|---|
| Manager에서 `grep -B2 -A8 'id="40112"' /var/ossec/ruleset/rules/*.xml` | 레벨 12, "여러 번 실패한 뒤 성공". 규칙 번호나 뜻이 다르면 `soc/related.py`의 `SUCCESS_RULES`를 고쳐야 한다 |
| 한 주소에서 노드 A와 B를 함께 두드림 | 두 노드의 실패가 한 사건에 있음 |
| A → B → C로 차례로 로그인(A에 침입 증거가 있을 때) | B와 C의 로그인이 모두 붙음 |
| 에이전트가 있는 노드에서 rsyslog로도 Manager에 보내며 위를 되풀이 | 똑같이 붙음 |
| 에이전트 없는 장비(Syslog)에서 A의 주소로 로그인 | 장비의 로그인도 붙음 |
| 컨테이너 안의 sshd 로그를 모으는 노드 둘 | 출발지가 둘 다 `172.17.0.1`이면 한 사건으로 묶일 수 있다. 얼마나 자주 있는지 적어 둔다 |

## 3. 로그인과 권한

| 할 일 | 나와야 하는 결과 |
|---|---|
| 다른 PC에서 admin을 여러 번 틀려 잠근 뒤, 늘 쓰던 PC에서 admin으로 로그인 | 들어가짐 |
| 비밀번호 변경 화면에서 현재 비밀번호를 계속 틀림 | 몇 번 뒤 잠김 문구. 감사 기록에 `password.fail` |
| `logger 'test password=Hunter-9x'`를 노드에서 실행하고, viewer로 `Hunt*`와 `Hunt* OR masked`를 검색 | 둘 다 0건. analyst로는 가려진 줄이 나옴 |
| viewer로 `sshd`를 7일 범위에서 검색 | 나옴. 걸린 시간을 적어 둔다(로그 양이 많으면 전보다 느릴 수 있다) |

## 4. 대응 조치 (실습용 에이전트에만)

| 할 일 | 나와야 하는 결과 |
|---|---|
| `pb-block-ip` 실행 요청 뒤 승인 화면 | 차단할 주소와 에이전트 번호가 실제 값으로 보임 |
| 승인 | 차단, 확인(651), 180초 뒤 해제(652)가 전처럼 됨 |
| SOC VM의 주소와 에이전트의 주소로 요청 | 거부 |
| 직접 만든 플레이북이 있으면 화면에서 엶 | 오류 표시가 없음. 있으면 적힌 이유대로 고친다(형식 검사가 엄격해졌다) |

## 5. 설치·백업 스크립트

| 할 일 | 나와야 하는 결과 |
|---|---|
| 새 VM에서 `sudo bash install-linux-agent.sh <SOC 주소>` | 비밀번호를 묻고(화면에 안 보임), 등록됨. 끝난 뒤 `sudo ls /var/ossec/etc/authd.pass`는 파일 없음 |
| 같은 명령에 비밀번호를 인자로 붙임 | 거절 |
| `sudo soc-ctl backup` → 사건 하나 수정 → `sudo soc-ctl restore <백업>` | 수정 전으로 돌아감. 모두 로그아웃됨. 계정과 비밀번호도 백업한 때의 것 |
| `/tmp`와 홈 폴더에서 `sudo soc-ctl status`, `sudo soc-ctl passwd <시험 계정>` | 전처럼 됨 |
| `deploy/wazuh/setup-api.sh`, `apply-lab-config.sh`(시험용 Manager) | 전처럼 끝남 |

## 6. AI (쓰는 경우)

| 할 일 | 나와야 하는 결과 |
|---|---|
| 실제 Provider로 사건 한 건 분석 | 결과와 근거 번호가 나옴 |
| 자동 분석을 켜고 `ai.monitoring_per_hour: 1`로 둔 뒤 사건 두 건 | 두 번째 사건의 타임라인에 "AI 자동 분석을 건너뜀" |
