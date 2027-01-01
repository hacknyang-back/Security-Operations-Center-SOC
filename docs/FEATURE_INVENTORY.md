# 기능 목록과 검증 상태 — HackNyang SOC Sentinel

이 문서는 화면 **검증 상태**(`/trust`)가 그대로 읽어 표시한다. 표의 세 번째 칸은 상태 라벨로 시작한다.

- **VERIFIED**: 실제 Wazuh 엔진과 실제 데이터로 확인했고 `evidence/`에 증거가 있다.
- **IMPLEMENTED**: 코드와 자동 테스트(Fixture)만 있다. 실제 엔진으로는 아직 확인하지 않았다.
- **PARTIAL** 일부만 동작 · **BLOCKED** 외부 조건 때문에 진행 불가 · **NOT TESTED** 만들었지만 실행해 보지 못함 · **PLANNED** 이번 단계 범위 밖 · **NOT CONNECTED** 연결 대상이 제공되지 않음

개발판의 새 항목은 합성 자료와 로컬 브라우저 시험만 거쳤다. 아래 실제 장비 검증의 기준일은 2026-12-27(v1.4.0)이다. VERIFIED는 STEP 01~06에서 실제 Wazuh Manager 4.14.11-1과 에이전트 2대(Linux db-02, Windows DESKTOP-EV2DGOM)로 확인한 항목이다. 12-23에는 격리된 시험 환경(같은 판의 Manager, Linux 에이전트 1대)에서 바뀐 부분을 다시 확인했다. Windows 에이전트와 systemd 설치는 이때 다시 하지 않았다(`VERIFICATION.md`). 12-24에는 같은 환경에서 8시간 연속 수집, 보존 기한 삭제, Linux 에이전트 10대를 확인했다. 12-25에는 Linux 에이전트 6대로 증거 보강, 노드 사이 이동, 차단, 로그인 제한을 다시 확인했다.
"자동 테스트"는 `tests/`(289건, Fixture·스텁), "실데이터 화면"은 설치된 콘솔을 실제 Wazuh 데이터로 연 것을 뜻한다. 화면이 열리는 것만 본 항목은 IMPLEMENTED로 둔다.

## 기반 (엔진·수집·저장)
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| Wazuh Manager 4.14.x Lab Edition 설치·설정 | P0 | VERIFIED | 4.14.11-1 단독 설치·버전 고정, Indexer·Dashboard·Filebeat 없음. `evidence/M01` |
| Wazuh API 보안(비밀번호 변경·RBAC 계정·127.0.0.1·인증서 고정) | P0 | VERIFIED | 기본 비밀번호 거부, 조회 계정은 대응 불가, 대응 계정의 Manager(000) 요청 거부. `evidence/M01/07` |
| 반입기: alerts/archives tail, 체크포인트, 재시작 복구 | P0 | VERIFIED | 원본 줄 수=DB 건수, 부하 중 kill -9 두 번 유실 0·중복 0, 정지 중 자정 회전(gz) 복구. `evidence/M02`. 12-23: 켜진 채 넘긴 자정 회전과 10분 간격 회전을 실제 Manager로 확인(`evidence/improve-1222`). 여러 날 밀린 파일, 압축 중이거나 손상된 gz의 복구는 자동 테스트만 |
| 저장: SQLite events.db / soc.db 분리, FTS5 | P0 | VERIFIED | 실데이터로 동작. 한계 수치는 합성 벤치 `evidence/M08/bench-*.json` |
| 보존 정책(이벤트 7일·경보 30일, 화면에서 변경) | P0 | VERIFIED | 켜져 있는 반입기의 10분 주기 작업이 기한 지난 행만 지움: 오래된 시각의 시험 행 4개 중 8일 전 이벤트·31일 전 경보만 삭제, 기한 안의 행과 실제 데이터는 유지, 검색 색인에서도 제거(`evidence/step04/retention-live.txt`). 화면에서 저장·잘못된 값 거부는 STEP 02. 실제 로그가 7일을 넘겨 지워지는 것은 12-17 이후에야 볼 수 있음 |
| 설치 스크립트·systemd 유닛·soc-ctl | P0 | VERIFIED | install.sh 설치·재설치(설정·데이터 보존), soc-ctl start/stop/status/update. `evidence/M01/05,08`, `evidence/M09/03`. 새 VM(db-03)에서 README대로 초기 설치: `evidence/step03/fresh-install`(개발 도구가 이미 있는 이미지) |
| 백업·복구 | P0 | VERIFIED | `soc-ctl backup --with-events` → 변경 → `restore` → 상태·건수 대조. `evidence/M09/02` |
| 4 GiB 자원 측정(S1~S4, 1시간 연속) | P0 | VERIFIED | 65분 연속, 가용 메모리 최저 1,804 MiB, OOM 0, 300 EPS까지 유실 0. 500 EPS는 Wazuh 수집 단계에서 약 0.5% 유실. `docs/TEST_REPORT.md` 2.4절. 8시간·6 GiB 비교는 안 함 |

## 관제
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 보안 개요(KPI → drill-down, 지금 처리할 일, 수집 이상) | P0 | VERIFIED | 실데이터 화면: 끊긴 에이전트(db-02)가 수집 이상에 표시됨. 47만 건에서 중앙값 0.35초(12-11 재측정, 8회). `docs/UI_BEFORE_AFTER.md` |
| 자산·에이전트(연결 상태, 마지막 수집, 인벤토리·FIM·SCA) | P0 | VERIFIED | 에이전트 정지 → disconnected 표시(D4, `evidence/M04`). 재시작 뒤 active 복귀 2/2(`docs/TEST_REPORT.md`, `evidence/step04/real`) |
| 실시간 이벤트(주기 조회·필터·일시정지·지연 표시) | P1 | VERIFIED | 실제 로그가 새로 고침 없이 3초 안에 올라오고, 일시정지 중에는 멈췄다가 다시 시작하면 이어짐, 반입 지연 표시(`evidence/step04/real`). 필터 조합은 따로 확인하지 않음 |
| SOC 지표(MTTD·MTTA·MTTR, 분석가별) | P1 | VERIFIED | 화면의 MTTD·MTTA·MTTR = 사건 23건의 행에서 따로 계산한 평균, 종료 시각 = 감사 기록의 상태 변경 시각(`evidence/step04/real`). 분석가별 표는 검산하지 않음 |
| 엔진 상태(데몬, 반입 지연·오류, RAM/swap/디스크, Indexer 의존 기능 구분) | P0 | VERIFIED | Manager를 실제로 정지(47초) → 상태 API·엔진 상태 화면·개요의 수집 이상에 표시 → 시작 뒤 정상, 에이전트 2대 복귀(`evidence/step04/real`). 반입기 정지 → failed·down → 재시작 뒤 ok는 D4 |

## 탐지·검색
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 로그 탐색(필터·FTS·집계·키셋 페이지·원본 JSON·경보/이벤트 구분) | P0 | VERIFIED | 실데이터 검색(API·화면), 경보/이벤트 구분. 100만 건 수치는 합성 벤치 |
| 데이터 소스(자산×location 상태·유입량·조용함/수집 장애) | P0 | VERIFIED | 에이전트 정지 시 "수집 장애" 표시(D4) |
| Syslog·JSON 로그 수집 경로(Wazuh 설정) | P0 | VERIFIED | 두 장비가 보낸 실제 Syslog(UDP·TCP) 36줄과 에이전트의 JSON 파일 3줄: 파싱·탐지·검색·사건 연결. `evidence/step03/collected-20261214.txt`, `screens/`. 내용은 `logger`와 샘플 줄(실제 장비 아님) |
| 탐지 규칙 조회·탐지 이력 | P0 | VERIFIED | 실데이터 화면. 최근 탐지·전체·사용자 규칙 보기 모두 STEP 02 화면 점검(`evidence/step02/after`)에서 열림 |
| 규칙 로그 테스트(wazuh-logtest, API 경유) | P1 | VERIFIED | 화면에서 실제 엔진으로 테스트 → 규칙 5710 판정 표시·감사 기록(STEP 02 화면 점검(`evidence/step02/after`)). API 호출 증거 `evidence/M01/07` |
| 사용자 규칙(100000~120000) 배포 절차 | P1 | VERIFIED | 규칙 100100 배포 → 실제 로그로 발화(`evidence/M02/01`) |
| 상관분석 6종(반복 인증 실패, 실패 뒤 성공, 고위험 단일, 한 자산 다중 신호, 천천히 이어진 인증 실패, 한 계정에 여러 주소. 뒤의 둘은 v1.4.0에 더했고 만들어 낸 경보로만 확인) | P0 | VERIFIED | 네 규칙 모두 실제 로그로 사건 생성: 반복 인증 실패(01A·01B, Windows #30), 실패 뒤 성공(su 실패 4회 뒤 sudo, #32, `evidence/step04/correlation-live.txt`), 고위험 단일(Windows 4732, #27), 한 자산 다중 신호(Windows, #28). STEP 04에서 고침: su 실패 줄의 대상 계정 누락, 닫은 사건이 창에 남은 옛 경보로 곧바로 다시 열리던 것 |
| 위험 점수(구성 요소 5종 가점의 합: 룰 심각도·공격 단계·위협 정보·자산 중요도·취약점) | P1 | PARTIAL | 실데이터 화면(사건 #3: 57+10+0+0+0=67). 워치리스트 IP 가점은 실제 로그온 실패 사건에서 확인(위협 정보 +20, 사건 #37, `evidence/step04/real`). 자산 중요도·주요 사용자·취약점 가점이 붙는 경우는 자동 테스트뿐 |
| 사람 말 한 줄 문장(경보·사건 제목, 규칙 기반 틀, AI 없음) | P0 | PARTIAL | 실데이터에 나온 Linux 규칙 23종과 Windows 규칙 8종(60122·60204·60109·60110·60111·60154·60160·657), UFW·Suricata 틀은 화면 확인(`evidence/step03/screens`). 그룹 추가·제거 구분은 한글 Windows 메시지로만 확인. 영어 화면에서는 원문 설명을 보여 줌 |
| 사건 권장 대응(번호 목록 + 플레이북 연결) | P1 | VERIFIED | 권장 플레이북 준비 → 대응 탭에 플레이북·대상 채워짐 → 요청 → 승인 → db-02 실제 차단·자동 해제까지 화면으로 실행(`evidence/step02/after/ops-run.txt`) |
| 위협 헌팅(저장된 검색, Pivot, 사건 승격) | P1 | VERIFIED | 검색 저장·열기·삭제, Pivot, 사건 승격을 화면에서 실행하고 DB·감사 기록 확인(STEP 02 화면 점검(`evidence/step02/after`)) |
| 경보 튜닝·억제(사유·승인자·만료, 억제된 경보 보존) | P0 | VERIFIED | 분석가가 만들면 승인 전에는 적용되지 않음 → 승인 → db-02의 새 5710 경보가 억제로 표시·적중 증가·신규 목록에서 빠짐 → 중지(`evidence/step02/after/ops-run.txt`). 권한 없는 승인 요청은 403 |
| MITRE ATT&CK(관측된 매핑만) | P1 | VERIFIED | 화면의 전술·기법 29쌍과 기법별 경보 수 = 경보 원문에서 따로 집계한 값, 관측되지 않은 것은 없음(`evidence/step04/real`). 12-23에 기법을 그 기법이 속한 전술 아래에만 놓도록 바꾸고 Manager의 ATT&CK DB와 다시 대조(`evidence/improve-1222`) |
| Sigma 규칙 변환 | P2 | IMPLEMENTED | Wazuh 경보 부분 규격, 증거 재생 및 판별 근거, 규칙 판본 관리 |
| 취약점 (CVE) 화면: 우리 경보에 나온 CVE와 영향 호스트 | P1 | VERIFIED | 실데이터: SCA 점검이 인용한 CVE 4건, 영향 호스트 2대. CVSS·KEV·EPSS는 피드 미연결이라 표시 안 함 |
| 취약점 탐지(패키지 ↔ CVE 대조) | P2 | PARTIAL | 기존 Wazuh 결과와 승인된 파일만 연계한다. 자체 검사와 실장비 확인은 하지 않았다 |

## 조사
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 경보 센터(상태·담당자·묶음·사건 연결, 원본은 "원본 로그 보기" 뒤) | P0 | VERIFIED | 확인·내가 담당·종료·오탐·사건 연결, 상세 서랍, 마스킹 없이 보기(감사 기록)를 화면에서 실행(STEP 02 화면 점검(`evidence/step02/after`)). 자동 테스트 |
| 사건 센터(생성·분류·담당·메모·종료 사유·재개) | P0 | VERIFIED | 01A: 담당 지정·조사 중·의견·IOC·분류 없는 종료 거부·종료. `evidence/scenario01` |
| 타임라인(관측 사실 vs 분석 의견) | P0 | VERIFIED | 01A·01B 보고서와 DB 기록 |
| 증거 스냅샷·SHA-256·내보내기 | P0 | VERIFIED | 실사건 증거의 해시 일치 표시, JSON 내보내기 건수 일치·감사 기록(STEP 02 화면 점검(`evidence/step02/after`)) |
| IOC | P1 | VERIFIED | 추가 → DB·감사 기록·화면 표시(STEP 02 화면 점검(`evidence/step02/after`)) |
| 엔터티 관계(동시 발생 ≠ 인과) | P1 | VERIFIED | 열린 사건 6건의 증거 원문에서 따로 뽑은 호스트·IP·사용자 22개가 화면과 일치, 증거에 없는 것은 그리지 않음(`evidence/step04/real`). "인과 아님" 안내가 접힌 영역에만 있어 본문에 추가(STEP 04). 유형마다 24개까지 그리고 그리지 않은 수를 적는다(12-23) |
| 워치리스트(오프라인 CSV 가져오기, 위험 점수 반영) | P1 | VERIFIED | 화면에서 추가 → 그 출발지의 실제 로그온 실패 사건에 가점 +20 → 삭제(`evidence/step04/real`). CSV 가져오기는 STEP 02 화면 점검. 자산·사용자 유형의 가점은 자동 테스트만 |
| 외부 위협 인텔리전스 피드 자동 연동 | P2 | PLANNED | 파일 갱신은 관리자가 직접 한다 |
| 오프라인 위협 지표 | P2 | IMPLEMENTED | 주소·도메인·SHA-256, 만료와 철회, 상충 처리 |
| 사건 보고서(HTML·Markdown, 마스킹) | P0 | VERIFIED | 실사건 보고서 `evidence/scenario01/01A-incident-1-report.*`. Markdown의 따옴표가 HTML 엔티티로 나오던 표시 문제는 STEP 02에서 수정(화면 점검 `scripts/capture/actions.js`가 실제 보고서로 확인) |

## AI 분석
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| AI Provider 설정·연결 테스트·사용량 | P0 | VERIFIED | 실서버에서 설정 저장·연결 테스트 성공(3.2초), 미연결 표시도 확인. `evidence/M06` |
| Provider: Claude Code CLI(구독 토큰, 도구 없음) | P0 | VERIFIED | 서비스 계정(hnsoc)+토큰으로 연결 테스트와 실분석 1건. `evidence/M06` |
| Provider: Anthropic API | P1 | NOT TESTED | API 키 미제공 |
| Provider: OpenAI 호환(외부 Ollama 등) | P2 | NOT TESTED | 허용 호스트 목록 필요 |
| 사건 분석(마스킹 → 신뢰할 수 없는 데이터 블록 → 구조화 응답 → 근거 ID 검증) | P0 | VERIFIED | 사건 #3 실분석: 구조화 응답, 근거 ID 전부 범위 안, 타임라인·감사 기록. 마스킹이 실제로 걸리는 경우와 범위 밖 근거 ID 거부는 자동 테스트만 |
| AI Monitoring(조건부 자동 분석 예약, 대응 없음) | P1 | VERIFIED | 켜 두면 새 사건을 사람 개입 없이 분석(실제 AI 요청, mode=monitoring), 감사 기록에 automation, 차단 같은 대응은 실행되지 않음(`evidence/step04/real`). 기준 level을 5로 낮춰 시험한 뒤 원래 설정(꺼짐, 10)으로 되돌림. 12-23: 넓은 화면에서 체크 상자가 보이지 않아 화면으로는 켤 수 없던 것을 고치고, 켜기 → 자동 분석 → 끄기를 다시 확인(AI는 스텁) |
| 분석 평가(채택·수정·거부, 사람 vs AI) | P1 | VERIFIED | 실제 AI 분석 결과에 채택 평가를 기록, DB·감사 기록 확인(`evidence/step02/after/ops-run.txt`) |

## 대응 (SOAR)
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 플레이북 정의(YAML)·검증·흐름 시각화 | P0 | VERIFIED | 화면에서 검증 후 저장, 형식 오류·기본 제공 id 거부(STEP 02 화면 점검(`evidence/step02/after`)). 자동 테스트 |
| 실행 상태 머신·단계 이력·취소·재시작 시 interrupted | P0 | VERIFIED | 실행·승인 대기·단계 이력·승인 거부·중지는 STEP 02·01B. 재시작: db-02에 실제 차단이 걸린 채 콘솔을 재시작 → interrupted, 화면에 "대상의 실제 상태를 다시 확인" 안내, 자동 재실행 없음, 차단은 에이전트가 180초 뒤 스스로 해제(`evidence/step04/real`) |
| 승인(responder 권한, 내용 해시 일치) | P0 | VERIFIED | 01B: 승인 전 미실행, 틀린 해시 거부(400), 맞는 해시로 승인 뒤 실행. 권한 없는 사용자 거부는 자동 테스트 |
| 보호 대상(Manager 000·관리 경로) 서버 측 차단 | P0 | VERIFIED | 01B: 관리 주소·agent 000 요청 거부와 감사 기록. Wazuh RBAC에서도 000 거부 |
| Wazuh Active Response 차단·자동 해제·독립 검증(규칙 651/652) | P0 | VERIFIED | 01B: db-02에서 실제 차단(연결 실패 확인)·관리 경로 유지·176초 뒤 자동 해제. `evidence/scenario01/01B-run.txt` |
| 드래그 편집기 | P1 | IMPLEMENTED | 조건·순서 변경, 승인 전 미리보기, YAML 저장 및 이전 판 복구 |
| 외부 Connector 등록·연결 테스트(SSRF 허용 목록) | P0 | IMPLEMENTED | 등록·허용 목록 밖 주소 거부·연결 테스트·삭제는 STEP 02 화면 점검(`evidence/step02/after`). 실제 연결 대상 없음 |
| FAC Aegis 연동(수집·정책 대응) | P1 | NOT CONNECTED | 연결 정보 미제공. 실제 API 검증 전에는 대응을 켜지 않음 |

## 학습·시스템
| 기능 | 우선 | 상태 | 근거·비고 |
|---|---|---|---|
| 보안 검사 결과(Trust Center): 검증 상태 화면의 보안 검사 구역 | P0 | VERIFIED | STEP 05 이후 v1.1.0에서 전체 재실행: 176항목(PASS 152, 수정함 17, FAIL 0, 미확인 7)을 `docs/SECURITY_CHECKS.md`에서 그대로 읽어 표시. 화면의 수와 문서의 수가 같음을 실제 콘솔에서 확인(`step05.js trust`). 어느 판에서 확인했는지와 지금 판과 다른지를 화면에 적는다(12-23). 결함 7건 수정은 `docs/STEP05_REPORT.md` |
| 로그인·세션·CSRF·역할(viewer/analyst/admin+responder) | P0 | VERIFIED | 실서버에 viewer·analyst 계정으로 요청: 금지 동작 403·거부 감사 기록, 비밀번호 변경 강제. `evidence/M07/D7-rbac-live.txt` |
| 마스킹(화면·보고서·AI 전송 기본, 원본 보기는 감사) | P0 | VERIFIED | 실제 로그 한 줄의 가짜 비밀값이 탐색 목록·상세·사건 보고서·실제 AI 전송에서 가려지고, "마스킹 없이 보기"와 증거 원본 내보내기는 감사 기록(`evidence/step04/real`). STEP 04에서 고침: sudo 로그의 작업 폴더 `PWD=/…`가 비밀값으로 가려지던 것(경로 글자만으로 된 값만 예외) |
| 감사 로그(사람·AI·자동화·시스템 구분) | P0 | VERIFIED | 01A·01B의 감사 기록(사람·automation·system 구분) |
| 학습 센터 | P1 | VERIFIED | 본문 링크 17개가 모두 열리고, 실습 랩의 전제 조건 표시(Manager·반입·에이전트·Windows)가 실제 상태와 일치(`evidence/step04/real`). 설명 문장의 정확성을 사람이 읽어 검토한 것은 아님 |
| 실습 랩 Scenario 01A | P0 | VERIFIED | `evidence/scenario01/01A-*` |
| 실습 랩 Scenario 01B | P0 | VERIFIED | `evidence/scenario01/01B-run.txt`. 화면의 진행 체크 대신 같은 HTTP 요청으로 수행 |
| 실습 랩 Scenario 02 | P1 | PARTIAL | Syslog·JSON 수신 경로는 실제 전송으로 확인(위 행). 실제 센서(Suricata·Aegis)는 미제공이라 NOT CONNECTED |
| 실습 랩 Scenario 03 (Windows 4625/4720/4732) | P0 | VERIFIED | winuser(agent 002): 문장·사건·승인·Windows 방화벽 차단·자동 해제·종결. `evidence/step03/ops-win`(85건 중 84 통과, 1건 수정 뒤 `screens/`로 재확인). Sysmon은 선택 사양(설치 부담 측정: `evidence/step03/sysmon-winuser-20261214.txt`, SOC 수집은 NOT TESTED) |
| 한국어/영어 전환 | P1 | VERIFIED | 영어 사전 약 1,180개(값이 들어가는 생성 문장은 `{}` 틀). 41개 화면 × 8 프로파일 점검에서 미번역 0(STEP 02 화면 점검(`evidence/step02/after`)). 사람·AI가 남긴 기록은 번역하지 않음 |
| 라이트/다크 테마, 디자인 토큰(CSS 변수) | P1 | VERIFIED | 41개 화면 × (1366·1920 × 라이트·다크 × 한국어·영어) 점검: 가로 넘침 0·콘솔 오류 0(STEP 02 화면 점검(`evidence/step02/after`)). 2026-12-23 선택 디자인 Ember 추가(기본은 Classic): 시험 환경에서 모든 메뉴를 라이트·다크 × 한국어·영어 × 1366·390 폭으로 열어 넘침·미번역 0, 글자 대비 4.5:1 이상(`scripts/capture/ux.js design`) |
| 키보드 단축키(`/` `j` `k` `Enter` `x` `f` `[` `]` `g`+글자 `?`), 표 정렬·"이 표에서 찾기" | P1 | VERIFIED | STEP 02에서 추가. 행 이동·열기·선택·탭·화면 이동·정렬 방향·찾기 건수를 실제 키 입력으로 확인(STEP 02 화면 점검(`evidence/step02/after/ui-results.tsv`)) |
| 진행 중 화면 자동 갱신(대응 실행 3초, 승인 대기 5초, AI 분석 3초) | P1 | VERIFIED | STEP 02에서 추가. 실제 차단의 자동 해제 뒤 새로 고침 없이 "성공"으로 바뀜(`evidence/step02/after/ops-run.txt`) |
| 메뉴의 상태 표시 | P1 | IMPLEMENTED | 외부 공급원 자동 갱신 미지원과 실제로 사용할 수 있는 파일 반입을 구별 |
