HackNyang SOC 개발 로드맵 (STEP 01 ~ 13)
작성: 2026-12-14 · 기준: 지시서 v1.3 16절 단계표 + FAC Aegis·LAC 로드맵 + STEP 04 보고의 남은 항목

SOC는 다른 HackNyang 제품의 로그와 경보를 모으는 허브입니다. 그래서 FAC와 달리 AI를 붙이기 전에 **제품군 연동(STEP 08)**이 먼저입니다.

진행 현황
STEP	단계	상태
01	Core Product Development	✅ 완료
02	Development Environment	✅ 완료 (화면 동작 검증 + 12-14 보완: 의존성 버전·해시 고정, docs/DEVELOPMENT.md. CI는 없음)
03	Enterprise UI/UX Redesign	✅ 완료 (2026-12-14: 로그인 재설계, 화면 감사, 브랜드 통일, 개요 화면 재배치, 커밋 56a9fb1. STEP 03 이름으로 먼저 한 수집 확장도 완료)
04	Deep Functional Audit & Remediation	✅ 완료 (기능 56/67 VERIFIED, 결함 4건 수정, 커밋 ef5092f)
05	Security Assurance & Trust Center	✅ 완료 (당시 176항목: PASS 153, 수정함 15, FAIL 0, 미확인 8, 커밋 9c2b2dc·d963c40. v1.1.0 재실행: PASS 152, 수정함 17, FAIL 0, 미확인 7)
06	Stable Baseline Release	✅ 완료 (2026-12-15, docs/STEP06_REPORT.md. 게시할 기준선은 v1.1.0이고 v1.0.0은 게시하지 않음)
07	GitHub 공개 & README 꾸미기	✅ 완료 (2026-12-14, 06보다 먼저 수행)
08	HackNyang 제품군 연동	진행 중 (v1.5.0에서 FAC·LAC·KSC 수동·자동 파일 반입과 사건 비교 구현, 실제 장비 미검증)
09	Detection Engineering	v1.5.0에서 탐지·재생 및 편집기 구현, v1.5.1에서 진짜 SSH 경보 순서로 두 규칙 수리 · 실장비 확인 대기
10	AI Agent Boarding (+10-A AI 보안 회귀)	예정
11	Soak & Scale (운영 내구성)	예정
12	Red Team / Blue Team 통합 실증	예정
13	Final Security & Regression → AI-Integrated Release (v2.0)	예정
단계 밖에서 한 일: 안정화·경량화·디자인 개선(2026-12-22~23, 기능 확장 없음, `SOC-RESULT.md`). 완료 단계 수는 7/13 그대로다. 11단계의 항목(8시간 연속, 보존 실삭제, 노드 5~10대)을 대신하지 않는다. 2026-12-24에 그 세 항목은 격리된 시험 환경에서 확인했다(노드는 한 VM 안의 네트워크 이름공간). 부하 한계 재측정, 재부팅 뒤 복원, 백업·복원이 남아 11단계는 예정으로 둔다.
2026-12-24 전체 보안 점검(두 번째): 로그인과 권한, 로그가 화면·명령으로 실행되는 길, 대응 조치, 비밀값 저장을 다시 보고 고쳤다. 기록은 docs/SECURITY_LESSONS.md, 직접 확인할 것은 docs/TO_VERIFY.md. 2026-12-25에 격리된 시험 환경의 실제 Wazuh에서 확인하고 v1.2.0으로 냈다. 설치본에서 전 항목을 다시 돌린 것이 아니므로 13단계의 보안 재실행을 대신하지 않는다. 완료 단계 수는 7/13 그대로다.
2026-12-25 디자인 네 개와 남은 약점: 공통 디자인 체계를 HSF 1.3.0으로 바꿔 클래식, Ember, 아레나, 한 화면을 고를 수 있게 했다(03의 이어서). 앞 점검에서 미룬 것 가운데 viewer의 느린 검색과 필터로 맞히기, 자기 승인, 느린 연결, 연동 주소, 서명 키, 명령줄 비밀값을 고쳤다. 같은 모양을 다시 찾아 AI Provider의 주소와 연결 테스트의 시간도 고쳤다. 기록은 docs/DEVELOPMENT_LOG.md와 docs/SECURITY_LESSONS.md 21~28번. 실제 Wazuh를 깐 우분투의 설치본과 Chromium, Firefox에서 확인하고 v1.3.0으로 냈다. 실습망에서만 되는 확인은 docs/TO_VERIFY.md에 NOT RUN으로 남아 있다. 완료 단계 수는 7/13 그대로다.
2026-12-25 발행 문: 세 줄 기록, 시험, 보안 점검이 빠진 버전 태그를 막는 `memory/`를 넣었다(HackNyang Dev Kit v0.1.0). 제품 코드는 그대로이고 다음 판에 함께 나간다. 기록은 docs/DEVELOPMENT_LOG.md.
2026-12-26 마스코트(v1.3.1): Sentinel 그림을 핵냥 홈페이지의 고양이로 바꿨다. 기능과 단계는 그대로다.
2026-12-27 정확성과 정직함(v1.4.0): 새 기능 없이, 정답을 먼저 적은 이야기 3,000개로 채점하고 장애를 겹쳐 깨 보며 고쳤다. 지키는 규칙은 docs/RULES.md, 숫자와 채점표는 docs/PERFORMANCE_v1.4.0.md. 완료 단계 수는 7/13 그대로다. 11단계의 "백업·복원"은 설치본에서 확인했고, 4 GiB 부하 한계와 재부팅 뒤 복원은 남아 있다.

진행 순서: 05 → 03(UI/UX) → 07(먼저 수행) → 02 보완 → 06 → 08 → 09 → 10 → 11 → 12 → 13 (상태 갱신 2026-12-27)

STEP별 범위
01 · Core Product Development ✅
Wazuh Manager 탐지 엔진, SQLite + FTS5 저장·검색, 한 줄 문장 해석, 사건·위험 점수, SOAR(승인·자동 해제), AI 분석, RAM 4 GiB 검증.

02 · Development Environment ⚠️
수행한 것: 기존 기능이 화면에서 실제로 동작하는지 검증, 화면 원칙(키보드, 1366×768, 자동 갱신)
보완할 것: 개발·검증 도구 정리(테스트 실행, 캡처·측정 스크립트, 개발 서버 절차) — 06 전에 필요한 것만
03 · Enterprise UI/UX Redesign ✅
SOC 사용성·디자인 집중 개선, 화면 감사(경로 × 한/영 × Light/Dark × 화면 폭)
재설계 뒤 화면 회귀 207건 재실행
디자인 네 개(HSF 1.3.0): 클래식(기본), Ember, 아레나, 한 화면 ✅ (2026-12-25, v1.3.0. Chromium과 Firefox에서 확인, Safari는 확인 전)
참고: STEP 03 이름으로 수행한 수집 확장 작업(Windows 에이전트, Syslog·JSON, 새 설치, 3노드 측정)은 완료
04 · Deep Functional Audit & Remediation ✅
당시 66행 중 55행 VERIFIED(지금은 67행 중 56행), 결함 4건 수정, 실검증 57건 + 화면 회귀 207건 + 자동 테스트 55건 통과
남은 11행: 외부 Connector, FAC Aegis 연동, AI Provider(Anthropic·OpenAI 호환), Scenario 02 실제 센서 / 한 줄 문장·위험 점수 일부 / PLANNED 4개
05 · Security Assurance & Trust Center ✅
공통 검사: 경로 약 70개 역할별 호출, 세션·CSRF·로그인 제한·헤더·입력 검증·SSRF·비밀값·의존성 (FAC처럼 SAST/SCA/비밀/DAST/악성코드/네트워크/행위/무결성/입력/접근 10개 분야)
SOC 특화: 승인·요청 분리, 마스킹·원본 열람 감사, AI 프롬프트 인젝션이 대응을 일으키지 못하는지, SOAR 보호 대상·승인 뒤 파라미터 고정
Trust Center: 기존 /trust 화면에 결과·증거 추가
산출물: docs/STEP05_REPORT.md
06 · Stable Baseline Release (v1.1.0) ✅
설치본, SHA-256 무결성, 업그레이드·롤백, README, GitHub Release, AI 연동 이전으로 돌아올 수 있는 기준 태그.

07 · GitHub 공개 & README 꾸미기 ✅
FAC·LAC 형식: 공식 마스코트·브랜드, 화면 갤러리(실제 화면), 무엇이 다른가, 아키텍처, 검증 기록, Security & Trust, 개발 여정, 로드맵, 빠른 시작, NOTICE(Wazuh GPLv2 등 서드파티 라이선스, 상표 고지).

08 · HackNyang 제품군 연동

v1.5.0은 [파일 계약](CONNECTOR_CONTRACT.md)에 따라 전용 폴더 또는 수동 업로드로 읽는다. 추가 기록 중 완결 행을 반입한다. 처리 비용과 대기에 따라 묶음 크기와 순회 간격을 조절하고, 설치본별 대기 증가·처리량 부족·정체·복구와 발생·반입 순서를 확인한다. 외부 API 수집과 제품군 대응은 구현하지 않았다.
파일 미리보기와 선택 반입, 수집 현황, 조사자가 직접 기록한 사건 연관 가능성까지 구현했다. 상세 형식과 남은 범위는 CONNECTOR_CONTRACT.md 2.5절에 있다. 아래는 전체 목표다.
FAC Aegis: Suricata EVE·nftables 차단 로그 수집, SOC → FAC 차단 요청 SOAR Action
LAC: 감사 이력 수집
KSC Scout 등 나머지 제품 Connector 구현 (지시서의 6개 보안 솔루션 Connector 계약 → 실구현)
04의 "대상 없음" 미검증 항목 해소
09 · Detection Engineering

v1.5.0에서 단일 출처와 분산 시도를 분리하고 로그인 이동 경로의 소유권과 원본 일치를 확인한다. 같은 IP·계정만으로 제품 간 사건을 연결하지 않는다. 재생의 정답 및 반례는 [검증 기록](../VERIFICATION.md)에 남긴다. 정상 업무의 오탐과 일정한 간격의 저빈도 시도를 구분하려면 운영 일정과 자산별 기준선을 추가 검증해야 한다.

v1.5.0에 Wazuh 경보용 Sigma 부분 변환, 탐지 실험실과 규칙 버전 전환, 오프라인 지표·취약점 자료, 드래그·키보드 편집과 미리보기를 구현했다.
다음 단계는 실습 장비의 자산 보고서 대조, 자동 피드 갱신 계약과 장기 판정 이력 관리다. 독자 스캔은 하지 않는다.
한 줄 문장 커버리지 확대, 위험 점수(자산 중요도·취약점 가점) 실증
Linux 에이전트 설치 스크립트의 비밀번호 인자·authd.pass 문제 수정 ✅ (2026-12-24, 실제 VM 확인은 docs/TO_VERIFY.md 5번)
증거 보강이 계정 이름만으로 다른 노드의 로그를 묶던 것 수정, 노드 사이 이동 탐지 ✅ (2026-12-24, 실제 Wazuh에서 확인 2026-12-25)
늦거나 순서가 바뀐 경보, 천천히 하는 공격(하루 25번 이상), 주소를 바꾸는 공격, 공격 하나가 사건 둘로 쪼개지던 것 ✅ (2026-12-27, v1.4.0)
하루 3~24회 실패 중 단일 자산·출처에서 여러 미등록 계정을 불규칙하게 시도한 경우 조사 후보로 제시한다. 단일 계정과 정기 작업을 가를 근거는 여전히 부족하다.
노드 사이 이동 탐지 넓히기. 노드마다 있는 주소(컨테이너 게이트웨이 등)로 묶지 않기 ✅ (2026-12-27, 사설 주소는 같은 노드에서만 묶음)
방화벽이 꺼진 Windows에서 차단 오판 방지 경고 문구를 실제 로그로 확인
10 · AI Agent Boarding
실제 Anthropic·OpenAI 호환 Provider 연결
Claude Code·Codex 에이전트가 SOC API를 도구로 사용: 조회 자유, 대응은 승인 후, 모든 행동 감사 기록
10-A AI 보안 회귀: 로그 속 프롬프트 인젝션, 권한 상승, 마스킹 우회 (2026-12-24에 제목의 자리, 비용 상한, 마스킹은 고침. 실제 Provider로는 확인 전)
11 · Soak & Scale
viewer의 흔한 단어 검색을 빠르게 ✅ (2026-12-25. 가릴 것이 있는 줄만 다시 확인. 만들어 낸 로그 10만 건에서 5.4초 → 1.1초, 100만 건에서 7일 검색 1초 안. 실제 로그가 많이 쌓인 설치본에서는 다시 재야 함)
같은 검색을 한 번에 모으고 가린 사본의 색인으로 찾기 ✅ (2026-12-27, v1.4.0. 숫자는 docs/PERFORMANCE_v1.4.0.md)
8시간 연속 실행, 7일 보존 실삭제, 노드 5~10대·부하 한계 재측정(4 GiB), 재부팅 후 복원, 백업·복원(설치본에서 확인 ✅ 2026-12-27).
남은 병목: 로그가 몰릴 때 고유 번호 색인의 쓰기, 경보 7일 화면의 묶기(둘 다 시도한 것은 DECISIONS 35번 끝)

12 · Red Team / Blue Team 통합 실증
KSC Scout 공격 → FAC 차단 → SOC 탐지·사건화·AI 분석 → LAC 복구. 제품군 전체가 한 시나리오로 동작함을 증명.

13 · Final Security & Regression → AI-Integrated Release (v2.0)
전체 보안 검사·회귀 재실행, Private GitHub 백업, AI 통합 릴리스.
