# PROJECT_STATUS — HackNyang SOC Sentinel (2026-12-15까지의 이름: SOC Nexus) STEP 01

**세션 재시작 시 `NEXT.md`(지금 할 일)와 이 파일을 먼저 읽는다.** 명세: `docs/HackNyang_SOC_Core_Product_Build_Spec_v1.3.md`

## 로드맵 (2026-12-14 사용자 작성, `docs/ROADMAP.md`가 원본)
STEP 01~13. **진행 순서: 05 → 03(UI/UX) → 02 보완 → 06 → 07 → 08 → 09 → 10 → 11 → 12 → 13.**

| STEP | 단계 | 상태 |
|---|---|---|
| 01 | Core Product Development | 완료 |
| 02 | Development Environment | 완료 (화면 동작 검증 + 12-14 보완: 의존성 33개 버전·해시 고정, `docs/DEVELOPMENT.md`) |
| 03 | Enterprise UI/UX Redesign | 완료 (12-14: 로그인 재설계, 화면 감사, 재설계 B, 개요 화면 재배치. 커밋 `56a9fb1`) |
| 04 | Deep Functional Audit & Remediation | 완료 (당시 55/66, 지금 56/67 VERIFIED, 커밋 ef5092f) |
| 05 | Security Assurance & Trust Center | 완료 (당시 176항목: PASS 153, 수정함 15, FAIL 0, 미확인 8. v1.1.0 재실행: PASS 152, 수정함 17, FAIL 0, 미확인 7. 결함 7건 수정) |
| 06 | Stable Baseline Release (v1.1.0) | 완료 (12-15). v1.0.0은 `docs/STEP06_REPORT.md`, 태그와 묶음은 로컬에만 두고 **게시하지 않음**(사용자 결정). 게시할 기준선은 v1.1.0: 12-15에 태그를 push하고 GitHub Release로 게시했다 |
| 07 | GitHub 공개 & README | 완료 (12-14, 06보다 먼저 수행) |
| 08 | 제품군 연동 | 설치본별 수동·자동 파일 반입 구현. 실제 장비와 외부 API 미검증 |
| 09 | Detection Engineering | v1.5.0 Lab Edition. 합성 3,000개 이야기에서 혼합·분할·필수 경보 누락 0, 독립 500개에서 미탐 1. [판정 근거](VERIFICATION.md). 경보 규칙 재생·전환, 피드와 자산 가점, 저빈도 후보, 편집기 구현. 별도 장비·학생 검증 대기 |
| 10 | AI Agent Boarding (+10-A AI 보안 회귀) | 예정 — 실제 Anthropic·OpenAI 호환 Provider |
| 11 | Soak & Scale | 예정(일부 확인) — 8시간 연속, 보존 실삭제, 한 VM 안의 에이전트 10대는 12-24에 격리 환경에서 확인. 남음: 4 GiB 부하 한계 재측정, 재부팅 뒤 복원, 백업·복원, 설치본 |
| 12 | Red Team / Blue Team 통합 실증 | 예정 |
| 13 | Final Security & Regression → v2.0 | 예정 |

## v1.5.1 · 2027-01-03

수리판. 새 기능은 없다. 진짜 sshd와 공식 Wazuh 4.14.11의 규칙으로 얻은 경보 순서를 시험 자료로 넣고, 그 순서에서 한 번도 울리지 않던 두 규칙을 고쳤다. 나머지는 [CHANGELOG](CHANGELOG.md), 확인한 것과 못 한 것은 [VERIFICATION](VERIFICATION.md)에 있다.

## v1.5.0 · 2027-01-01

실제 Wazuh Manager에 합성 로그를 넣어 규칙·필드와 DB 반입, 사건 재생을 확인했다. 기존 929개를 포함해 965개 시험을 통과했다. 격리 Ubuntu에서 백업·복원과 롤백 뒤 재업데이트를 확인했다. 설치 중 서비스 계정 및 SQLite 임시 파일 범위를 보강했다.

2,000 EPS 시험의 WAL 관측 최대는 수정판 두 번 모두 16 MiB였다. 기존 100만 건 최초 반입보다 6.4~8.7% 느려진 점을 다음 과제로 둔다. [실측 조건과 한계](VERIFICATION.md)를 참조한다. STEP 10 미착수.

## 놓치지 않고, 잘못 울리지 않고, 모르면 모른다고 (2026-12-27, v1.4.0)

사용자 지시: 새 기능 없이, 로그가 몰리고 끊기고 섞여도 공격을 놓치지 않고 정상을 공격이라 하지 않고 확인하지 못한 것을 "이상 없음"이라 하지 않게 한다. 바꾼 것이 전보다 낫다는 증거가 있을 때만 넣는다.

- 규칙 `docs/RULES.md`, 숫자와 채점표 `docs/PERFORMANCE_v1.4.0.md`, 약점 `docs/SECURITY_LESSONS.md` 29~40번, 결정 `docs/DECISIONS.md` 35번, 과정 `docs/DEVELOPMENT_LOG.md`, 검사 `VERIFICATION.md` 맨 위.
- 로드맵 진행도는 7/13 그대로다.

## 마스코트 교체 (2026-12-26, v1.3.1)

Sentinel 그림을 핵냥 홈페이지의 고양이로 바꿨다. 기능 변화 없음. 설치본에서는 확인하지 않았고 보안 검사도 다시 돌리지 않았다(`VERIFICATION.md` 맨 위).

## 디자인 네 개와 남은 약점 (2026-12-25, 완료. v1.3.0 릴리스, PR 2)

사용자 지시: LAC, DAC와 같은 방식으로 HSF 1.3.0의 디자인 네 개를 입히되 지금과 가장 가까운 디자인으로 열리고 기능과 쓰던 설정이 깨지지 않게 한다. 이어서 앞 점검에서 미룬 약점을 다시 보고 간단한 것부터 재현하고 고친다. 같은 날 이어진 지시: 정식 발행한다. 실습망에서만 되는 확인은 3월에 한다.

- 과정 `docs/DEVELOPMENT_LOG.md`, 약점 `docs/SECURITY_LESSONS.md` 21~28번, 결정 `docs/DECISIONS.md` 32~33번, 검사 `VERIFICATION.md` 맨 위, 바뀌는 동작 `CHANGELOG.md` 맨 위.
- 실제 Wazuh Manager를 깐 우분투 22.04에서 v1.2.0 설치본을 v1.3.0으로 올려 확인했다(GitHub Actions). 실습망의 SOC VM에는 아직 올리지 않았다. 남은 것은 `docs/TO_VERIFY.md`의 NOT RUN.
- 로드맵 진행도는 7/13 그대로다.

## 증거 보강 결함과 두 번째 보안 점검 (2026-12-24~25, v1.2.0)

사용자 지시: 기본 플레이북의 증거 보강이 계정 이름만으로 다른 노드의 로그를 묶는 결함부터 고치고(노드와 시간까지 맞는 것만, 여러 노드에 걸친 진짜 공격은 놓치지 않게), 이어서 전체 보안 점검. 학생이 읽을 기록과 로드맵을 함께 넣고 PR 하나로 올린다. 12-25에는 그 PR을 격리된 시험 환경의 실제 Wazuh로 확인하고, 찾은 것을 고친 뒤 v1.2.0으로 낸다.

- 기록 `docs/SECURITY_LESSONS.md`, 결정 `docs/DECISIONS.md` 31번, 검사 `VERIFICATION.md` 맨 위, 직접 확인할 것과 그 결과 `docs/TO_VERIFY.md`, 바뀌는 동작 `CHANGELOG.md`.
- 12-24에는 만들어 낸 로그와 가짜 Wazuh 응답으로만 시험했다. 12-25에 실제 Wazuh Manager와 에이전트 6대로 확인했고, 거기서 같은 로그가 증거에 두 번 붙던 것과 붙인 이유가 화면에서 잘리던 것을 찾아 고쳤다.
- 설치본(`/opt`, systemd), 새 에이전트 설치 스크립트, 실제 AI Provider는 확인하지 않았다.
- 로드맵 진행도는 7/13 그대로다.

## 개요 화면 집계와 내구 확인 (2026-12-23~24, v1.1.2)

사용자 지시: 데이터 소스 요약을 시간별 집계로 바꾸고(이득보다 쓰기 비용이 크면 넣지 않음), 8시간 연속 수집, 보존 삭제, 노드 5~10대를 확인한 뒤 모두 통과하면 v1.1.2 릴리스. 설치본 업데이트와 실제 AI Provider는 건너뜀.

- 집계는 넣었다(`docs/DECISIONS.md` 30번). 확인 결과와 하지 않은 것은 `VERIFICATION.md`의 v1.1.2 절, 증거 `evidence/improve-1223/`.
- 로드맵 진행도는 7/13 그대로다.

## 안정화·경량화·정확성 개선 (2026-12-22~23, 완료. v1.1.1 릴리스)

사용자 지시 두 건: v1.1.0을 새 기능 없이 전반 개선, 이어서 장시간 수집·복구·성능·탐지·SOAR·교육·Trust Center 검증과 릴리스 후보(1.1.1-rc1) 준비. 12-23에 사용자 지시로 `improvement/hkc-20261222`를 main에 병합하고 v1.1.1 태그와 GitHub Release를 냈다. 1.1.1-rc1과 다른 것은 판 번호와 문서뿐이다.

- 결과와 수치 `SOC-RESULT.md`, 검사 기록 `VERIFICATION.md`, 결정 `docs/DECISIONS.md` 29번, 이어서 할 일 `NEXT.md`, 증거 `evidence/improve-1222/`.
- 확인은 이 VM의 격리된 시험 환경(실제 Wazuh Manager 4.14.11과 Linux 에이전트 1대)에서 했다. **설치본(`/opt`), systemd, Windows 에이전트, 실제 AI Provider는 다시 확인하지 않았다.**
- 로드맵 진행도는 7/13 그대로다. STEP 11의 일부(연속 수집 79분, 100만 건 성능)를 미리 확인했을 뿐 완료 조건(8시간, 7일 보존 실삭제, 노드 5~10대)은 채우지 않았다.

## v1.1.0 릴리스 준비 (2026-12-15, 완료. 같은 날 GitHub Release로 게시)

사용자 지시: 보안 점검 176항목 전체 재실행, gitleaks, README 개편과 시스템 요구 사항 표(실측·추정 구분, 디스크 실측), 화면 개편 뒤 메모리·화면 로딩 측정, v1.1.0 태그·묶음·SHA256SUMS. v1.0.0 Release는 게시하지 않는다. 결정은 `docs/DECISIONS.md` 28번, 증거는 `evidence/release-1.1.0/`.

- **보안 점검(설치본 v1.1.0, 커밋 `0ba90ab`)**: `step05.js` 112, `host_checks.py` 41, `static_checks.py` 23 = 176행 전부 통과. `docs/SECURITY_CHECKS.md` 집계는 PASS 152, 수정함 17, FAIL 0, 미확인 7. pip-audit 33개 패키지 취약점 0, bandit HIGH 0·MEDIUM 21(B608 20, B704 1).
- **재점검이 찾아 고친 것 1건**: bandit B108. `scripts/security/image_checks.py`의 자체 시험이 root로 `/tmp/hnsoc-imgcheck-<pid>.png`에 썼다. `tempfile`로 바꿨다(검증 도구, 제품 코드 아님).
- **gitleaks**: 전체 이력 유출 0(8.30.1).
- **화면**: 동작 회귀 207/207, 화면 감사 41 × 8 지적 0(설치본 `7d72e7c`, 제품 코드는 `0ba90ab`와 같음). 자동 테스트 84.
- **측정**(`evidence/release-1.1.0/measurements.txt`, `disk.txt`): 디스크는 Wazuh 1.23 GiB, 제품 74 MiB, 이벤트 1건에 1.42 KiB(54만 건에 760 MiB). 화면 로딩은 같은 데이터에서 v1.0.0 0.23초 → v1.1.0 0.39초(10개 화면 중앙값), 첫 방문 66 → 2,178 KiB. 13분 화면 작업 중 가용 메모리 최저 1,436 MiB, OOM 0.
- **README**: 분홍 마스코트 머리(`assets/brand/soc-sentinel-mascot.png`, 카드 그림에서 자른 것), v1.1.0 배지, STEP 진행 막대(7/13), 시스템 요구 사항 표, 갤러리 10장 재촬영.
- **하지 않은 것·모르는 것**: 4 GiB 미만과 8 GiB 사양, 깨끗한 서버의 OS 크기, swap 없는 구성은 재지 않았다(README에 추정으로 표시). 제품이 없는 새 VM에 v1.1.0을 설치해 보지 않았다(새 설치는 12-14의 0.1.0 때 확인). Firefox·Safari 미확인. `/explorer` 첫 응답이 가끔 2.7초까지 느려지는 원인은 여전히 모른다. 카드 그림의 한글 표기는 "센티널", 문서와 화면은 사용자 지시대로 "센티넬"이다.

## UI 2차 — Sentinel 화면 (2026-12-15, 완료. 브랜치 `ui/sentinel-hads`)

사용자 지시: 이름을 HackNyang SOC **Sentinel**(센티넬)로, 공통 디자인 체계는 LAC v1.1.0의 `packages/hacknyang-design-system`(HADS 1.0.0, 원본 수정 금지), 브랜드 색은 분홍, 마스코트는 `assets/brand/soc-sentinel-card.png`의 고양이와 모니터, Pretendard 내장. 결정은 `docs/DECISIONS.md` 27번, 전후 그림은 `docs/UI_BEFORE_AFTER.md` 8절.

- **만든 것**: `web/static/hn/`(패키지 원본 + 글꼴), `web/static/brand/sentinel.css`(분홍), `web/static/app.css` 전면 재작성(`--hn-*` 토큰만 사용), `web/static/icons.svg`(53종), HADS 셸로 바꾼 `base.html`, 개요·사건 상세·실행 상세·AI 분석·검증 상태·로그인 화면 재구성. 코드 버전 1.1.0(v1.0.0 태그와 묶음은 그대로).
- **바꾸지 않은 이름**: 서비스 `hnsoc-*`, 경로 `/opt|/etc|/var/lib/hacknyang-soc`, `HNSOC_*`, `soc-ctl`, 쿠키, `deploy/wazuh/hacknyang_rules.xml`.
- **설치본**: `sudo soc-ctl update`로 v1.1.0 배포. `soc-ctl verify` OK, 설치 점검 14 PASS.
- **확인(설치본 v1.1.0, 코드 커밋 `286345a`)**: 자동 테스트 84, 화면 동작 207/207, 화면 감사 41개 화면 × 8개 조합 지적 0, 새 그림 115장 OCR 검사(비밀값·토큰·이메일 0. '공인 IP' 2건은 문서용 주소 198.51.100.156을 OCR이 틀리게 읽은 것). 증거: `evidence/ui-redesign/sentinel/`.
- **회귀·감사가 찾아 고친 것 3건**(화면 개편 전부터 있던 결함, 오늘 데이터에서 드러남): 탐지 규칙 화면이 Wazuh API의 일부 응답(error 2)에서 비던 것(`WazuhError.partial`), 설명 없는 내부 경보의 `rule 11 · None`과 빈 제목, 로그 탐색·실시간 화면 원문 줄의 `data-raw`.
- **하지 않은 것**(보안 점검 전체 재실행과 gitleaks는 위 "v1.1.0 릴리스 준비"에서 함): 1920보다 넓거나 800보다 좁은 화면의 눈 확인, 실제 브라우저(Firefox·Safari) 확인, 8시간 연속 실행.
- **남은 의문**: 화면 감사를 다섯 번 돌리는 동안 `/explorer` 첫 응답이 두 번 2.7~2.8초로 잡혔다(기준 2초). 따로 잰 다섯 번은 0.8초(서버 응답 0.35초)였고 마지막 두 번의 감사에서는 잡히지 않았다. 원인을 찾지 못했다.
- **개발용 DB**: 작업 중 테스트 묶음이 한 번 저장소의 `var/soc.db`·`var/events.db`를 대상으로 돌았다(새 테스트 파일이 `soc.webcore`를 먼저 불러온 실수, 고침). 12-15 사용자 지시로 두 DB를 지우고 새로 만들었다(관리자 1명, 사건 0건, 샘플 로그 2,200건).

## STEP 06 — Stable Baseline Release (v1.0.0) — 완료 2026-12-15 (게시하지 않음, 기준선은 v1.1.0)

상세는 `docs/STEP06_REPORT.md`, 증거는 `evidence/step06/`.

- **만든 것**: 버전 1.0.0, 무결성 목록(`/etc/hacknyang-soc/MANIFEST.sha256`, root 600)과 `sudo soc-ctl verify`, `soc-ctl update`의 직전 코드 보관(`/opt/hacknyang-soc.prev`)·비우고 배치, `sudo soc-ctl rollback`, 릴리스 묶음 절차(`docs/DEVELOPMENT.md` 7절, `evidence/` 제외).
- **실증**: 실제 0.1.0 커밋(`b12d278`)을 설치한 뒤 1.0.0으로 update → verify OK(166개) → 설치 점검 14 PASS. rollback과 재업그레이드, 고친 파일·낯선 파일 감지, 잘못된 소스 거부 4종(`evidence/step06/upgrade-rollback.txt`).
- **릴리스 전 점검(설치본 v1.0.0)**: 자동 테스트 80, 화면 동작 207/207, 화면 감사 결함 0, 보안 점검 176항목 전부 재실행(PASS 153, 수정함 16, FAIL 0, 미확인 7), gitleaks 유출 0, 그림 검사 지적 0.
- **재점검에서 나온 것**: 무결성 목록 파일 권한 644 → 600(호스트 검사 실패 1건, 고침). 주입 점검의 오탐 1건은 점검 스크립트를 고침(검증 상태 화면의 표가 점검 이름 "Traceback…"을 보여 줌).
- **12-14에 중단한 보안 점검이 남긴 것**: 12-15에 확인, 시험 사건·워치리스트 0건이라 정리할 것이 없었다(시험 계정은 중단 직후 삭제됨).
- **확인하지 못한 것**: 깨끗한 새 VM에 1.0.0을 처음 설치하는 것, update 중 끊기는 시간, DB까지 되돌리는 롤백. 무결성 목록은 `.venv`를 포함하지 않는다.
- **릴리스 묶음**: 태그 `v1.0.0`(= `ac055ef`, 로컬)에서 `dist/hacknyang-soc-nexus-1.0.0.tar.gz`(7.8 MB, 166개 파일, `evidence/` 제외)와 `dist/SHA256SUMS`를 만들었다(`dist/`는 git에 넣지 않는다). 그 묶음을 풀어 이 VM에 설치: verify OK, 설치 점검 14 PASS, 설치본과 태그의 파일 차이 0(`evidence/step06/release-archive.txt`). 지금 설치본이 이 묶음이다.
- **사용자 확인 대기**: `main`과 태그 `v1.0.0` push, GitHub Release 게시(`dist/`의 묶음과 SHA256SUMS 첨부). 게시 뒤 다음은 로드맵 08(제품군 연동).
- **그대로 열려 있는 것**: 사건 #3(12-11, 차단됨 상태), winuser 정리 블록(보류 지시), `tesseract-ocr` 패키지(그림 검사용으로 설치).

## STEP 07 — GitHub 공개 & README (2026-12-14, 사용자 지시로 06보다 먼저)

- **공개**: `origin` = https://github.com/hacknyang-back/SOC-SIEM-SOAR-AI-Analysis (public). push 전에 gitleaks로 전체 이력을 검사한다(`.gitleaksignore`에 오탐 2건).
- **README**: FAC Aegis·LAC 형식으로 다시 씀 — 마스코트 헤더와 배지, 무엇이 다른가, 주요 기능 표, 화면 갤러리 10장, 아키텍처(mermaid), 검증 기록 표, Security & Trust, 개발 여정, STEP 01~13 진행도, 빠른 시작, 라이선스·고지. `NOTICE` 추가(Wazuh GPLv2, 서드파티, 상표).
- **갤러리**: `scripts/capture/gallery.js`가 실제 콘솔을 찍되 화면 글자의 실습망 주소·호스트 이름·계정을 문서용 값으로 바꾼다(RFC 5737 주소, `soc-01`·`lab-01`·`lab-02`, `student`). 찍은 뒤 원래 값이 남으면 실패한다. 결과는 `docs/screenshots/readme/`.
- **오래된 문구 수정**: 자산·에이전트 화면의 Windows 카드(`NOT TESTED · Windows VM 미제공`, 없는 `-Password` 인자), 실습 랩 Scenario 03 라벨, `docs/ARCHITECTURE.md`의 "실제 Wazuh 연동 검증 전" 문장들, `docs/ENVIRONMENT.md`의 Windows VM 줄, `docs/ROADMAP.md` 상태 열.
- **evidence 공개 점검**(텍스트 125개 파일 자동 검색, 그림 239장 중 설정 화면 표본 확인): 비밀번호·토큰·개인키·세션 쿠키·비밀번호 해시·공인 IP·이메일 0건. 교체한 옛 검증 계정 비밀번호도 git 이력 889개 blob에 없다. 들어 있는 것: 사설 주소 192.168.111.0/24(7개), 호스트 이름(`dev-linux-01`·`db-02`·`db-03`·`DESKTOP-EV2DGOM`), OS 계정 이름 `guru`와 `/home/guru`(8개 파일), VMware NIC MAC 1개(UFW 차단 로그 줄), 시험 계정으로 만든 로그 발췌.
- **그림 전수 검사(12-14 저녁)**: 추적 중인 PNG 253장을 OCR로 읽어(`scripts/security/image_checks.py`, 읽은 글자 약 37만 자) 이 서버의 실제 비밀값 8개, 토큰·개인키·비밀번호 해시 모양, 비밀 낱말 뒤의 값, 공인 IP, 이메일, MAC 주소를 찾았다. 지적 0건(`evidence/step07/image-check.tsv`). 그림에 찍힌 식별 값은 실습망 주소 463회, 호스트 이름 784회, OS 계정 105회. 한계: OCR이 틀리게 읽은 글자는 대조되지 않는다(검사기 자체 시험은 라이트·다크에 심은 6종을 모두 찾음).
- **사용자 결정(12-14)**: 라이선스는 Apache-2.0(`LICENSE` 추가), 식별 값은 그대로 둔다, `assets/SOC-Nexus.png`는 삭제.

## 지시서 STEP 03 — Enterprise UI/UX Redesign (2026-12-14 시작, **진행 중**)
로드맵 범위: SOC 사용성·디자인 집중 개선, 화면 감사(경로 × 한/영 × Light/Dark × 화면 폭), 재설계 뒤 화면 회귀 207건 재실행. 이름이 같은 아래의 "STEP 03 — 수집 범위 확장"과는 다른 단계다.

- **끝낸 것**: 로그인 화면 재설계(전·후는 `docs/UI_BEFORE_AFTER.md` 6절, 증거 `evidence/ui-redesign/login/`). 입력칸 넘침·제목 줄바꿈·다크 모드 배너 테두리 결함을 고쳤다. 배포 뒤 자동 테스트 78건, 화면 동작 회귀 207건 통과(`evidence/ui-redesign/ui/`).
- **화면 감사 기준선**(`scripts/capture/run.sh check.js crawl <폴더> --shots`, 결과 `evidence/ui-redesign/audit/`. 화면 그림 82장은 이 VM에만 있고 커밋하지 않음): 41개 화면 × 8개 조합(1366·1920 × 라이트·다크 × 한·영), 링크 957개, 폼 30개. 지적 30묶음(미번역 22, 화면 8).
  - 바로 고친 것: 자체 탐지 규칙 설명 3개의 영어 번역(번역 테스트가 규칙 파일도 보게 함), MITRE 화면 툴팁 번역, 검증 상태 화면의 분야 제목을 원문 표시로 구분.
  - 재설계에서 다룰 것(남은 7건, 모두 1366 폭): 영어 화면의 `/ai`와 `/incidents?status=all&test=1` 표가 49·69px 넘쳐 가로 스크롤이 생김, `/metrics`의 작은 표 2개가 칸보다 넓음(한·영 모두).
  - 감사가 미번역으로 센 것 중 Windows 이벤트 원문(로그 내용)은 화면 문구가 아니라 그대로 둔다.
  - 눈으로 본 것(도구가 못 잡는 것): 표 안에서 한글 단어가 중간에 끊김, 경보 필터 입력칸이 좁아 안내 글자가 잘림, 왼쪽 메뉴가 30개가 넘어 768 높이에서 스크롤해야 함.
- **재설계 B(브랜드 통일) — 사용자 선택, 12-14 적용**: 상단·메뉴를 로그인과 같은 남색 면으로, 메뉴 묶음 6개 접기(관제·조사와 지금 화면의 묶음만 기본으로 열림, 상태 기억), 한글 단어 단위 줄바꿈, 1366 폭 표 여백 축소, 필터 칸 폭. 설계 `docs/superpowers/specs/2026-12-14-ui-redesign-b-design.md`, 전·후 `docs/UI_BEFORE_AFTER.md` 7절.
- **개요 화면 재배치(사용자 지시)**: 지금 처리할 일 → 열린 사건·수집 이상 → 숫자 카드 → 추이·심각도 → 규칙·자산. 데이터와 링크는 그대로, 순서 테스트 추가.
- **확인**: 자동 테스트 80건, 화면 동작 회귀 207건, 화면 감사 지적 30묶음 → 2(둘 다 로그 원문의 한글), `step05.js xss,trust` 13건 통과.
- **남은 것**: `step05.js`의 로그인 잠금 점검(5분 대기) 재실행. 눈으로 본 것 — SOC 지표가 `test`로 종료한 사건도 세어 평균 시간이 시험 사건에 끌려간다(51건 중 46건이 test), 보안 점검이 담당자 이름으로 넣은 시험 값(`<img src=x …>`)이 SOC 지표의 분석가 목록에 보인다. 둘 다 바꾸지 않았다.
- **다음 첫 작업**: 사용자가 재설계 결과를 보고 고칠 곳을 정한다. 그다음 로드맵 순서대로 STEP 02 보완(06 전에 필요한 것만) → STEP 06.
- 끝나면 화면 회귀 207건과 `step05.js xss,trust`를 다시 돌린다.

## STEP 05 — Security Assurance & Trust Center (2026-12-14, **끝. 다음은 지시서 STEP 03 UI/UX 재설계**)
범위는 로드맵의 STEP 05. 상세는 `docs/STEP05_REPORT.md`, 항목별 결과는 `docs/SECURITY_CHECKS.md`(콘솔의 검증 상태 화면이 그대로 표시), 증거는 `evidence/step05/`.

- **결과**: 176항목 중 PASS 153, 수정함 15, FAIL 0, 미확인 8(보고 당시 FAIL 1이던 ufw 꺼짐은 같은 날 켬). 자동 테스트 78건, 화면 동작 회귀 207건 통과.
- **고친 결함 7건**: F1 검증 계정 비밀번호가 sudo 로그로 유출(run.sh 수정, 비밀번호 교체, 마스킹 이름 추가) · F2 차단 대상 검사 우회(`0`·`all`·`::ffff:…`) · F3 요청 본문 크기 제한 없음 · F4 저장 뒤 바깥 주소로 이동 · F5 숫자 자리의 잘못된 값에 500 · F6 systemd 격리(7.1/6.6 → 1.4/1.1) · F7 감사 기록 변경 금지 트리거.
- **남은 것**: 옛 검증 계정 비밀번호의 사본이 로그·이벤트 DB·백업에 남아 있다(값은 무효, 화면에서는 가려짐). 미확인 8건은 보고서 4절. 결정은 `docs/DECISIONS.md` 26번.
- **이 VM에 남긴 것**: systemd 유닛의 격리 지시어, soc.db의 감사 트리거 3개. 검증 계정 비밀번호가 바뀌었다(`/etc/hacknyang-soc/verify-account.pass`).
- **점검 다시 돌리기**: 보고서 7절. `scripts/capture/run.sh`는 더 이상 sudo의 환경으로 비밀번호를 넘기지 않는다(넘기면 로그에 남는다).
- **다음 첫 작업**: 지시서 STEP 03(Enterprise UI/UX Redesign). 끝나면 화면 회귀 207건과 `step05.js xss,trust`를 다시 돌린다. 그다음 STEP 02 보완(06 전에 필요한 것만: 의존성 버전 고정 포함) → STEP 06.
- **12-14 추가**: (1) 경보 센터의 Lv12 "System user successfully logged to the system" 109건은 보안 점검(`host_checks.py`가 `sudo -u nobody cat`으로 비밀 파일 9개를 읽어 보는 확인, 12회 실행)이 만든 것이다. sudo 기록 109줄(호출자 root, 명령 `/usr/bin/cat`, 실행 시각)이 경보와 일치한다. 묶인 사건 5개는 이미 `test`로 종료돼 있었고 경보 109건을 종료로 바꿨다. `step05.js`의 정리가 이제 이 경보도 닫는다. (2) 점검을 일부 단계만 돌리면 `s5-*` 계정이 다시 생겨 활성 상태로 남던 것을 고쳤다: 콘솔에 비활성 계정 삭제를 추가했고(설정 → 사용자, 감사 기록 `user.delete`) 점검은 어떤 단계를 돌리든 끝에 계정을 지운다. (3) 관리자 비밀번호를 잃었을 때의 복구 명령 `sudo soc-ctl passwd <아이디>`를 추가했다(값은 화면·인자·환경에 남지 않음).
- **12-14 사용자 결정 반영**: ufw 켬(22·8443·1514·1515는 실습망, 514는 db2만. 증거 `evidence/step05/ufw.txt`), 시험 사건 #26~#29 `test`로 종료, 시험 계정 `s5-*` 3개 삭제(감사 기록에 `user.delete`), SOC VM의 `~/.ssh/hnsoc_step03` 키와 known_hosts 항목 삭제, Syslog 514 유지, db-03은 사용자가 VM째 삭제, winuser 정리 블록은 보류. 사건 #3(12-11, contained)은 열린 채로 있다.

## STEP 04 — Deep Functional Audit & Remediation (2026-12-14, **끝. 다음 지시 대기**)
지시서 16절의 단계표 기준(기능 인벤토리 기반 실검증·수정). 지시서에는 한 줄뿐이라 범위를 이렇게 잡았다: `docs/FEATURE_INVENTORY.md`에서 VERIFIED가 아닌 23행을 실제 엔진·실제 로그로 확인하고, 나온 결함을 고치고, 회귀를 본다. STEP 03의 제약(8시간 실행 안 함, push 안 함, 비밀값 출력 금지)은 그대로 지켰다. 상세: `docs/STEP04_REPORT.md`, 증거: `evidence/step04/`.

- **결과**: VERIFIED가 아닌 기능 23행 → 11행(전체 66행 중 55행 VERIFIED). 실검증 57건 통과(`scripts/capture/step04.js`), 화면 동작 회귀 207건 통과(수정 전·후), 자동 테스트 55건.
- **고친 결함 4건**: sudo 작업 폴더(`PWD=/…`) 과잉 마스킹, `su` 실패의 대상 계정 누락(상관분석에 안 묶임), 닫은 사건이 옛 경보로 곧바로 다시 열림, 엔터티 화면의 "인과 아님" 안내가 접힌 영역에만 있음. 앞의 둘은 커밋 뒤 보안 점검 지적(예외가 비밀값의 통로, su가 아닌 로그에도 적용)을 받아 한 번 더 좁혔다. 결정은 `docs/DECISIONS.md` 25번.
- **남은 11행**(이유는 보고서 4절): Connector(대상 없음), 한 줄 문장(PARTIAL), 위험 점수(자산·취약점 가점), Scenario 02(실제 센서), Aegis, Anthropic API·OpenAI 호환 Provider, 드래그 편집기·Sigma·취약점 탐지·위협 인텔(PLANNED).
- 사용자 결정이 필요한 것(STEP 03에서 넘어옴): winuser 정리 블록 실행 여부, db-03(지금 꺼져 있음)과 SSH 키 `~/.ssh/hnsoc_step03`, 열린 시험 사건 #26~#29, Manager의 Syslog 수신(514, db2 주소만). **(12-14 정리: STEP 05 절의 '사용자 결정 반영' 참조. 남은 것은 winuser 정리 블록뿐)**
- 남긴 것: 보존 확인용 시험 행 2개(하루 안에 자동 삭제), `test`로 종료한 사건 #32~#42, AI 분석 기록 7건.

## STEP 03 — 수집 범위 확장과 새 설치 검증 (2026-12-11 시작, **12-14 네 항목 실증과 Sysmon 부담 측정 끝. 남은 것: 사용자의 winuser 정리 블록**)
사용자 지시: 8시간 연속 실행 안 함, 서브에이전트는 꼭 필요할 때만, push 안 함, 토큰·비밀번호 값 출력 금지, 측정은 5분 단위. 상세·증거·붙여 넣기 블록은 `docs/STEP03_REPORT.md`, `evidence/step03/`.

| 항목 | 상태 (12-14) | 증거 |
|---|---|---|
| 1 Windows(Scenario 03) | **VERIFIED**: winuser = DESKTOP-EV2DGOM, agent 002. 4625·4720·4732 등 문장, 사건 #26~#28·#30, 승인 → Windows 방화벽(netsh) 실제 차단 → 180초 자동 해제 → 종결. Sysmon 부담 측정 끝(메모리 11.4 MB, 분당 3.7건, 기본은 미설치) | `ops-win/`(85건 중 84 통과), `screens/` |
| 2 Syslog·JSON(Scenario 02) | **VERIFIED(수신 경로)**: db2 29줄 + db-03 7줄 Syslog, EVE JSON 3줄. 파싱·탐지(5710·5712·100200·100201·86601)·검색·사건 #29. 실제 센서·방화벽 장비는 없음(샘플 내용) | `collected-20261214.txt`, `screens/` |
| 3 새 설치 | **VERIFIED**: db-03(192.168.111.40)에서 README 1~3단계 그대로, 막힌 곳 없음, 약 5분. Golden Image 복제본(git·python3·curl 있음) | `fresh-install/db-03-install.txt` |
| 4 3노드 실측 | **VERIFIED(평상시)**: 가용 메모리 최저 1,823 MiB, OOM 0, Wazuh CPU 코어 하나의 6.3%. 3노드 부하 한계는 미측정 | `measure-N2-*`, `measure-N3-*` |

- **다음 첫 작업**: STEP 03은 끝났다. 사용자가 winuser 정리 블록(보고서 부록 E)을 실행하고, db-03·SSH 키·시험 사건 #26~#29를 어떻게 할지 정한다. Sysmon은 선택 사양으로 확정(보고서 6절, 기본 미설치, SOC 수집은 미확인).
- **12-14에 고친 제품 결함**: (1) Windows 증거의 출발지·사용자·본문이 증거 상세·사건 엔터티·위험 점수·AI 입력에서 비어 있던 것 → 반입 매핑을 `normalize.fields()` 하나로 모음. (2) Syslog 장비가 Manager 이름으로 보이던 것 → 보낸 주소를 자산 이름으로(헤더의 호스트 이름은 신뢰하지 않음, 커밋 뒤 보안 점검 지적 반영). (3) 12-11 커밋의 보안 점검 지적 3건(차단 검증, authd.pass 권한, MSI 폴더).
- **확인하지 못한 것**: Windows 방화벽이 꺼진 경우의 netsh 동작과 경고 문구(`soar.py`의 `shortcut:`), 영어 Windows의 그룹 추가·제거 문장, 실제 자정의 로그 회전(12-14에는 VM 재개 시점의 회전만 확인, `verify-counts-20261214.txt`), 최소 설치 이미지.
- 수정 전에 들어온 db2의 Syslog 29줄은 저장된 자산 이름이 `dev-linux-01` 그대로다(사건 #29 제목 포함). 다시 쓰지 않았다.
- **열려 있거나 남아 있는 것**: Manager 514/udp·tcp(db2 주소만 허용. 끄기: `sudo HNSOC_SYSLOG_FROM= bash deploy/wazuh/apply-lab-config.sh`), db-02의 `/var/log/hnsoc-s02/eve.json` 감시 설정(SOC VM `agent.conf`), winuser의 445 허용 규칙·감사 정책 변경(정리 블록과 `auditpol /restore`), db-03에 설치된 Manager·SOC(켜져 있음, 관리자 비밀번호 초기값), SSH 키 `~/.ssh/hnsoc_step03`, db-03의 `/etc/sudoers.d/90-hnsoc-step03`, 열린 시험 사건 #26~#29, `scripts/capture/.venv`(smbprotocol, 커밋 안 함). **(12-14 정리: STEP 05 절의 '사용자 결정 반영' 참조. 남은 것은 winuser 정리 블록뿐)**
- 화면에서 끝까지 실행하는 점검: `scripts/capture/run.sh actions.js ops <폴더> [win]`, 읽기 전용 화면 확인: `scripts/capture/run.sh step03.js <폴더>`.
- 실수 기록: 12-11 10분 측정을 대기에 걸린 테스트 때문에 버림, 테스트 1건 실패 코드를 2분간 배포, 12-14 회전 기록에 "VM이 꺼져 있었다"고 잘못 적었다가 정정.

## STEP 02 — 실제 사용 제품 완성도 (2026-12-11 오후 시작)
사용자 지시: 새 기능보다 기존 기능이 화면에서 진짜 동작하는지가 우선. 8시간 연속 실행 안 함, push 안 함, 토큰·비밀번호 값 출력 금지.

| 단계 | 상태 | 비고 |
|---|---|---|
| S2-1 화면 전수 점검 도구와 기준선 | 완료 | `scripts/capture/check.js crawl`: 41개 화면 × 8 프로필(1366·1920, 라이트·다크, 한·영), 링크 529개, 폼 31종. 기준선 `evidence/step02/before/`(지적 498줄, 대부분 영어 화면의 한글) |
| S2-2 버튼·폼별 동작 점검(DB·감사 기록)과 db2 실동작 | 완료 | `actions.js ui`: 동작 100개·확인 207건 통과. `actions.js ops`: db2 실제 공격 → 사건 #23 → AI 분석 → 승인 → 차단(승인 뒤 6초)·자동 해제 → 억제 규칙 효과 → 종료·보고서, 확인 85건 통과 |
| S2-3 지적 수정과 재점검(목표 0) | 완료 | 화면 전수 점검 498건 → 0건(41개 화면 × 8 조합). 고친 목록은 `docs/STEP02_REPORT.md` 4절 |
| S2-4 관제 요원용 다듬기(단축키·정렬·필터·이동 흐름) | 완료 | 키보드 단축키, 표 정렬·찾기, 진행 중 화면 자동 갱신, 탐색·실시간 행의 문장, 개요 첫 화면, 메뉴의 "준비 중" 표시 (DECISIONS 24) |
| S2-5 전후 캡처·보고 | 완료 | `docs/STEP02_REPORT.md`, `evidence/step02/{before,after}` |

- 기준선에서 찾아 바로 고친 것: 흔한 단어 검색(`sshd`)이 7초 걸리던 것 → 0.13초(검색 API), 탐색 화면 7.7초 → 0.7초. 일치 11.8만 건의 대부분이 부하 시험 표식이라 기본 조건(test=0)에서 빠지는 경우였다. 흔한 단어는 scan 형태만 쓰고 probe 형태는 없앴다.
- **STEP 02 끝(12-11 저녁). 다음 지시 대기.** 결과와 미확인 항목은 `docs/STEP02_REPORT.md`.
- 다시 돌리는 법: `scripts/capture/run.sh actions.js ui <폴더>`(약 5분), `scripts/capture/run.sh actions.js ops <폴더>`(약 10분, db2에 실제 SSH 실패를 보내고 192.168.111.156을 잠시 붙였다 뗀다 — db-02 에이전트가 Active여야 함).
- 점검이 남긴 기록(삭제 기능 없음): 비활성 계정 `s2-check`, 종료된 "S2점검" 시험 사건들, 중지된 억제 규칙 2개, 실제 공격으로 만든 사건 #20·#23(정탐 종료). 사건 #3은 STEP 01의 01B 증거로 "차단됨" 상태 그대로.
- 백업 정리 끝(12-11, 사용자 확인): 쌓인 16개를 지우고 `…-145954`, `…-170030` 2개를 남겼다. `soc-ctl update`의 배포 직전 백업은 이제 `…-deploy.tar.gz`로 만들고 최근 5개만 남긴다(`HNSOC_DEPLOY_BACKUPS`로 변경). 직접 만든 백업은 자동으로 지우지 않는다.
- 점검 실행: `scripts/capture/run.sh check.js crawl <출력 폴더> [--shots]` (약 12분). 비밀번호와 인증서 고정값은 `run.sh`가 root로 읽어 환경변수로만 넘긴다.
- 12-11 15:05 점검 스크립트의 오류 출력에 검증 계정의 세션 쿠키가 한 번 찍혔다 → 그 계정의 세션을 모두 지웠고(33개), 오류는 첫 줄만 찍게 고쳤다.

## 현재 위치 (2026-12-11 오전 갱신)
- **12-11 14:46 갱신: 사용자가 AI 토큰을 새 값으로 교체. 옛 토큰 줄 삭제·새 줄에 키 이름 부여 뒤 AI 연결 테스트 통과(`evidence/M06`). 임시물 정리는 목록만 보고했고 사용자 확인 뒤에 지운다(아직 지우지 않음).**
- **12-11 14:12 갱신: D4 복귀 확인 끝(db-02 Active, 개요 2/2·수집 이상 없음, `evidence/M04`). Wazuh API 계정 hnsoc-ro·hnsoc-ar 비밀번호 교체 끝(새 값 로그인 성공, 옛 값 거부, 콘솔 연결 테스트 성공, `evidence/M01/05`). UI 전후 캡처는 `evidence/ui/before`(9)·`after`(20)에 커밋돼 있다. `docs/FINAL_REPORT_STEP01.md` 작성 끝. 남은 것: 임시물 정리(사용자 지시 대기), 미검증 목록은 최종 보고서 9절.**
- **주의: 12-11 14:10 비밀번호 교체 검증 스크립트의 버그로 AI 토큰 값이 작업 세션 출력에 한 번 찍혔다(저장소·커밋에는 없음, 증거 파일에서 삭제 확인). 사용자에게 토큰 재발급을 권고했다.** 14:08에 사용자가 secrets.env를 편집한 뒤 토큰 줄에 키 이름이 다시 없어 `CLAUDE_CODE_OAUTH_TOKEN=`을 붙였다.
- **12-11 오후: D3 자정 회전, S2 지연 원인, db2(db-02, agent 001) 연결, Scenario 01B, 1시간 연속 측정(S2~S4), 성능 수정 2건과 재측정, D7 실요청 확인까지 끝. 남은 것: D4 에이전트 중지 실험(사용자가 db2에서 에이전트 정지), AI 실분석(토큰), 최종 보고서.**
- **현재 마일스톤: M9(4 GiB 측정) 진행 중 중단.** M1·M2는 실증 끝, M4는 01A까지 실증, M9는 S1·S2·백업/복구·재설치까지.
- 실제 Wazuh Manager 4.14.11-1이 이 VM에 설치·고정(hold)되어 있고, 제품은 `/opt/hacknyang-soc`에 서비스(`hnsoc-ingest`, `hnsoc-web`)로 설치되어 https://192.168.111.155:8443 에서 **지금도 동작 중**이다(부팅 시 자동 시작). 멈추려면 `sudo soc-ctl stop`.
- **sudo는 설정 완료 상태**(`/etc/sudoers.d/90-hnsoc-dev`, NOPASSWD). 개발이 끝나면 `sudo rm /etc/sudoers.d/90-hnsoc-dev`.
- **Linux 에이전트 db2(192.168.111.30)는 12-11 10:50에 연결됨**: 이름 `db-02`, agent ID 001, Ubuntu 22.04, 에이전트 4.14.11. 사용자가 직접 설치했다.
- 개발 서버(127.0.0.1:8443)는 내렸다. 백그라운드 작업 없음.

## 오늘 실물에서 확인한 것 (VERIFIED, 증거 있음)
| 항목 | 결과 | 증거 |
|---|---|---|
| D1 Manager 단독·API 보안·RBAC | 기본 비밀번호 거부, 조회 계정은 대응 불가, 대응 계정의 Manager(000) 요청 거부, API는 127.0.0.1만 | `evidence/M01` |
| D2 반입·원본 대조 | logger 한 줄 → 이벤트·경보 1.1초, 원본 줄 수 = DB 건수 | `evidence/M02/01,02` |
| D3 중 kill -9 | 50 EPS 부하 3,000건 중 반입기 kill -9 두 번 → 유실 0·중복 0 | `evidence/M02/03` |
| D5 중 Scenario 01A | 실제 sshd 실패 8회 → 5710×7·5712 → 사건 → 플레이북 → 분석가 종료 → 보고서 | `evidence/scenario01` |
| D5 중 Scenario 01B (12-11) | db-02에 실제 SSH 실패 → 사건 #3 → 보호 대상(155·000) 요청 거부 → 승인 전 미실행·틀린 해시 거부 → 승인 5초 뒤 실제 차단(규칙 651) → 관리 주소 경로 유지 → 176초 뒤 자동 해제(규칙 652) → 실행 succeeded, 사건 contained | `evidence/scenario01/01B-run.txt` |
| D10 백업·복구·재설치 | `soc-ctl backup --with-events`/`restore`, 코드·venv 삭제 뒤 `install.sh`(설정·데이터 보존) | `evidence/M09` |
| D8 중 S1 유휴 15분 | MemAvailable 최저 1,935 MiB, Wazuh RSS 597 MiB, OOM 0, 기준 통과 | `evidence/M08/measure-S1-*` |
| D8 중 S2 자연 로그 15분 | MemAvailable 최저 1,866 MiB, OOM 0. **반입 지연 p95가 한 구간에서 15.7초로 기준(10초) 초과** — 원인 미확인 | `evidence/M08/measure-S2-*` |

## 미검증·미완료 (완료라고 쓰지 않는다)
- D3 자정 회전: **12-11 실증**(서비스가 12-10 17:52부터 멈춘 채 자정을 넘김 → 시작하자 gz가 된 어제 파일의 나머지와 오늘 파일을 반입, 원본=DB, 중복 0. `evidence/M02/04`). 반입기가 **켜진 채로** 자정을 넘기는 경우는 Fixture 테스트만 있다(오늘 밤 넘기면 내일 `verify_counts.py`로 확인).
- D4: **12-11 12:44 실증**(에이전트 정지 → disconnected·1/2·수집 장애, 반입기 정지 → failed/down → 재시작 ok. `evidence/M04`). **남은 것: db2 에이전트는 지금 정지 상태다 — 사용자가 `sudo systemctl start wazuh-agent` 한 뒤 active 복귀 확인.** Manager 정지 실험은 안 했다. **Scenario 02**(외부 센서)는 센서 미제공으로 미수행.
- D6 AI 실분석: **12-11 12:48 실증**(`evidence/M06`). 사용자가 넣은 토큰 줄에 키 이름이 없어(`CLAUDE_CODE_OAUTH_TOKEN=` 누락) 앞에 붙였다. Provider는 `claude_cli`, 모델은 CLI 기본값(claude-sonnet-5-5). 마스킹이 걸리는 실분석과 AI Monitoring 자동 예약은 미확인.
- D8: **12-11 실증**(65분 연속, 가용 메모리 최저 1,804 MiB, OOM 0, 300 EPS까지 유실 0, 수정 뒤 화면 p95 1초 미만. `docs/TEST_REPORT.md` 2.4절). **하지 않은 것**: 8시간 연속, 6 GiB 비교(메모리가 병목이 아니어서), 300~500 EPS 사이 한계, 에이전트 쪽 부하, 수정 뒤 100만 건 벤치. S4의 AI 요청은 Provider 미연결로 전부 400이라 AI 부하는 걸리지 않았다.
- S2의 반입 지연 15.7초: **원인 확인**(재설치 시험으로 반입기가 16초 꺼져 있던 사이의 로그를 따라잡은 첫 표본 하나, 제품 결함 아님. `evidence/M08/S2-delay-cause.txt`). 측정 스크립트가 반입기 시작 90초 뒤에 시작하도록 고쳤다. S2는 1시간 측정에서 다시 잰다.
- D7 역할 권한: **12-11 실증**(`evidence/M07/D7-rbac-live.txt`). 시험 계정 d7-viewer·d7-analyst는 비활성화해 두었다(삭제 기능 없음).
- **Scenario 03(Windows)**: 12-14 실증(STEP 03). Sysmon은 설치 부담만 쟀고 SOC 수집은 미확인.
- **화면**: 실데이터로 14개 화면만 캡처 확인. 오늘 고친 것(시각 표시, 사용자 규칙 목록, SCA 제외, 증거 중복 제외)은 자동 테스트만 통과했고 화면 재확인은 안 했다.
- 문서: README·TEST_REPORT·FEATURE_INVENTORY·DECISIONS(19·20번)는 12-11 실증 기준으로 갱신했다. **`docs/FINAL_REPORT_STEP01.md`는 아직 없다.**
- Markdown 사건 보고서에 따옴표가 `&#39;`로 나온다(표시 문제, 미수정).

## 막힌 것 (사용자 작업 대기)
1. (완료 12-11) db2 에이전트 설치. 남은 것: D4 실험 때 db2에서 에이전트 정지·재시작.
2. (완료 12-11) AI 토큰.
3. (완료 12-11) 01B. 보조 주소 192.168.111.156은 시험 뒤 제거했다.
4. (완료 12-14) Windows VM. 남은 것: 정리 블록.

## 다음 작업 순서
1. (완료) 자정 회전 뒤 원본 대조.
2. `sudo /var/ossec/bin/agent_control -l` — db2가 붙었으면 D4(에이전트 중지 실험) → 01B.
3. (완료 12-11) 1시간 측정과 재측정, README·TEST_REPORT·FEATURE_INVENTORY 갱신.
4. D4 마무리: 사용자가 db2에서 `sudo systemctl start wazuh-agent` → `agent_control -l`과 자산 화면이 active인지 확인해 `evidence/M04/D4-agent-stop.txt`에 덧붙인다.
5. (완료 12-11) D6, UI 개선 5항목("로그를 사람 말로 번역한다": 한 줄 문장, 위험 점수 구성, 권장 대응, 지금 처리할 일·수집 이상, CVE 화면, 디자인 토큰. `docs/UI_BEFORE_AFTER.md`). **최종 보고서는 사용자가 아직 쓰지 말라고 했다 — 지시를 기다린다.**
6. `docs/FINAL_REPORT_STEP01.md`(제목에 제품명과 `assets/SOC-Nexus.png`) → `soc-verify` 계정 삭제 → 임시물 정리.

## 정리해야 할 임시물 (12-11 사용자 결정 반영)
- **정리 끝(12-11)**: 시험 백업(12-11 13:10 것과 정리 뒤 새로 만든 것, 2개만 남김), 스크래치패드(비움. 캡처 도구는 `scripts/capture/`로 옮김), 사건 #2(오탐으로 종료).
- **다음 STEP 캡처에 쓰려고 남김(사용자 결정)**: 콘솔 계정 `soc-verify`(admin+responder, 비밀번호 `/etc/hacknyang-soc/verify-account.pass` root 전용), `~/.cache/ms-playwright`(헤드리스 Chromium). 다음 STEP이 끝나면 계정 비활성화 + 비밀번호 파일 삭제.
- **사용자가 마지막에 직접 지움**: `/etc/sudoers.d/90-hnsoc-dev`.
- 그대로 두는 것: `/usr/local/bin/claude`(서비스 계정의 AI 분석용 CLI 복사본, 지우면 AI 분석이 멈춘다), `/var/lib/hacknyang-soc/initial-admin-password`(`admin`으로 처음 로그인해 비밀번호를 바꾼 뒤 삭제), 비활성 계정 `d7-viewer`·`d7-analyst`(삭제 기능 없음).
- 캡처 도구는 `scripts/capture/`(`shot.js`, `web.py`)에 있다. 사용법은 `shot.js` 머리말. `node_modules`는 커밋하지 않으므로 새로 받은 저장소에서는 `npm ci`가 필요하다.
- 사건 #3은 contained 상태로 남아 있다(01B 증거). 사건 #1은 test로 종료.
- 코드를 고치면 `sudo soc-ctl update $PWD`로 배포한다(백업 → 코드 복사 → 재시작).

## 마일스톤
| M | 상태 | 비고 |
|---|---|---|
| M0 환경·저장소 | 완료 | `docs/ENVIRONMENT.md` |
| M1 Wazuh 4.14.11 Lab Edition | VERIFIED | `evidence/M01` |
| M2 수직 슬라이스 | VERIFIED (자정 회전 대조 제외) | `evidence/M02` |
| M3 SIEM Core | 실데이터로 동작 확인 / 규칙 로그 테스트 화면 등 일부 미확인 | 벤치는 합성 데이터(`evidence/M08/bench-*`) |
| M4 사건·상관분석 | 01A·01B VERIFIED | `evidence/scenario01` |
| M5 SOAR | VERIFIED: 증거 보강·차단·자동 해제(01B) | `evidence/scenario01` |
| M6 AI | 미검증 | 토큰 필요 |
| M7 Windows·일반 소스 | VERIFIED (Sysmon 제외, 실제 센서 없음) | `evidence/step03`, `docs/STEP03_REPORT.md` |
| M8 P1 화면·교육·i18n | 구현 / 실데이터 화면 일부 확인 | |
| M9 설치 검증·4GiB 측정·보고 | 측정·재설치·백업/복구 VERIFIED / 최종 보고서 남음 | `evidence/M08`, `evidence/M09`, `docs/TEST_REPORT.md` |

## 개발 메모
- 개발 서버(지금은 내려져 있음): `HNSOC_CONFIG=$PWD/var/dev.yaml .venv/bin/python -m soc.web` (https://127.0.0.1:8443, 개발 계정은 var/ DB에만 존재). 실제 서비스와 포트가 같으니 주소로 구분한다.
- `pkill -f soc.web`은 자기 셸까지 죽인다 → `pkill -f "python -m [s]oc\.w[e]b"`를 별도 호출로.
- 화면 캡처: `scripts/capture/shot.js`(playwright-core + chromium-headless-shell `~/.cache/ms-playwright`). 제품 의존성 아님, 설치 경로(`/opt`)에는 `node_modules`를 복사하지 않는다.
- 커밋 메시지 끝: `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`
- 자동 테스트: `.venv/bin/python -m pytest tests -q` → 47건 통과(2026-12-11).
