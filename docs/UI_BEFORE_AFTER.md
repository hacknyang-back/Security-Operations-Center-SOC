# 화면 개선 전후 — "로그를 사람 말로 번역한다" (2026-12-11)

설치된 콘솔(https://192.168.111.155:8443)을 헤드리스 Chromium 1366×768로 캡처했다. 화면의 값은 모두 그 시점의 실제 데이터다
(Wazuh Manager 4.14.11, 에이전트 2대 중 db-02는 D4 실험으로 정지 상태). 가로 넘침 0, 콘솔 오류 0.

다른 제품의 화면 시안을 참고했고 배치와 표현 방식만 가져왔다. 그 제품의 이름, ClickHouse, Aegis 의존 메뉴, 예시 수치는 쓰지 않았다. 시안 파일은 우리 제품의 것이 아니어서 2026-12-27에 저장소에서 지웠다.

## 1. 개요 — "지금 처리할 일"과 "수집 이상"

| 전 | 후 |
|---|---|
| ![](../evidence/ui/before/dashboard.png) | ![](../evidence/ui/after/dashboard.png) |

- 수집 이상: 끊긴 에이전트(마지막 연결 시각), 로그가 0건인 연결된 에이전트, 계속 들어오다 최근 1시간 끊긴 소스, 반입 지연(p95 10초 초과), 반입기·Manager 정지.
- 지금 처리할 일: 승인을 기다리는 대응, 담당자 없는 사건, 조사 중인 치명 사건. 숫자를 누르면 같은 조건의 목록으로 간다.
- 다크: `evidence/ui/after/dashboard_dark.png`

## 2. 경보 — 규칙 번호 대신 무슨 일인지 한 줄

| 전 (묶음 보기) | 후 |
|---|---|
| ![](../evidence/ui/before/alerts_status_all_range_24h.png) | ![](../evidence/ui/after/alerts_status_all_range_24h.png) |

| 전 (상세) | 후 — 원본은 "원본 로그 보기" 뒤에 |
|---|---|
| ![](../evidence/ui/before/alerts_status_all_range_24h_view_list_act.png) | ![](../evidence/ui/after/alerts_status_all_range_24h_view_list_act.png) |

- 문장은 `soc/humanize.py`의 규칙별 틀로 만든다(AI 없음). 틀이 없는 규칙은 Wazuh 규칙 설명 원문을 그대로 보여 준다.
- 규칙 번호와 원문 설명은 둘째 줄에 고정폭으로 남겼다.

## 3. 사건 — 위험 점수 구성과 권장 대응

| 전 (목록) | 후 |
|---|---|
| ![](../evidence/ui/before/incidents_status_all_test_1.png) | ![](../evidence/ui/after/incidents_status_all_test_1.png) |

| 전 (상세) | 후 (개요 탭) |
|---|---|
| ![](../evidence/ui/before/incidents_3.png) | ![](../evidence/ui/after/incidents_3.png) |

- 위험 점수는 룰 심각도·공격 단계·위협 정보·자산 중요도·취약점 다섯 요소의 가점으로 나눠 보여 준다. 합은 저장된 점수와 같다. 0점인 요소는 "해당 사실 없음"을 적는다.
- 권장 대응은 사건 유형별 번호 목록이다. 플레이북 단추를 누르면 대응 탭이 플레이북·대상이 채워진 채로 열린다(실행은 요청 → 승인 그대로): `evidence/ui/after/incidents_3_tab_response_playbook_pb_block_ip_agent_id_001_src_ip_192_168_111_156.png`
- 다크: `evidence/ui/after/incidents_3_dark.png`

## 4. CVE — 우리 경보·자산에서 나온 것만

![](../evidence/ui/after/cve.png)

- 새 화면이라 "전"이 없다. 실데이터의 CVE 4건은 모두 보안 설정 점검(SCA) 항목이 인용한 것이다.
- CVSS·KEV·EPSS는 외부 피드가 없어 표시하지 않는다(화면에 그렇게 적었다).

## 5. 디자인 토큰

`web/static/app.css` 맨 위에 색(중립 + 강조색 청록 하나 + 위험도 5단계), 간격, 모서리, 글자 크기를 CSS 변수로 정의했고 모든 화면이 이 값만 쓴다.
손대지 않은 화면도 같은 토큰을 따른다: `evidence/ui/after/health.png`, `agents.png`, `sources.png`, `playbooks.png`, `explorer.png`.

## 6. 로그인 — 지시서 STEP 03(UI/UX 재설계)의 첫 화면 (2026-12-14)

| 전 | 후 |
|---|---|
| ![](../evidence/ui-redesign/login/before-light.png) | ![](../evidence/ui-redesign/login/after-light.png) |
| ![](../evidence/ui-redesign/login/before-dark.png) | ![](../evidence/ui-redesign/login/after-dark.png) |

- **고친 결함**: 입력칸이 카드 밖으로 나갔다(한글 글꼴에서는 `size=20`인 입력칸의 기본 폭이 칸보다 넓다 → `width:100%`). 제목이 "넥서/스"로 끊겼다. 다크 모드에서 배너 그림이 흰 테두리로 떠 보였다.
- **바꾼 것**: 왼쪽은 브랜드 면(배너 그림의 남색 `#040E1D`과 청록 `#48EFF9`), 오른쪽은 콘솔과 같은 토큰의 로그인 칸. 배너 그림에 들어 있던 네 가지 설명은 글자로 옮겼다(번역되고, 화면 낭독기가 읽고, 확대해도 깨지지 않는다). 오른쪽 위의 육각 선 그림은 마크의 "넥서스" 문양을 SVG로 다시 그린 것이다.
- **문구는 제품이 실제로 하는 일만 적었다.** "차단 같은 대응은 사람이 승인해야 실행됩니다", "근거를 붙여 사건을 설명합니다".
- 860px보다 좁으면 브랜드 면이 위쪽 띠로 줄어든다(`after-mobile.png`). 영어는 `after-en.png`.
- `web/static/brand/banner.png`는 더 이상 화면에 쓰지 않는다(파일은 남겨 두었다가 v1.3.1에서 지움).
- 확인: `node scripts/capture/login_check.js https://<콘솔>` — 1366·390·1920 폭에서 가로 넘침 0, 칸 밖으로 나간 요소 0, 마크 그림 표시, 아이디 칸에 초점.

## 7. 콘솔 — 브랜드 통일(재설계 B)과 개요 화면 재배치 (2026-12-14)

설계는 `docs/superpowers/specs/2026-12-14-ui-redesign-b-design.md`.

| 전 | 후 |
|---|---|
| ![](../evidence/ui-redesign/console/before-dashboard.png) | ![](../evidence/ui-redesign/console/after-dashboard.png) |
| ![](../evidence/ui-redesign/console/before-alerts.png) | ![](../evidence/ui-redesign/console/after-alerts.png) |
| ![](../evidence/ui-redesign/console/before-incidents_3.png) | ![](../evidence/ui-redesign/console/after-incidents_3.png) |

- **상단과 메뉴를 로그인과 같은 남색 면으로.** 토큰 `--night…`과 `--signal`을 더했고 라이트·다크에서 같은 값이다(`after-dashboard_dark.png`). 본문의 강조색과 위험도 색은 그대로다.
- **메뉴 묶음 6개를 접는다.** 처음에는 관제·조사와 지금 화면이 든 묶음만 열려 있어 1366×768에서 스크롤 없이 다 보인다(전에는 32개 항목이 한 줄로 이어져 스크롤해야 했다). 여닫은 상태는 브라우저가 기억한다.
- **한글은 단어 단위로 줄바꿈한다.** 전에는 "반복 시도했/습니다"처럼 단어 중간에서 끊겼다. 공백 없는 긴 값은 칸 안에서 끊어 표가 옆 칸을 덮지 않는다(SOC 지표 화면).
- **1366 폭에서 표 칸 여백을 줄였다.** 영어 화면의 AI 분석 센터·사건 목록이 화면을 넘지 않는다.
- **경보·로그 탐색 필터 칸**을 안내 글자(`level ≥`, `agent.id`, `rule.id`)가 다 보이는 폭으로 넓혔다.
- **개요 화면은 분석가가 보는 순서로**: ① 지금 처리할 일(가로 세 칸, 할 일이 있는 칸만 강조) ② 열린 사건과 수집 이상 ③ 숫자 카드 ④ 추이와 심각도 분포 ⑤ 많이 발생한 규칙·자산. 전에는 숫자 카드가 맨 위였다. 데이터와 링크는 그대로다.
- 화면 감사(41개 화면 × 8개 조합): 지적 30묶음 → 2. 남은 둘은 로그 원문에 든 한글을 '미번역'으로 센 것이라 화면 문제가 아니다(`evidence/ui-redesign/audit-after/`). 화면 동작 회귀 207건 통과.

## 8. Sentinel — 공통 디자인 체계(HADS)와 분홍 브랜드 (2026-12-15)

제품 이름이 HackNyang SOC **Sentinel**로 바뀌었고, 전체 화면을 LAC와 같은 디자인 체계(HackNyang Admin Design System 1.0.0) 위에 올렸다.
결정의 근거는 `docs/DECISIONS.md` 27번, 고치는 방법은 `docs/DEVELOPMENT.md` 8절. 전·후 모두 설치된 콘솔을 1366×768로 찍었고(전: v1.0.0, 후: v1.1.0) 값은 그 시점의 실제 데이터다.
같은 이름의 그림 25쌍 × 라이트·다크가 `evidence/ui-redesign/sentinel/before/`와 `after/`에 있다(다크는 `_dark`).

### 라이트

| 화면 | 전 (v1.0.0) | 후 (v1.1.0) |
|---|---|---|
| 개요 | ![](../evidence/ui-redesign/sentinel/before/dashboard.png) | ![](../evidence/ui-redesign/sentinel/after/dashboard.png) |
| 경보 센터(목록) | ![](../evidence/ui-redesign/sentinel/before/alerts_view_list_status_all_range_7d.png) | ![](../evidence/ui-redesign/sentinel/after/alerts_view_list_status_all_range_7d.png) |
| 사건 상세 | ![](../evidence/ui-redesign/sentinel/before/incidents_3.png) | ![](../evidence/ui-redesign/sentinel/after/incidents_3.png) |
| 사건 상세 — 대응(승인 요청) | ![](../evidence/ui-redesign/sentinel/before/incidents_3_tab_response.png) | ![](../evidence/ui-redesign/sentinel/after/incidents_3_tab_response.png) |
| 대응 실행 상세 | ![](../evidence/ui-redesign/sentinel/before/runs_116.png) | ![](../evidence/ui-redesign/sentinel/after/runs_116.png) |
| AI 분석 센터 | ![](../evidence/ui-redesign/sentinel/before/ai.png) | ![](../evidence/ui-redesign/sentinel/after/ai.png) |
| 사건 상세 — AI 분석 | ![](../evidence/ui-redesign/sentinel/before/incidents_73_tab_ai.png) | ![](../evidence/ui-redesign/sentinel/after/incidents_73_tab_ai.png) |
| 검증 상태 | ![](../evidence/ui-redesign/sentinel/before/trust.png) | ![](../evidence/ui-redesign/sentinel/after/trust.png) |
| 로그인 | ![](../evidence/ui-redesign/sentinel/before/login.png) | ![](../evidence/ui-redesign/sentinel/after/login.png) |

### 다크

| 화면 | 전 (v1.0.0) | 후 (v1.1.0) |
|---|---|---|
| 개요 | ![](../evidence/ui-redesign/sentinel/before/dashboard_dark.png) | ![](../evidence/ui-redesign/sentinel/after/dashboard_dark.png) |
| 경보 센터(목록) | ![](../evidence/ui-redesign/sentinel/before/alerts_view_list_status_all_range_7d_dark.png) | ![](../evidence/ui-redesign/sentinel/after/alerts_view_list_status_all_range_7d_dark.png) |
| 사건 상세 | ![](../evidence/ui-redesign/sentinel/before/incidents_3_dark.png) | ![](../evidence/ui-redesign/sentinel/after/incidents_3_dark.png) |
| 사건 상세 — 대응(승인 요청) | ![](../evidence/ui-redesign/sentinel/before/incidents_3_tab_response_dark.png) | ![](../evidence/ui-redesign/sentinel/after/incidents_3_tab_response_dark.png) |
| 대응 실행 상세 | ![](../evidence/ui-redesign/sentinel/before/runs_116_dark.png) | ![](../evidence/ui-redesign/sentinel/after/runs_116_dark.png) |
| AI 분석 센터 | ![](../evidence/ui-redesign/sentinel/before/ai_dark.png) | ![](../evidence/ui-redesign/sentinel/after/ai_dark.png) |
| 사건 상세 — AI 분석 | ![](../evidence/ui-redesign/sentinel/before/incidents_73_tab_ai_dark.png) | ![](../evidence/ui-redesign/sentinel/after/incidents_73_tab_ai_dark.png) |
| 검증 상태 | ![](../evidence/ui-redesign/sentinel/before/trust_dark.png) | ![](../evidence/ui-redesign/sentinel/after/trust_dark.png) |
| 로그인 | ![](../evidence/ui-redesign/sentinel/before/login_dark.png) | ![](../evidence/ui-redesign/sentinel/after/login_dark.png) |

- **틀**: 남색 상단·메뉴 → HADS 셸(밝은 사이드바, 상단 띠, 아래 상태 줄). 수집·반입·AI 상태는 상태 줄로 내려갔고, 계정과 로그아웃은 사이드바 아래에 있다. 메뉴 32개에 선 아이콘이 붙었다.
- **브랜드**: 청록 → 분홍. 워드마크의 "SOC", 지금 화면의 메뉴 아이콘, 링크, 포커스 링에만 쓴다. 버튼의 주 색은 잉크(검정)이고 상태·위험도에는 분홍을 쓰지 않는다. 마스코트는 고양이와 모니터.
- **위험도 표식**: 테두리 알약 → 막대 수(1~4) + 색 + 글자. 색각 이상에서 주황과 노랑이 구분되지 않아 막대 수를 더했다.
- **개요**: "지금 처리할 일"이 마스코트가 있는 카드로, 숫자 타일에 연결 비율 고리와 경보 추이 선이 들어갔다. 차트에 눈금과 축 숫자가 생겼고 경보 막대는 주황(위험도 '높음'과 같은 색)에서 보라로 바뀌었다.
- **사건 상세**: 제목 아래 한 줄로 이어 쓰던 값이 상태·호스트·증거·관측 구간·담당 띠가 됐다. 위험 점수는 고리 게이지와 0~100 자(40·65·90 눈금)로, 구성 요소는 표로 보인다. 엔터티는 유형 아이콘이 붙은 목록이다. AI 분석 패널은 점선 테두리다(의견).
- **대응 실행 상세**: 대상·요청자·승인자·시각·내용 해시가 사실 띠로 올라갔다. 승인 대기 중이면 승인 패널이 주의색 면으로 뜬다.
- **검증 상태**: 13개 분야를 접는 묶음으로, 결과 수는 숫자 타일로.
- **글꼴**: Pretendard Variable과 JetBrains Mono를 제품에 실었다. 전에는 보는 PC의 글꼴에 따라 달라졌다.
- 확인(설치본 v1.1.0, 커밋 `286345a`): 화면 동작 회귀 207/207(`evidence/ui-redesign/sentinel/actions-207.txt`), 화면 감사 41개 화면 × 8개 조합 지적 0(`screen-audit.txt`), 자동 테스트 84건, 설치 점검 14 PASS, 심은 HTML이 실행되지 않는지와 검증 상태 화면 13건(`step05-xss-trust.txt`), 그림 검사(`image-check-2.tsv`).
- 회귀와 감사가 찾아 고친 것 3건은 화면 개편 전부터 있던 결함이다(전 그림 `before/rules.png`에 같은 오류가 보인다): 탐지 규칙 표가 비던 것, `rule 11 · None`, 원문 로그의 번역 대상 표시.

