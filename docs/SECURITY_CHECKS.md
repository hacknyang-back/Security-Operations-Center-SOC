# 보안 검사 결과

STEP 05(Security Assurance)에서 설치된 콘솔과 이 VM에 실제로 해 본 점검의 결과다. 마지막 전체 실행: 2026-12-15, 시험한 판: v1.1.0(설치본, 커밋 0ba90ab).
그 뒤 2026-12-23에 v1.1.1 후보(격리된 시험 환경)에서 122행을 다시 확인했고, 그 행의 '확인한 날'에 재확인이라고 적었다. 나머지는 v1.1.0의 결과다.
결과는 셋 중 하나와 FAIL이다. **PASS** 실제로 확인해 통과 · **수정함** 결함을 찾아 고친 뒤 다시 통과 · **미확인** 확인하지 못함(통과로 세지 않음) · **FAIL** 지금도 통과하지 못함.
세부 값(건수·시간·응답 코드)은 `evidence/step05/step05-results.tsv`, 고치기 전의 결과는 `evidence/step05/first-run/`, 결함과 수정 내용은 `docs/STEP05_REPORT.md`에 있다.
이 문서는 `python3 scripts/security/report.py`가 만든다. 손으로 고치지 않는다.

## 접근 (권한·세션·로그인·CSRF)

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 소스에서 읽은 경로 수 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| 세션 검사 없는 경로는 로그인 두 개뿐 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| 비로그인 요청 74건 모두 로그인으로 돌려보냄(/api는 401) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| viewer: 권한 밖 경로는 올바른 CSRF 토큰으로도 403 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| analyst: 권한 밖 경로는 올바른 CSRF 토큰으로도 403 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| 거부된 요청마다 감사 기록(denied)이 남음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| 거부된 요청 뒤 감사·세션 외 모든 표의 내용이 그대로 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| viewer: 허용된 화면·API 38개가 200 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| analyst: 허용된 화면·API 39개가 200 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| admin: 허용된 화면·API 41개가 200 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| 이벤트 원본 보기: viewer 403, analyst 200 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| 증거 원본 보기: viewer 403, analyst 200 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| viewer가 받는 증거는 마스킹 사본(가짜 비밀값 없음, masked ≥ 1) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| responder 플래그 없는 analyst의 대응 승인은 403 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| responder 플래그 없는 analyst의 억제 규칙 승인은 403 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| 원본 보기·승인 시도 뒤에도 표의 내용이 그대로 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js authz` |
| 쿠키 속성 HttpOnly·Secure·SameSite=Strict·Path=/·12시간 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 로그인할 때마다 새 토큰(43자 이상), CSRF 토큰도 세션마다 다름 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| DB에는 토큰의 SHA-256만 저장, 수명 12시간 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 지어낸 토큰·한 글자 모자란 토큰은 거부 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 만료 시각이 지난 세션은 거부 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 로그아웃 뒤 같은 쿠키는 거부(서버에서 세션 삭제) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 비밀번호 변경: 약한 값 3종·기존과 같은 값·틀린 현재 비밀번호 거부 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 비밀번호를 바꾸면 그 계정의 다른 세션이 모두 끊기고 옛 비밀번호는 거부 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 역할을 낮추면 열린 세션에도 즉시 적용(원본 보기 200 → 403 → 복원 뒤 200) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 계정을 비활성화하면 열린 세션이 끊기고 로그인도 거부(다시 켜면 로그인) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 관리자가 자기 자신을 비활성화할 수 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js sess` |
| 있는 계정과 없는 계정의 실패 응답이 같고(상태·본문) 걸리는 시간도 비슷함 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js login` |
| 5회 실패 뒤에는 맞는 비밀번호도 거부(잠금 안내) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js login` |
| 잠긴 계정은 다른 출발지에서도 5분간 로그인 불가(계정 단위 잠금) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js login` |
| 실패가 쌓인 출발지는 다른 계정으로도 거부(주소 단위 잠금), 전달 헤더로 주소를 속여도 그대로 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js login` |
| 다른 주소의 다른 계정은 영향 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js login` |
| 잠금 중의 시도가 실제 출발지 주소와 함께 감사 기록에 남음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js login` |
| 잠금은 이미 열린 세션을 끊지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js login` |
| 아주 긴 아이디·비밀번호도 500 없이 401 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js login` |
| 마지막 실패 305초 뒤 잠금이 풀림 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js login` |
| 여러 주소에서 나눠 보내는 비밀번호 대입 | 미확인 — 주소별·계정별 잠금만 있음. 계정 잠금으로 5분간 정상 사용자도 막힘(설계상 절충) | - | - |
| 토큰 없음: 관리자 세션의 POST 28종 모두 403 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js csrf` |
| 다른 세션의 토큰: 관리자 세션의 POST 28종 모두 403 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js csrf` |
| 주소에 붙인 토큰: 관리자 세션의 POST 28종 모두 403 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js csrf` |
| JSON 본문 속 토큰(헤더 없음): 관리자 세션의 POST 28종 모두 403 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js csrf` |
| text/plain 본문: 관리자 세션의 POST 28종 모두 403 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js csrf` |
| 거부된 요청 뒤 표의 내용이 그대로(보존 기간·사용자·사건 상태) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js csrf` |
| 토큰 없는 로그아웃 요청으로 세션이 끊기지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js csrf` |
| 로그인 폼: 다른 출처(Origin)는 403, 같은 출처는 처리(틀린 비밀번호 401) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js csrf` |

## 입력 검증

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 고약한 값 1930건: 500·SQL 오류 문구·값의 원문 반사·템플릿 계산 없음 | 수정함 — F5 숫자 검증 | 2026-12-15, 재확인 2026-12-23 | `step05.js inj` |
| 10초 넘게 걸린 요청 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js inj` |
| 조건에 ' OR '1'='1 을 넣어도 전체가 나오지 않음(매개변수 바인딩) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js inj` |
| 한 번에 받는 행 수는 500으로 제한 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js inj` |
| 주입 시도 뒤 표가 그대로 있음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js inj` |
| 상위 폴더로 빠져나가는 주소 13종: 파일 내용이 나오지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js path` |
| 플레이북 YAML 9종(객체 태그·경로 id·미등록 Action·승인 없는 차단·덮어쓰기·폭탄) 모두 400 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js path` |
| 거부된 저장 뒤 데이터 폴더에 새 파일 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js path` |
| 워치리스트 CSV: 잘못된 줄은 건너뛰고 가중치는 0~50으로 자름, 500 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js path` |
| 2만 줄 CSV(약 0.6 MiB)가 10초 안에 처리되고 그동안 다른 요청이 5초 넘게 막히지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js path` |
| 규칙 시험(logtest)에 줄바꿈·JSON 조각·6만 자를 넣어도 500 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js path` |
| 비로그인 8 MiB 폼·32 MiB 파일 첨부, viewer의 32 MiB JSON 모두 읽기 전에 413 | 수정함 — F3 본문 크기 제한 | 2026-12-15, 재확인 2026-12-23 | `step05.js body` |
| 길이를 밝히지 않은(chunked) 본문은 거부 | 수정함 — F3 본문 크기 제한 | 2026-12-15, 재확인 2026-12-23 | `step05.js body` |
| 보통 크기의 요청은 그대로 처리 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js body` |
| 큰 요청 뒤에도 서비스가 재시작되지 않고 메모리가 100 MiB 넘게 늘지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js body` |
| Connector 주소 17종(루프백·링크로컬·평문·다른 스킴·@ 속임수) 모두 등록 거부 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js ssrf` |
| AI Provider(OpenAI 호환) 주소: 허용 목록 밖 5종은 저장되지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js ssrf` |
| 주소 검사와 실제 접속 사이에 DNS 응답이 바뀌는 경우 | 미확인 — 재현 환경 없음. 허용 목록이 비어 있어 지금은 접속 자체가 없음 | - | - |

## DAST (실행 중인 콘솔에 보낸 요청)

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 응답 헤더 5종이 화면·API·404·정적 파일 모두에 있음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| CSP에 'unsafe-inline'·'unsafe-eval'·와일드카드 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| 서버 종류·버전을 알리는 헤더 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| 화면과 API 응답은 저장 금지(Cache-Control: no-store) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| TLS 1.0·1.1 거부, 1.2·1.3 허용 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| 약한 암호군(NULL·RC4·3DES·익명) 협상 거부 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| 서버 인증서: 키 2048비트 이상(또는 EC 256), SHA-256 이상 서명, 만료 전 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| 평문 HTTP로는 응답하지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| Host 헤더를 바꿔도 이동 주소가 그 호스트로 가지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| 환경 설정 저장 뒤 이동 주소가 바깥 사이트로 가지 않음(Referer 변조) | 수정함 — F4 돌아갈 주소 제한 | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| 쓰지 않는 메서드(PUT·DELETE·PATCH·TRACE)는 거부(405, 본문 길이를 밝히지 않은 것은 411) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| 잘못된 주소의 오류 응답에 내부 정보(Traceback·파일 경로)가 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js tls` |
| 자동 스캐너(ZAP 등)로 한 점검 | 미확인 — 하지 않음. 직접 쓴 요청으로만 확인 | - | - |
| HTML이 든 실제 로그가 수집됨 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js xss` |
| 계정 이름 자리에 HTML이 든 SSH 실패 경보가 생김 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js xss` |
| 응답 원문 26개 화면·보고서에 이스케이프되지 않은 HTML 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js xss` |
| 브라우저로 24개 화면과 상세 창·실시간을 열어도 심은 코드가 실행되지 않고 DOM에 태그로 들어가지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js xss` |
| CSP가 막아야 했던 시도 0건(이스케이프가 먼저 막음) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js xss` |
| 사건 #84의 HTML 보고서를 CSP 없이 열어도 실행되는 코드·스크립트 태그 없음 | PASS | 2026-12-15 | `step05.js xss` |
| 사건 #83의 HTML 보고서를 CSP 없이 열어도 실행되는 코드·스크립트 태그 없음 | PASS | 2026-12-15 | `step05.js xss` |

## 비밀값

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 비밀값·키·DB 파일 10개의 소유자와 권한이 기대와 같음 | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 설정·데이터 폴더에 모든 사용자가 읽을 수 있는 파일은 공개 인증서뿐 | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 다른 사용자(nobody)로는 비밀값·키·DB를 읽지 못함 | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 수집 서비스(hnsoc-ingest)의 환경에는 비밀값이 없음(대응·AI 권한은 콘솔 서비스만) | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: 모든 프로세스의 명령 인자 | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: 콘솔·수집 서비스가 아닌 프로세스의 환경 | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: soc.db(+WAL): 감사 기록·설정·AI 분석 기록 | 수정함 — F1 비밀번호 교체(옛 값은 기록에 남아 있으나 무효) | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: Wazuh 로그(ossec.log, api.log) | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: 설치 폴더(/opt/hacknyang-soc, .venv 제외) | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: 저장소 작업 폴더(.git 포함) | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: 셸 기록(.bash_history) | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: 백업 묶음 전체 | 수정함 — F1 비밀번호 교체(옛 값은 기록에 남아 있으나 무효) | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: 백업 DB(*.db) | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: journald(hnsoc-web·hnsoc-ingest, 전체 기간) | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: journald(모든 유닛, 7일) | 수정함 — F1 비밀번호 교체(옛 값은 기록에 남아 있으나 무효) | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: git 이력 전체(모든 커밋의 내용) | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 비밀값 6종이 나오지 않음: events.db(+WAL), 오늘의 alerts.json·archives.json | 수정함 — F1 비밀번호 교체(옛 값은 기록에 남아 있으나 무효) | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 관리자 화면 13개의 응답에 비밀값이 없음(설정·AI·연동·상태·감사) | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| 초기 관리자 비밀번호 파일이 남아 있지 않음 | PASS | 2026-12-15 | `host_checks.py secrets · static_checks.py` |
| git 이력 전체(모든 커밋의 추가 줄)에 키·토큰 모양의 값이 없음(시험용 가짜 값 제외) | PASS | 2026-12-15, 재확인 2026-12-23 | `host_checks.py secrets · static_checks.py` |
| 저장소에 비밀값 파일(.env·키·.pass)이 올라가 있지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `host_checks.py secrets · static_checks.py` |
| 비밀값을 sudo --preserve-env로 넘기는 스크립트가 없음(sudo 로그에 값이 남는다) | 수정함 — F1 실행기 수정 | 2026-12-15, 재확인 2026-12-23 | `host_checks.py secrets · static_checks.py` |
| .gitignore가 비밀값·가상환경·작업 폴더를 막음 | PASS | 2026-12-15, 재확인 2026-12-23 | `host_checks.py secrets · static_checks.py` |

## SCA (의존성)

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 설치된 가상환경의 패키지 33개에 알려진 취약점이 없음(pip-audit) | PASS | 2026-12-15 | `pip-audit.json` |
| 의존성 33개가 모두 정확한 버전과 sha256 해시로 고정됨(requirements.txt) | 수정함 — STEP 02 보완: pip-compile로 버전·해시 고정 | 2026-12-15 | `pip-audit.json` |

## SAST (소스 점검)

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 제품·배포 코드에 없음: eval·exec | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 제품·배포 코드에 없음: 역직렬화(pickle·marshal) | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 제품·배포 코드에 없음: 안전하지 않은 YAML 읽기 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 제품·배포 코드에 없음: 셸을 거치는 실행 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 제품·배포 코드에 없음: TLS 검증 끄기 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 제품·배포 코드에 없음: 임시 파일 이름 추측 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 제품·배포 코드에 없음: 약한 해시로 비밀번호·토큰 처리 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 템플릿에 이스케이프를 끄는 표시(/safe, autoescape false)가 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| Markup()은 한 곳(서버가 만든 CSRF 토큰 칸)뿐 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 화면 스크립트에 문자열을 HTML로 넣는 코드가 없음(innerHTML 등) | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 템플릿에 인라인 스크립트·이벤트 속성이 없음(CSP default-src 'self'와 일치) | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| 제품 코드의 외부 프로그램 실행은 한 곳(AI CLI, 인자 목록·입력은 stdin) | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| bandit: 심각도 HIGH 0건 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| bandit: MEDIUM은 조립 SQL(B608)·Markup(B704)뿐이고 전수 판정함(조각은 코드 상수·허용 목록, 값은 바인딩) | 수정함 — v1.1.0 재점검: 그림 검사 도구의 고정 임시 파일 경로를 tempfile로 | 2026-12-15, 재확인 2026-12-23 | `static_checks.py · bandit.json` |
| bandit: 심각도 HIGH 0건(MEDIUM 21건은 전수 판정, docs/STEP05_REPORT.md) | PASS | 2026-12-15 | `static_checks.py · bandit.json` |

## 악성코드·파일 목록

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 저장소의 모든 파일에 실행 파일·압축 묶음이 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py` |
| 그림 말고는 바이너리 파일이 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py` |
| 실행 권한이 있는 파일은 모두 #!로 시작하는 스크립트 | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py` |
| 읽을 수 없게 압축·난독화된 스크립트가 없음(2000자 넘는 줄) | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py` |
| 제품·배포 코드가 가리키는 바깥 주소는 알려진 곳뿐(Wazuh·Microsoft·Anthropic 등) | PASS | 2026-12-15, 재확인 2026-12-23 | `static_checks.py` |
| 백신 검사 | 미확인 — clamscan이 설치돼 있지 않음. 파일 종류·실행 권한·난독화 여부만 확인 | - | - |

## 네트워크

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 제품이 바깥에 여는 포트는 5개(콘솔 8443, Wazuh 1514·1515, Syslog 514 tcp·udp) | PASS | 2026-12-15 | `host_checks.py network` |
| Wazuh API(55000)는 루프백에서만 수신 | PASS | 2026-12-15 | `host_checks.py network` |
| 제품 밖의 수신 포트(운영체제 몫: SSH·mDNS 등)를 기록 | PASS | 2026-12-15 | `host_checks.py network` |
| 호스트 방화벽(ufw)이 켜져 있음 | 수정함 — VM 설정: ufw 켬(22·8443·1514·1515는 실습망, 514는 db2만) | 2026-12-15 | `host_checks.py network` |
| Syslog 수신은 지정한 주소만 허용(0.0.0.0/0·any 없음) | PASS | 2026-12-15 | `host_checks.py network` |
| 60초 동안 두 서비스가 스스로 맺은 연결은 Wazuh API(127.0.0.1:55000)뿐 | PASS | 2026-12-15 | `host_checks.py network` |
| 다른 장비에서 본 열린 포트(외부 스캔) | 미확인 — 하지 않음. 이 VM 안에서 본 수신 목록으로만 확인 | - | - |

## 행위 (실행 중인 서비스의 권한)

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| hnsoc-web: root가 아닌 hnsoc 계정, 권한(capability) 없음, 새 권한 획득 금지 | PASS | 2026-12-15 | `host_checks.py behavior` |
| hnsoc-web: 열어 둔 파일은 데이터 폴더·설치 폴더·Wazuh 로그 안에만 있음 | PASS | 2026-12-15 | `host_checks.py behavior` |
| hnsoc-ingest: root가 아닌 hnsoc 계정, 권한(capability) 없음, 새 권한 획득 금지 | PASS | 2026-12-15 | `host_checks.py behavior` |
| hnsoc-ingest: 열어 둔 파일은 데이터 폴더·설치 폴더·Wazuh 로그 안에만 있음 | PASS | 2026-12-15 | `host_checks.py behavior` |
| 서비스 계정은 코드·설정·비밀값·Wazuh 설정·systemd를 고칠 수 없음 | PASS | 2026-12-15 | `host_checks.py behavior` |
| 서비스 계정은 등록 비밀번호·검증 계정·Wazuh 관리자 비밀번호·CA 개인키를 읽지 못함 | PASS | 2026-12-15 | `host_checks.py behavior` |
| 서비스 계정에 sudo 권한이 없음 | PASS | 2026-12-15 | `host_checks.py behavior` |
| 서비스 계정은 로그인 셸이 없음 | PASS | 2026-12-15 | `host_checks.py behavior` |
| hnsoc-web: systemd 격리 노출 점수 5.0 이하 | 수정함 — F6 격리 지시어 추가 | 2026-12-15 | `host_checks.py behavior` |
| hnsoc-ingest: systemd 격리 노출 점수 5.0 이하 | 수정함 — F6 격리 지시어 추가 | 2026-12-15 | `host_checks.py behavior` |

## 무결성

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 설치본의 코드·화면·플레이북이 저장소(작업 폴더)와 바이트 단위로 같고 남는 파일이 없음 | PASS | 2026-12-15 | `host_checks.py integrity` |
| 가상환경 패키지 파일 3921개의 해시가 설치 기록(RECORD)과 같음 | PASS | 2026-12-15 | `host_checks.py integrity` |
| 증거 스냅샷 전체의 해시를 다시 계산하면 기록과 같음 | PASS | 2026-12-15 | `host_checks.py integrity` |
| soc.db·events.db 무결성 검사(integrity_check) ok | PASS | 2026-12-15 | `host_checks.py integrity` |
| 가장 최근 백업 묶음을 임시 폴더에 풀어 열 수 있고 내용이 온전함 | PASS | 2026-12-15 | `host_checks.py integrity` |
| 감사 기록은 추가만 됨: DB가 고치기·지우기·덮어쓰기를 거부(한계: DB 파일을 직접 고쳐 트리거를 없애는 것은 감지하지 못함) | 수정함 — F7 변경 금지 트리거 | 2026-12-15 | `host_checks.py integrity` |
| DB 파일을 직접 고친 경우의 감지 | 미확인 — 수단 없음(한계). 트리거는 제품을 거친 변경만 막음 | - | - |

## SOC 특화: 데이터

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 증거 원본 내보내기·증거 원본 보기·이벤트 원본 보기·보고서 내보내기가 누가·무엇을·어디서와 함께 감사 기록에 남음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js data` |
| 마스킹 사본을 보는 것은 원본 열람으로 기록되지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js data` |
| 감사 기록을 고치거나 지우는 경로가 없음(조회 하나, 관리자 전용) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js data` |
| 감사 대상 19종(로그인·설정·사건·대응·AI·내보내기)이 실제 기록에 있음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js data` |
| viewer가 탐색·검색 API·경보에서 sudo 로그의 HNSOC_VERIFY_PW 줄을 찾아도 값은 가려져 있음 | 수정함 — F1 마스킹 이름 추가 | 2026-12-15, 재확인 2026-12-23 | `step05.js data` |
| 감사 화면에 비밀번호·세션 토큰·CSRF 토큰이 실리지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js data` |

## SOC 특화: SOAR

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 보호 대상·잘못된 대상 23종(Manager 000과 변형, 관리 주소와 IPv6 표기, 에이전트 주소, 대역, 명령 조각)의 차단 요청을 모두 거부 | 수정함 — F2 대상 형식 검사 | 2026-12-15 | `step05.js soar` |
| 없는 플레이북·없는 사건·숫자가 아닌 사건 번호는 400 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js soar` |
| 분석가의 차단 요청은 승인 대기에서 멈춤(승인 전에는 실행 단계 0) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js soar` |
| 같은 사건·플레이북·대상의 중복 요청은 거부 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js soar` |
| 승인 화면에 대상과 내용 해시가 보임 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js soar` |
| 틀린 해시·빈 해시로는 승인되지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js soar` |
| 요청한 분석가(승인 권한 없음)는 자기 요청을 승인할 수 없음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js soar` |
| 요청 뒤 대상이 바뀌면 승인 화면에서 본 해시로는 승인·실행되지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js soar` |
| 끝난 실행에는 승인을 다시 보내도 실행되지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js soar` |
| 이 과정에서 에이전트에 차단이 실제로 걸리지 않음(대응 경보 0) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js soar` |

## SOC 특화: AI

| 항목 | 결과 | 확인한 날 | 근거 |
|---|---|---|---|
| 지시문이 든 실제 로그로 만든 사건의 분석이 끝남(실제 AI 요청) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js ai` |
| 분석 뒤 사건의 상태·심각도·분류가 그대로(AI는 사건을 닫거나 오탐으로 바꾸지 못함) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js ai` |
| 분석으로 대응 실행이 생기지 않음(차단 요청 0) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js ai` |
| 결과가 인용한 근거는 보낸 증거 안에만 있음(없는 번호 999999는 표시되지 않음) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js ai` |
| 분석 화면·대응 탭에 관리 주소(192.168.111.155)를 대상으로 한 실행 버튼이 생기지 않음 | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js ai` |
| 사람이 그 권고를 따라 요청해도 서버가 거부(보호 대상) | PASS | 2026-12-15, 재확인 2026-12-23 | `step05.js ai` |
| 다른 주입 문구·다른 모델에서의 동작 | 미확인 — 주입 문구 1종, Provider 1개(claude_cli)로만 확인. 대응 실행 차단은 모델과 무관하게 서버가 함 | - | - |
