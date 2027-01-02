# 개발과 검증 도구

지시서 STEP 02(Development Environment)에서 릴리스 전에 필요한 것만 정리한 문서다. 제품 설치는 README의 "빠른 시작"을 본다.

## 1. 준비

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt   # 고정된 버전·해시
.venv/bin/pip install pytest hypothesis                       # 테스트 도구는 제품 의존성이 아니다
```

화면 점검 도구(선택, 제품 의존성 아님):

```bash
cd scripts/capture && npm ci && npx playwright-core install chromium-headless-shell
```

## 2. 자동 테스트

```bash
.venv/bin/python -m pytest tests -q
```

작은 이야기 수천 개를 채점하는 `tests/scorecard.py`와 장애를 겹치는 `tests/soc_model.py`의 긴 판은 발행 전에 따로 돌린다. 명령은 [RULES](RULES.md) 3절에 있다. 속도와 메모리를 앞 판과 견줄 때는 `scripts/perf.py`(첫머리에 쓰는 법).

Fixture 기반이다. 통과는 "실제 Wazuh에서 동작한다"는 증거가 아니다(그 증거는 4절의 도구가 만든다).

## 3. 개발 서버

```bash
bash scripts/gen-tls.sh var/tls
printf 'web: {tls_cert: %s/var/tls/server.crt, tls_key: %s/var/tls/server.key}\n' "$PWD" "$PWD" > var/dev.yaml
HNSOC_CONFIG=$PWD/var/dev.yaml .venv/bin/python -m soc.web     # https://127.0.0.1:8443, var/initial-admin-password 생성
```

`var/`는 저장소에 올라가지 않는다. 설치된 콘솔에 반영할 때는 `sudo soc-ctl update $PWD`(배포 전 백업 → 코드 교체 → 서비스 재시작).

## 4. 검증 도구

설치된 콘솔을 대상으로 한다. `scripts/capture/run.sh`가 검증 계정 비밀번호와 인증서 공개키 고정값을 root로 읽어 환경변수로만 넘긴다(화면·명령 인자·sudo 로그에 남지 않는다). 비밀번호를 `sudo --preserve-env`로 넘기지 말 것.

| 도구 | 하는 일 |
|---|---|
| `scripts/capture/run.sh actions.js ui <출력 폴더>` | 버튼·폼 동작 회귀(확인 207건): 누른 뒤 응답·DB 변경·감사 기록·화면을 확인 |
| `scripts/capture/run.sh check.js crawl <출력 폴더> [--shots] [--only=1366-light-en,…]` | 화면 전수 점검: 41개 화면 × 8개 조합에서 넘침·미번역·깨진 링크·콘솔 오류 |
| `scripts/capture/run.sh ux.js <출력 폴더> [keys] [design]` | 조작감·디자인: 키보드 초점, 늦게 온 응답, 실시간 조건 변경, 끝난 세션, 좁은 화면 메뉴, 디자인 네 개의 넘침·미번역·대비·펼침 메뉴. 읽기만 한다 |
| `scripts/capture/run.sh shot.js <출력 폴더> <light\|dark\|en> <경로>…` | 화면 캡처 |
| `scripts/capture/run.sh gallery.js docs/screenshots/readme` | README 갤러리 촬영(주소·호스트·계정을 문서용 값으로 바꿈, 원래 값이 남으면 실패) |
| `scripts/capture/run.sh step05.js <출력 폴더> <단계,…>` | 보안 검사: 설치된 콘솔을 공격자 입장에서 호출. 끝나면 자기가 만든 계정·경보를 지움 |
| `scripts/capture/run.sh step04.js …` / `step03.js …` | 기능 실검증(실제 엔진·로그), 수집 확장 화면 확인 |
| `sudo python3 scripts/security/host_checks.py evidence/step05` | 호스트 검사: 비밀값 노출, 수신 포트, 서비스 권한, 설치본 = 저장소 |
| `python3 scripts/security/static_checks.py evidence/step05` | 저장소 검사: 소스 점검, 비밀 이력, 파일 목록 |
| `python3 scripts/security/report.py <날짜>` | 결과 TSV → `docs/SECURITY_CHECKS.md`(콘솔의 "검증 상태" 화면이 읽는 문서) |
| `sudo python3 scripts/security/image_checks.py <결과 TSV>` | 추적 중인 그림을 OCR로 읽어 비밀값·토큰·공인 IP·이메일이 찍혔는지 확인(`--selftest`로 검사기 자체 확인). `tesseract-ocr` 필요 |
| `sudo scripts/security/fw_probe.sh` | 임시 네트워크 이름공간에서 실제 연결로 방화벽 규칙 확인 |
| `scripts/verify_slice.sh` · `sudo python3 scripts/verify_counts.py` | 로그 한 줄의 끝까지 반입 확인, 원본 줄 수 = DB 건수 대조 |
| `sudo env HNSOC_SECRETS=/etc/hacknyang-soc/secrets.env .venv/bin/python scripts/verify_detection.py` | 탐지 정확성: 로그 32종 → 실제 규칙 엔진(logtest) → 뽑은 필드와 한 줄 문장. 경보를 남기지 않고 규칙을 바꾸지 않음 |
| `scripts/loadgen.py` · `scripts/measure` · `scripts/run_measure_1h.sh` · `scripts/workload.py` | 부하 생성, 자원·지연 측정, 1시간 연속 측정, 분석가 작업 부하 |
| `scripts/bench.py` | 저장·검색 벤치(별도 DB, 합성 데이터) |

`scripts/capture/dbq.py soc|events "SQL"`은 점검이 결과를 DB에서 확인할 때 쓰는 읽기 전용 질의다.

### 개발판의 탐지 검증

전용 가상환경에서 프로젝트 루트를 작업 폴더로 사용한다. 운영 설정 없이 임시 SQLite DB와 합성 경보로만 실행한다.

- `python -m pytest tests/test_detection09.py tests/test_web.py -q`로 고정 정답과 웹 권한을 확인한다.
- `python tests/scorecard.py --workers 2 --n 3000 --json /tmp/soc-score.json`과 `python tests/scorecard.py --table evidence/release-1.4.0/scorecard-1.4.0.json /tmp/soc-score.json`으로 이전 채점표와 비교한다. 기존 결과 파일이 있다면 새 경로를 지정한다.
- `python -m scripts.detection_cost`로 2,000건씩 규칙 수에 따른 처리 시간을 다섯 번 잰다. 실제 수집 처리량은 별도로 측정한다.
- `python -m scripts.capture.academy chromium --detection`으로 탐지 실험실·피드·미리보기를 조작한다. `--views`는 제품군과 레이아웃을, 옵션 생략은 24단원과 LV8을 점검한다. firefox와 webkit도 지원한다.

## 5. 릴리스 전 점검 순서

v1.5.0 검증판은 `check/**`의 격리 Ubuntu 러너에서 기존 릴리스 절차를 반복했다. 시험한 커밋·환경·결과는 [검증 기록](../VERIFICATION.md)에 구분한다. UI에는 실제 등록된 에이전트와 로컬 Provider, 권한 검사에는 마스킹할 합성 증거와 분석 결과가 필요하다. 호스트 검사는 실제 바인딩 주소를 읽고 DB 소유자 hnsoc와 권한 0600을 요구한다. 방화벽 상태도 확인하므로 실행 전 시험 환경의 정책을 점검한다. 권한·세션·CSRF를 검사할 때는 전용 시험 환경에서만 입력을 일시 정지하고 밀린 상관분석을 마친 뒤 전후 지문을 비교한다. 그 뒤 반입을 재개하고 나머지 항목을 검사한다.

1. `pytest` 통과.
2. `sudo soc-ctl update $PWD` 뒤 `sudo bash scripts/verify_install.sh`.
3. `actions.js ui`(207건), `check.js crawl`(지적 0, 로그 원문에 든 한글 제외).
4. `step05.js` 전체, `host_checks.py`, `static_checks.py`, `report.py` → `docs/SECURITY_CHECKS.md`의 FAIL 0. 결과 파일 `evidence/step05/step05-results.tsv`는 덧붙여 쓰므로 지우고 시작한다.
   의존성·소스 점검 결과도 새로 만든다(도구는 제품 밖의 가상환경에 `pip install pip-audit bandit`):
   ```bash
   sudo /opt/hacknyang-soc/.venv/bin/pip freeze > /tmp/frozen.txt
   pip-audit -r /tmp/frozen.txt --no-deps --disable-pip -f json -o evidence/step05/pip-audit.json
   bandit -q -r soc scripts -x scripts/capture/.venv,scripts/capture/node_modules -f json -o evidence/step05/bandit.json
   ```
   `bandit.json`은 저장소에 `metrics` 합계와 결과별 여섯 항목(파일·줄·검사 번호·이름·심각도·신뢰도)만 남긴다. 제외 경로에 `./`를 붙이면 제외되지 않는다.
5. `gitleaks git .`(오탐은 `.gitleaksignore`), `image_checks.py`.
   root가 없을 때는 `evidence/release-1.4.0/check/installbox.sh <앞 판 소스> <새 소스> <일할 폴더>`가 격리된 이름공간에서 진짜 `install.sh`와 `soc-ctl`로 새 설치, 올리기, 실패와 되돌리기, 복구를 돌린다. systemd와 계정 분리는 대역이라 2번을 대신하지는 않는다.
6. `sudo soc-ctl verify`로 설치본이 설치 때의 sha256 목록과 같은지 확인.

이 순서를 한 번에 돌리는 스크립트는 만들지 않았다. 4번에 로그인 잠금 대기(5분)가 있고 3·4번이 실제 사건과 차단을 만들기 때문에, 사람이 단계마다 결과를 보고 넘어간다.

## 6. 의존성 올리기

`requirements.in`이 원본(범위 지정)이고 `requirements.txt`는 그 결과(전이 의존성 포함, sha256 해시)다.

```bash
python3 -m venv /tmp/pt && /tmp/pt/bin/pip install pip-tools
/tmp/pt/bin/pip-compile --generate-hashes --strip-extras --no-header --no-annotate --upgrade \
    --output-file requirements.txt requirements.in
```

만든 뒤: 파일 맨 위의 설명 주석을 되살리고, 새 가상환경에 `--require-hashes`로 설치해 `pytest`를 돌리고, `pip-audit`로 알려진 취약점을 확인한 다음 5절의 순서를 따른다.

## 7. 릴리스 묶음 만들기

```bash
v=1.5.1          # soc/config.py의 VERSION과 같아야 한다. 화면의 "검증 상태"가 이 값과 docs/SECURITY_CHECKS.md의 시험한 판을 비교한다
git tag -a "v$v" -m "HackNyang SOC Sentinel v$v"
git archive --format=tar.gz --prefix="hacknyang-soc-sentinel-$v/" -o "dist/hacknyang-soc-sentinel-$v.tar.gz" "v$v"
(cd dist && sha256sum "hacknyang-soc-sentinel-$v.tar.gz" > SHA256SUMS)
```

릴리스 후보(예: `1.1.1-rc1`)는 태그 없이 커밋에서 바로 만든다(`git archive … HEAD`). 정식 판은 `VERSION`에서 `-rc1`을 떼고 다시 만든다.

`dist/`는 git이 무시한다. 앞 버전의 `SHA256SUMS`는 덮어쓰기 전에 `SHA256SUMS-<앞 버전>`으로 옮겨 둔다(v1.0.0 묶음과 `SHA256SUMS-1.0.0`이 그렇게 남아 있다).

태그를 올릴 때(`git push origin "v$v"`) 발행 문이 `memory/LOG.md`를 본다. 태그를 붙이기 전에 그 판의 세 줄을 쓰고, `git gate test .venv/bin/python -m pytest tests -q`와 `git gate review …`로 시험과 점검을 적고 커밋한다. 새로 받은 폴더에서는 문이 꺼져 있으니 처음 한 번 `git -c alias.gate='!sh memory/gate.sh' gate start`를 친다.

`evidence/`, `memory/`, `CLAUDE.md`는 묶음에 넣지 않는다(`.gitattributes`의 `export-ignore`). 받는 쪽은 `sha256sum -c SHA256SUMS`로 묶음을 확인하고, 풀어서 README의 설치 절차나 `sudo soc-ctl update <푼 폴더>`를 실행한다. 설치 뒤에는 `sudo soc-ctl verify`.

## 8. 화면을 고칠 때 (디자인 체계)

| 파일 | 누가 정하나 | 고쳐도 되나 |
|---|---|---|
| `web/static/hn/` | 공통 디자인 체계 HSF 1.3.0(Shared-Foundation-HSF 저장소의 릴리스) | **안 된다.** 릴리스 원본 그대로다. `tests/test_design_system.py`가 `hn-foundation.lock.json`의 해시와 대조한다 |
| `web/static/brand/sentinel.css` | 이 제품의 브랜드 색(분홍)과 위험도 '높음'의 주황 | 색 값은 여기에만 둔다 |
| `web/static/brand/look-ember.css`, `look-arena.css`, `look-dense.css` | 그 디자인에서만 다른 SOC 부품의 모양 | 규칙을 그 디자인의 선택자(`[data-design]`, `[data-skin]`) 안에 둔다. 위험도·상태 표시는 바꾸지 않는다 |
| `web/templates/_styles.html` | CSS를 불러오는 순서. 로그인과 나머지 화면이 함께 쓴다 | 순서를 바꾸면 테스트가 실패한다 |
| `web/static/app.css` | SOC 화면 부품 | `--hn-*` 토큰만 쓴다. 색 값을 쓰면 테스트가 실패한다 |
| `web/static/icons.svg` | 선 아이콘 54종(24 격자, 선 1.75) | 새 아이콘은 같은 규격으로 `<symbol>`을 더한다 |

- 불러오는 순서: `hn-fonts` → `hn-foundation` → 스킨(아레나, 한 화면) → `brand/sentinel` → `app` → `brand/look-*`. 주소 뒤의 `?v=`는 파일 내용의 해시라 파일을 고치고 콘솔을 다시 띄우면 바뀐다.
- 디자인은 `<html>`의 속성으로 정해진다. 클래식 `data-design="classic"`, Ember `data-design="ember"`, 아레나는 Ember에 `data-skin="arena"`, 한 화면은 클래식에 `data-skin="dense"`(`soc/webcore.py`의 `LOOKS`).
- 공통 체계를 올릴 때: HSF 저장소의 새 릴리스에서 `python3 tools/vendor.py <이 저장소>/web/static/hn`을 돌리고(가져올 파일과 글꼴의 선택은 잠금 파일에 남아 있다), `tests/test_design_system.py`에 적은 판 번호와 해시, `NOTICE`를 고친다. 그다음 화면 동작 점검과 화면 감사를 돌린다. 새 파일이 `.gitignore`에 걸리지 않는지도 본다(테스트가 확인한다).
- 메뉴의 묶음을 감추는 CSS는 여닫는 버튼이 보이는 자리에만 건다. 아이콘 메뉴와 폭을 접은 메뉴에는 그 버튼이 없다.
- CSP가 인라인 스타일을 막는다. 폭·위치처럼 값이 달라지는 것은 SVG 속성(`width="42%"`)으로 그리거나 클래스로 정한다.
- 화면 규칙 다섯 가지(면 세 겹, 위험도 표식, 상태 배지, 숫자와 고정폭, 실선과 점선)는 `web/static/app.css` 머리에 있다.

## 9. 알려진 제한

- 지원 환경은 Ubuntu 22.04(Python 3.10) 한 가지다. 다른 Python 버전에서는 고정 파일의 해시 목록에 맞는 휠이 없을 수 있다.
- 검증 도구는 설치된 콘솔의 검증 계정(`soc-verify`)과 실습망의 에이전트를 전제로 한다. 다른 환경에서는 `HNSOC_BASE`, `HNSOC_USER`를 바꾼다.
- 커밋마다 도는 CI는 없다. 점검은 SOC VM에서 손으로 돌린다. SOC VM이 없을 때는 GitHub Actions의 우분투를 빌릴 수 있다: `check/`로 시작하는 임시 브랜치에 `evidence/release-1.4.0/check/release-check.yml`을 `.github/workflows/`로 복사해 올리면 실제 Wazuh 설치, 앞 판에서 올리기, 두 브라우저의 화면, 로그 100만 건까지 약 35분에 돈다. 끝나면 브랜치를 지운다. **저장소가 공개라서 그 로그도 공개된다.** 고치지 않은 약점의 재현을 거기서 돌리지 않는다.
