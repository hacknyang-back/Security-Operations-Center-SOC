# NEXT — 다시 시작할 때 먼저 읽는 파일

배포 기준 v1.5.1 · 2027-01-03 (v1.5.0의 수리판: 드문 · 분산 SSH 시도 탐지, 651의 뜻, 진도 파일의 주인, Sigma의 빈 필드)

학습 센터 → SOC Academy에서 6개 PART의 24단원을 진행한다. 조건별 5문항을 모두 맞힌 네 단원이 한 PART다. 해설 공개는 복습으로 기록한다. 여섯 PART를 마치고 다른 계정의 관리자 강사가 6개 관찰지와 발표에 80점 이상을 주면 LV8이다. 관찰지 저장 후 제출 코드를 강사에게 전달한다. 시연과 실습 랩은 별도 기록이며 진도 파일은 같은 설치본의 내보낸 계정에서만 복원한다. 파일에 이름과 서술은 없고, 서버만 확인할 수 있는 주인 표시가 들어간다. 실제 수업에서는 난이도, 발표 평가 일관성, 관찰지 작성 시간을 확인한다.

## v1.5.1 이후

1. [검증 기록](VERIFICATION.md)의 100만 건 최초 반입 시간과 다수 문서 동기화 비용을 재측정한다. WAL과 화면 응답, 원본 보존을 함께 확인한다. 자산 보고서 및 Windows 경고는 별도 실습 장비에서 확인한다.
2. 독립 500개 이야기의 남은 미탐 1건과 정상 업무 오탐 49건을 분리할 수 있는 추가 관측 근거를 검토한다. 저빈도 판정의 보류율, 규칙 수에 따른 지연, 2,000 EPS 단일 파일 대기와 WAL 증가를 함께 관찰한다. 수집 공백 중 무경보를 정상으로 해석하지 않는다.
3. 수업에서는 학생이 재생 전에 예상한 오탐과 근거를 발표하게 하고 보류 판단과 위험 점수 설명을 강사가 검증한다. STEP 10 미착수.

## 배포 기준과 기존 확인 목록

- **v1.4.0을 릴리스했다**(2026-12-27, 사용자 지시). 새 기능은 없다. 정답을 먼저 적은 이야기로 채점하고, 장애를 겹쳐 깨 보고, 드러난 것을 고친 판이다.
- 실제 Wazuh Manager를 깐 우분투(GitHub Actions)에서 새로 설치, v1.3.1에서 올리기, 실패한 뒤 되돌리기를 확인했다. **실습망의 SOC VM에는 아직 올리지 않았다.** 아래 1번이 먼저다. 3월에 한다(사용자 결정).
- 지키는 규칙 `docs/RULES.md` · 숫자와 채점표 `docs/PERFORMANCE_v1.4.0.md` · 검사 기록 `VERIFICATION.md` 맨 위 · 찾은 것 `docs/SECURITY_LESSONS.md` 29~40번 · 결정 `docs/DECISIONS.md` 34, 35번 · 남은 확인 `docs/TO_VERIFY.md` · 증거 `evidence/release-1.4.0/`.
- 묶음은 GitHub Release와 이 PC의 `dist/`에 있다(`dist/`는 git에 넣지 않는다).

## 그다음 할 일

1. 실습망의 설치본에 1.4.0 올리기: 묶음을 풀고 그 폴더에서 `sudo soc-ctl backup` → `sudo soc-ctl update "$PWD"` → `sudo soc-ctl status` → `sudo bash scripts/verify_install.sh` → `sudo soc-ctl verify`. 문제가 있으면 `sudo soc-ctl rollback`. 이어서 `docs/TO_VERIFY.md`의 NOT RUN과 `docs/DEVELOPMENT.md` 5절의 릴리스 전 점검.
2. 실제로 쌓인 로그에서 사건을 하나씩 보며 잘못 울린 것을 세기(`docs/TO_VERIFY.md` 8번). 채점표는 만들어 낸 이야기라서, 문턱을 더 고치려면 실제 비율이 있어야 한다.
3. v1.4.0이 놓친 것 중 미등록 계정 여러 개에 대한 불규칙한 실패는 후보판에서 조사 대상으로 다룬다. 여전히 하루 24번 아래로 두드리거나 주소마다 한 번씩만 쓰는 공격. 횟수로는 정상 자동 작업과 가를 수 없다. 규칙 엔진 쪽(로드맵 09)에서 다른 신호와 함께 본다.
4. 7일 경보는 시간별 집계와 경계 원본 조회를 적용했다. 비교는 VERIFICATION.md에 있다. 실제 분류가 많은 DB에서 원본 조회로 돌아가는 비율과 반입 지연을 다시 잰다.
5. 실제 AI Provider로 사건 한 건 분석(`docs/TO_VERIFY.md` 6번).
6. 로드맵 11의 남은 것: 4 GiB 부하 한계 재측정, 재부팅 뒤 복원, 서로 다른 컴퓨터의 노드.
7. 로드맵 08은 설치본별 수동 반입과 선택형 수신 폴더 수집까지 구현했다. [파일 계약](docs/CONNECTOR_CONTRACT.md)에 버전과 제한이 있다. 기존 등록은 편집하고 새 설치본은 따로 등록한다. 과거 출처 미확인 자료는 자동 배정하지 않는다. 연속 기록 중 완결 행을 처리하고 1,024개를 넘는 폴더도 분할 확인한다. 대기 증가와 처리량 부족, 정체와 복구를 구분하고 처리량과 확인 주기를 조절한다. [실측](VERIFICATION.md)에서 1,500 EPS의 단기 지연은 줄었지만 301초 연속 EVE는 편차가 컸고 2,000 EPS에서는 대기가 늘었다. 큰 파일의 접두부 재검증 비용과 쓰기 점유, 대량 최초 반입 회귀, 실제 장비의 내보내기·전송·회전은 후속 확인 대상이다. 제품 간 실시간 통신과 자동 대응은 미구현이다.

판을 낼 때는 발행 문을 지난다. 차례는 `CLAUDE.md`의 "끝날 때"와 `docs/DEVELOPMENT.md` 7절에 있다.

알아 둘 한계: 에이전트의 네트워크가 끊기면 에이전트가 알아차리기 전(약 15초 안)의 줄은 Manager에 오지 않는다(`VERIFICATION.md`). Wazuh 에이전트와 Manager 사이의 일이라 콘솔에서는 고칠 수 없다.

## 시험 환경 다시 띄우기

이 VM에는 설치본 없이 격리된 시험 환경이 `~/.cache/hnsoc-dev/lab`에 있다. 외부 네트워크와 root 권한을 쓰지 않으며, 안에서 실제 Wazuh Manager 4.14.11과 에이전트가 돈다. 지금은 꺼져 있다.

```bash
L=~/.cache/hnsoc-dev/lab
bash $L/bin/lab.sh start                         # 이름공간, Wazuh, 에이전트, 이 저장소의 콘솔을 띄운다
bash $L/bin/lab.sh status
$L/bin/in bash $L/bin/soc-run.sh $PWD            # 콘솔만 다시 띄운다(soc-run.sh stop은 끄기)
$L/bin/in bash $L/bin/cap.sh $PWD ux.js /tmp/ux keys design    # 화면 점검
$L/bin/in bash $L/bin/soak-run.sh 480            # 연속 수집(실제로 돈 분)과 원본↔DB 대조. NOFAULT=1이면 장애 없이
$L/bin/in bash $L/bin/nodes.sh start 9           # 에이전트 9대 추가(끄기: nodes.sh stop). LD_PRELOAD를 지우고 부르면 등록이 실패한다
$L/bin/in <python> $L/bin/nodes_test.py 180      # 10대 시험(이때는 LD_PRELOAD를 지운다)
$L/bin/in <python> $L/bin/reten.py 1 7 30        # 보존 삭제 시험(1일이 지난 로그가 있어야 한다)
bash $L/bin/lab.sh stop                          # 모두 끈다
```

필요 없으면 `~/.cache/hnsoc-dev` 폴더를 지우면 된다. 저장소와 이어져 있지 않다. 시험용 비밀번호가 `lab/etc-hnsoc/`에 있으니 밖으로 옮기지 않는다.
