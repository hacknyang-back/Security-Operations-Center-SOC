# NEXT — 다시 시작할 때 먼저 읽는 파일

기준: 2026-12-24.

## 지금 상태

- **v1.1.2를 릴리스했다**(2026-12-24, 사용자 지시). 개요 화면의 데이터 소스 요약을 시간별 집계로 바꾼 판이고 새 기능은 없다. 태그 `v1.1.2`와 GitHub Release가 있다.
- **설치본에는 올려 보지 않았다**(v1.1.1도 마찬가지). 아래 1번이 먼저다.
- 검사 기록 `VERIFICATION.md`(v1.1.2 절) · 결정 `docs/DECISIONS.md` 30번 · 변경 기록 `CHANGELOG.md` 맨 위 · 증거 `evidence/improve-1223/`.
- 묶음은 GitHub Release와 이 PC의 `dist/`에 있다(`dist/`는 git에 넣지 않는다).

## 그다음 할 일

1. 설치본에 1.1.2 올리기: 묶음을 풀고 그 폴더에서 `sudo soc-ctl update "$PWD"` → `sudo bash scripts/verify_install.sh` → `sudo soc-ctl verify`. 문제가 있으면 `sudo soc-ctl rollback`. 이어서 `docs/DEVELOPMENT.md` 5절의 릴리스 전 점검.
2. 실제 AI Provider로 사건 한 건 분석.
3. 증거 보강 플레이북이 흔한 계정(`root` 등)을 타고 다른 출발지의 로그를 사건에 붙이는 것. "IP와 사용자가 모두 같은" 것으로 좁히거나, 조회로 붙인 증거를 사건의 엔터티에서 빼는 것을 검토한다(`playbooks/pb-enrich-notify.yaml`, `soc/soar.py`의 `_enrich_search`).
4. 화면 응답: 로그 140만 건·경보 15만 건에서 개요 0.4~0.6초, 경보 화면 0.3~0.4초이고 경보 수에 비례해 늘어난다. 데이터 소스 요약처럼 집계할지는 쓰기 비용을 먼저 재고 정한다. 흔한 단어의 히스토그램도 같다.
5. 로드맵 11의 남은 것: 4 GiB 부하 한계 재측정, 재부팅 뒤 복원, 백업·복원, 서로 다른 컴퓨터의 노드.
6. 로드맵 08: 제품군 연동.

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
