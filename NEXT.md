# NEXT — 다시 시작할 때 먼저 읽는 파일

기준: 2026-12-25.

## 지금 상태

- **PR 확인 대기**: 디자인 네 개(HSF 1.3.0)와 남은 약점 수정(2026-12-25). 병합하기 전에 `docs/TO_VERIFY.md` 7번을 실제 브라우저와 시험용 VM에서 본다. 내기로 하면 `soc/config.py`의 `VERSION`과 `CHANGELOG.md` 맨 위의 제목을 정하고 `docs/DEVELOPMENT.md` 7절을 따른다.
- **v1.2.0을 릴리스했다**(2026-12-25, 사용자 지시, PR 1). 증거 보강이 계정 이름만 같은 다른 노드의 로그를 묶던 결함과 전체 보안 점검에서 찾은 약점을 고친 판이다. 태그 `v1.2.0`과 GitHub Release가 있다.
- 격리된 시험 환경의 실제 Wazuh에서 확인했다. **설치본에는 올려 보지 않았다**(v1.1.1, v1.1.2도 마찬가지). 아래 1번이 먼저다.
- 검사 기록 `VERIFICATION.md` 맨 위 · 찾은 것 `docs/SECURITY_LESSONS.md` · 결정 `docs/DECISIONS.md` 31번 · 변경 기록 `CHANGELOG.md` 맨 위 · 남은 확인 `docs/TO_VERIFY.md` · 증거 `evidence/release-1.2.0/`.
- 묶음은 GitHub Release와 이 PC의 `dist/`에 있다(`dist/`는 git에 넣지 않는다).

## 그다음 할 일

1. 설치본에 1.2.0 올리기: 묶음을 풀고 그 폴더에서 `sudo soc-ctl backup` → `sudo soc-ctl update "$PWD"` → `sudo bash scripts/verify_install.sh` → `sudo soc-ctl verify`. 문제가 있으면 `sudo soc-ctl rollback`. 이어서 `docs/TO_VERIFY.md` 5번(설치·백업 스크립트)과 `docs/DEVELOPMENT.md` 5절의 릴리스 전 점검.
2. 실제 AI Provider로 사건 한 건 분석(`docs/TO_VERIFY.md` 6번).
3. viewer의 흔한 단어 검색을 로그가 많은 곳에서 다시 재기: v1.2.0은 183만 건에서 7일 `sshd`가 25초였다. 다음 판에서 가릴 것이 있는 줄만 확인하게 바꿔 만들어 낸 10만 건에서는 5.4초 → 1.1초가 됐다(`soc/maskcheck.py`).
4. 화면 응답: 로그 183만 건에서 개요 약 1초, 경보 7일 0.8초, `sshd` 7일 검색 1.4초(v1.1.2와 같다). 데이터 소스 요약처럼 집계할지는 쓰기 비용을 먼저 재고 정한다.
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
