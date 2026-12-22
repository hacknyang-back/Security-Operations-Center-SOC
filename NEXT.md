# NEXT — 다시 시작할 때 먼저 읽는 파일

기준: 2026-12-23. 이 파일은 이번에 새로 만들었다(전에는 `PROJECT_STATUS.md`의 "다음 작업 순서"가 이 역할을 했다).

## 지금 상태

- v1.1.0 위에 안정화·경량화·정확성 개선을 마쳤다. 버전 **1.1.1-rc1**. 브랜치 `improvement/hkc-20261222`에 커밋하고 push했다. **main 병합·태그·GitHub Release는 하지 않았다.**
- 결과 `SOC-RESULT.md` · 검사 기록 `VERIFICATION.md` · 결정 `docs/DECISIONS.md` 29번 · 변경 기록 `CHANGELOG.md` 맨 위.
- 릴리스 후보 묶음: `dist/hacknyang-soc-sentinel-1.1.1-rc1.tar.gz`와 `dist/SHA256SUMS`(`dist/`는 git에 넣지 않는다).
- 변경 전체의 사본: `dist/improve-1222/soc-improve-1222.patch`. 되살리기: 커밋 `fab05bb`에서 `git apply dist/improve-1222/soc-improve-1222.patch`.

## 사용자가 정할 것

1. main에 병합할지.
2. 정식 1.1.1로 낼지. 내기로 하면 `soc/config.py`의 `VERSION`, `CHANGELOG.md`의 제목, README의 배지와 안내 문단에서 `-rc1`을 떼고, `docs/DEVELOPMENT.md` 5절(점검)과 7절(묶음)을 따른다.
3. 태그와 GitHub Release.

## 그다음 할 일

1. 설치본에 올리기: `sudo soc-ctl update $PWD` → `sudo bash scripts/verify_install.sh` → `sudo soc-ctl verify`. 이어서 `docs/DEVELOPMENT.md` 5절의 릴리스 전 점검.
2. 실제 AI Provider로 사건 한 건 분석.
3. 개요 화면의 데이터 소스 요약(`soc/store.py`의 `sources`)을 시간별 집계로 바꾸기. 지금은 최근 24시간의 이벤트를 매번 모두 읽어 24만 건에 약 0.3초가 걸리고 로그 양에 비례해 늘어난다.
4. 로드맵 11: 8시간 연속 실행(이번 연속 수집은 79분만 쟀고 최종 코드가 아니었다. 호스트 PC의 절전을 끄고 돌린다), 보존 기한이 지난 실제 로그의 삭제, 노드 5~10대.
5. 로드맵 08: 제품군 연동.

미룬 성능 두 가지(경보 묶음의 7일 조회, 흔한 단어의 히스토그램)는 집계 표의 쓰기 비용을 먼저 재고 정한다. 경보 묶음용 색인은 재 보니 효과가 작아 넣지 않았다(`docs/DECISIONS.md` 29번).

## 시험 환경 다시 띄우기

이 VM에는 설치본 없이 격리된 시험 환경이 `~/.cache/hnsoc-dev/lab`에 있다. 외부 네트워크와 root 권한을 쓰지 않으며, 안에서 실제 Wazuh Manager 4.14.11과 에이전트 한 대가 돈다. 지금은 꺼져 있다.

```bash
L=~/.cache/hnsoc-dev/lab
bash $L/bin/lab.sh start                         # 이름공간, Wazuh, 에이전트, 이 저장소의 콘솔을 띄운다(에이전트 연결까지 약 1분)
bash $L/bin/lab.sh status
$L/bin/in bash $L/bin/soc-run.sh $PWD            # 콘솔만 다시 띄운다(이전 버전: $L/before)
$L/bin/in bash $L/bin/cap.sh $PWD ux.js /tmp/ux keys design    # 화면 점검
$L/bin/in bash $L/bin/soak-run.sh 480            # 연속 수집 시험(실제로 돈 분). 끝나면 원본과 DB를 대조한다. 결과: $L/soak-out*
bash $L/bin/lab.sh stop                          # 모두 끈다
```

켜기, 상태, 화면 점검, 끄기는 2026-12-23에 이 순서로 확인했다. 연속 수집 도구는 그날 드러난 두 문제(가상 머신이 멈추면 일찍 끝남, 반입기가 두 개 도는 일정)를 고쳤지만 **고친 뒤 돌려 보지 않았다**. 오래 돌리기 전에 짧게 먼저 돌린다.

필요 없으면 `~/.cache/hnsoc-dev` 폴더를 지우면 된다. 저장소와 이어져 있지 않다. 시험용 비밀번호가 `lab/etc-hnsoc/`에 있으니 밖으로 옮기지 않는다.
