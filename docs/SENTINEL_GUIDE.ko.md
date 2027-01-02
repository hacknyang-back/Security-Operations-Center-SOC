# 센티넬 실습과 운영 점검 · v1.5.0

[첫 화면](../README.md) · [한국어 요약](../README.ko.md) · [English](SENTINEL_GUIDE.en.md) · [발행 기록과 다운로드](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.0)

경보 한 건을 골라 어떤 기록에서 비롯됐는지, 규칙을 바꾸면 판단이 어떻게 달라지는지 설명하는 실습입니다. 아래 수치는 공개판 검증 기록에서 가져왔습니다.

## 1. 설치하기 전에 결정할 것

- **새 실습 환경**은 격리한 Ubuntu에서 준비합니다. 이전 실습 안내의 최소 기준은 2 vCPU, RAM 4 GiB, 디스크 20 GiB였습니다. 저장 기간이 길면 원본 이벤트와 백업 공간을 따로 산정하세요. 이 수치로 처리량을 보장할 수 없습니다.
- **기존 v1.4.0 환경**은 먼저 백업하세요. 변경 전 버전과 마지막 정상 수집 시점을 기록하고, 별도 환경에서 백업을 열어 복구할 수 있는지 확인하세요.
- [공식 릴리스](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.0)에서 배포용 tar.gz와 SHA256SUMS를 한 폴더에 받습니다. GitHub 자동 생성 소스 압축 파일과 구분하세요. 검산이 실패하면 설치를 중단합니다. [발행판 설치와 업데이트](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/README.md#빠른-시작)의 해당 절을 따르세요.

설치 뒤에는 설치 검사 결과, 콘솔 열림, 선택한 시간대의 예제 이벤트 표시를 각각 확인합니다. 화면이 열리더라도 새 기록이 보이지 않으면 수집까지 정상이라고 판정할 수 없습니다. 갱신했다면 기존 사건 열기, 재로그인, 진도 복원도 확인하세요.

## 2. 원본 이벤트에서 사건까지

| 질문 | 확인할 단서 |
| --- | --- |
| 기록이 들어왔나요? | 같은 시간 범위에서 출처와 마지막 수신 시각을 확인합니다. 입력이 늦은 경우와 경보가 없는 경우를 구분합니다. |
| 어떤 기록이 경보가 됐나요? | 원본 이벤트에서 규칙의 조건에 해당하는 필드를 찾습니다. 모든 이벤트가 경보를 만들지는 않습니다. |
| 왜 한 사건으로 묶였나요? | 시간 순서와 공통 자산을 대조하고, 함께 묶인 이유가 약한 경보를 따로 표시합니다. |
| 대응 근거가 충분한가요? | 플레이북 미리보기에서 예상 단계를 읽고 사람이 추가로 확인할 조건을 적습니다. 미리보기만으로 실제 조치가 끝난 것은 아닙니다. |

FAC·LAC·KSC 결과 파일은 먼저 미리 보고 필요한 범위만 수동으로 가져올 수 있습니다. 자동 반입은 기본적으로 꺼져 있습니다. 설치본별로 대기가 늘었는지, 멈췄는지, 회복됐는지를 나눠 보세요.

[구성과 데이터 흐름](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/ARCHITECTURE.md) · [입력 자료](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/DATA_SOURCES.md) · [기능별 상태](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/FEATURE_INVENTORY.md) · [플레이북](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/PLAYBOOKS.md)

## 3. 수업 한 회 진행하기

Academy는 24단원과 8단계로 구성됩니다. 강사 평가와 진도 복원을 지원하며 교육 레벨이 운영 권한을 부여하지 않습니다.

1. **예측** — 학생은 합성 사례에서 기대하는 경보와 오탐 가능성을 먼저 기록합니다.
2. **대조** — 사건을 재생한 뒤 같은 자료와 시간 범위를 유지하고 규칙 한 가지의 차이만 비교합니다. Sigma 변환은 일부 범위만 지원하므로 변환되지 않은 조건을 표시하세요.
3. **설명** — 학생은 바뀐 경보, 변하지 않은 근거, 아직 판단할 수 없는 항목을 한 줄씩 제출합니다. 실제 개인정보가 담긴 로그는 제출하지 않습니다.
4. **평가** — 강사는 결론을 뒷받침하는 원본 근거를 찾을 수 있는지, 확인하지 않은 내용을 구별했는지 봅니다. 다음 시간에는 진도가 복구되는지 확인합니다.

## 4. 시험 결과를 읽는 법

| v1.5.0 공개 기록 | 해석할 수 있는 범위 |
| --- | --- |
| Ubuntu 22.04와 24.04에서 각각 965건 통과 | 두 환경의 회귀 결과입니다. 환경 간 중복 시험을 합산하지 않습니다. |
| 실제 Wazuh에 합성 입력을 보내 경보 436건과 원본 이벤트 362,625건을 DB와 대조 | 해당 갱신 환경에서 반입 오류와 중복 식별자는 0건이었습니다. 현장 탐지율은 알 수 없습니다. |
| 2,000 EPS 시험 두 번에서 WAL 관측 최대 16 MiB | 쓰기 로그 공간을 줄이는 과정에서 합성 100만 건 첫 반입은 이전 후보보다 6.4~8.7% 느려졌습니다. 장기 처리량은 별도 검증이 필요합니다. |

실제 외부 장비와 수업 효과는 추가 확인 대상입니다. 발행 전 후보와 이전 버전 기록을 읽을 때는 날짜와 시험 대상을 확인하세요. STEP 10 AI 에이전트 연동은 이 판에 포함되지 않습니다.

[최종 시험과 후보 비교](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/VERIFICATION.md) · [남은 검증](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/TO_VERIFY.md) · [변경 기록](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/CHANGELOG.md) · [로드맵](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/ROADMAP.md)
