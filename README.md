# HackNyang SOC · Sentinel · 센티넬

**경보의 출처를 찾아 같은 증거로 탐지 규칙을 비교합니다.**

[다운로드 v1.5.0](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.0)　·　Ubuntu 22.04 / 24.04　·　[한국어](README.ko.md)　·　[English](README.en.md)

**빠른 시작**　격리 서버에 압축을 풀고 [발행판 설치 절차](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/README.md#빠른-시작)를 따른 뒤 scripts/verify_install.sh로 점검합니다.

24단원 과정에서 사건을 재생하고 규칙을 바꾼 뒤 오탐이 달라진 이유를 설명하세요.

<p align="center"><img src="docs/screenshots/readme/dashboard.png" width="620" alt="HackNyang SOC · Sentinel · 센티넬 — 경보의 출처를 찾아 같은 증거로 탐지 규칙을 비교합니다."></p>

[수업·운영 상세 안내](docs/SENTINEL_GUIDE.ko.md) · [English guide](docs/SENTINEL_GUIDE.en.md)

<details>
<summary><strong>설치 파일과 SHA-256</strong></summary>

#### [v1.5.0](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.0) · 2027-01-01 UTC

- [hacknyang-soc-sentinel-1.5.0.tar.gz](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/download/v1.5.0/hacknyang-soc-sentinel-1.5.0.tar.gz)  
  SHA-256 `e0021ca21fef015de3dae8196d52a3bedbeadd7818d182bd85991d44ea155796`

[SHA256SUMS](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/download/v1.5.0/SHA256SUMS)

실행 전 받은 파일의 SHA-256을 위 값과 대조하세요.

</details>

<details>
<summary><strong>검증 결과와 한계 · 개발 기록</strong></summary>

Ubuntu 두 판에서 각각 965건 통과. 합성 자료 100만 건 첫 반입이 이전 후보보다 6.4~8.7% 느려졌습니다. 장기 처리율은 미확인입니다.

[설치·사용](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/19faed91dd7f088cc61670385df8329c3b2ba9d9/README.md) · [검증](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/19faed91dd7f088cc61670385df8329c3b2ba9d9/VERIFICATION.md) · [개발 기록](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/19faed91dd7f088cc61670385df8329c3b2ba9d9/CHANGELOG.md) · [계획·남은 검증](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/19faed91dd7f088cc61670385df8329c3b2ba9d9/docs/ROADMAP.md)

</details>

## 센티넬에서 사건 하나를 따라가기

1. **관제** 화면에서 시간을 정하고 원본 이벤트와 경보 수를 비교합니다.
2. **사건 조사**에서 관련 경보를 열고 어떤 증거가 같은 사건으로 묶였는지 확인합니다.
3. **규칙 비교**에서 동일한 자료로 판단이 달라지는 이유를 설명합니다. 실제 대응 전에는 플레이북을 미리 봅니다.

## 상세 자료

| 필요한 정보 | 문서 |
| --- | --- |
| 실습 준비 | [환경](docs/ENVIRONMENT.md) · [데이터 소스](docs/DATA_SOURCES.md) |
| 기능과 대응 | [기능별 상태](docs/FEATURE_INVENTORY.md) · [플레이북](docs/PLAYBOOKS.md) |
| 시험과 한계 | [테스트 보고서](docs/TEST_REPORT.md) · [남은 확인](docs/TO_VERIFY.md) |
| 개발 이력 | [변경 기록](CHANGELOG.md) · [로드맵](docs/ROADMAP.md) |

## 라이선스와 고지

HackNyang SOC Sentinel은 [Apache License 2.0](LICENSE)으로 배포합니다. 서드파티 구성 요소는 각자의 라이선스를 따르며, 목록과 상표 고지는 [NOTICE](NOTICE)에 있습니다.

- **Wazuh**는 GNU GPL v2로 배포됩니다. 이 저장소는 Wazuh를 포함하거나 재배포하지 않으며, 설치 절차가 Wazuh 공식 저장소에서 Manager와 에이전트를 내려받습니다. HackNyang SOC Sentinel은 Wazuh가 쓴 로그 파일과 Server API를 통해서만 Wazuh와 통신합니다.
- Wazuh, Microsoft Windows·Sysmon, Ubuntu, Claude·Anthropic, MITRE ATT&CK, Suricata 등 이 문서에 나온 이름은 각 소유자의 상표입니다. HackNyang SOC Sentinel은 이들과 제휴·후원 관계가 없습니다.

<div align="center">
  <img src="web/static/brand/sentinel-96.png" width="40" alt=""><br><sub>HackNyang SOC Sentinel · Product design by HackNyang</sub>
</div>
