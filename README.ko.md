# HackNyang SOC · Sentinel · 센티넬

**경보의 출처를 찾아 같은 증거로 탐지 규칙을 비교합니다.**

[다운로드 v1.5.1](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.1)　·　Ubuntu 22.04 / 24.04　·　[처음으로](README.md)　·　[English](README.en.md)

**빠른 시작**　격리 서버에 압축을 풀고 [설치 절차](docs/INSTALL.md)를 따른 뒤 scripts/verify_install.sh로 점검합니다.

24단원 과정에서 사건을 재생하고 규칙을 바꾼 뒤 오탐이 달라진 이유를 설명하세요.

<p align="center"><img src="docs/screenshots/readme/dashboard.png" width="620" alt="HackNyang SOC · Sentinel · 센티넬 — 경보의 출처를 찾아 같은 증거로 탐지 규칙을 비교합니다."></p>

[수업·운영 상세 안내](docs/SENTINEL_GUIDE.ko.md)

<details>
<summary><strong>설치 파일과 SHA-256</strong></summary>

#### [v1.5.1](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.1) · 2027-01-03

- [hacknyang-soc-sentinel-1.5.1.tar.gz](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/download/v1.5.1/hacknyang-soc-sentinel-1.5.1.tar.gz)

[SHA256SUMS](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/download/v1.5.1/SHA256SUMS)

두 파일을 한 폴더에 받아 `sha256sum -c SHA256SUMS`로 대조하세요. 같은 값이 릴리스 글에도 있습니다.

</details>

<details>
<summary><strong>검증 결과와 한계 · 개발 기록</strong></summary>

Ubuntu 22.04에서 1,029건 통과. 진짜 SSH 경보 순서로 만든 공격 30번에서 드문 시도와 분산 시도 규칙이 모두 울렸습니다(v1.5.0은 0번). Ubuntu 24.04와 실제 설치본에서는 이번 판을 아직 확인하지 않았습니다.

[설치·사용](docs/INSTALL.md) · [검증](VERIFICATION.md) · [개발 기록](CHANGELOG.md) · [계획·남은 검증](docs/ROADMAP.md)

</details>
