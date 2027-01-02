[English](README.en.md)　/　**HackNyang**　/　정식판

## SOC · Sentinel · Ubuntu 22.04 / 24.04

**경보의 출처를 찾아 같은 증거로 탐지 규칙을 비교합니다.**

24단원 과정에서 사건을 재생하고 규칙을 바꾼 뒤 오탐이 달라진 이유를 설명하세요.

[설치·사용](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/19faed91dd7f088cc61670385df8329c3b2ba9d9/README.md) · [검증](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/19faed91dd7f088cc61670385df8329c3b2ba9d9/VERIFICATION.md) · [개발 기록](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/19faed91dd7f088cc61670385df8329c3b2ba9d9/CHANGELOG.md) · [계획·남은 검증](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/19faed91dd7f088cc61670385df8329c3b2ba9d9/docs/ROADMAP.md)

<details>
<summary>화면 보기 · SOC · Sentinel · v1.5.0</summary>

![SOC · Sentinel — 경보의 출처를 찾아 같은 증거로 탐지 규칙을 비교합니다.](docs/screenshots/readme/dashboard.png)

</details>

### 설치와 다운로드

격리 서버에 압축을 풀고 빠른 시작의 설치 절차를 따른 뒤 scripts/verify_install.sh로 점검합니다.

#### [v1.5.0](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.0) · 2027-01-01 UTC

- [hacknyang-soc-sentinel-1.5.0.tar.gz](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/download/v1.5.0/hacknyang-soc-sentinel-1.5.0.tar.gz)  
  SHA-256 `e0021ca21fef015de3dae8196d52a3bedbeadd7818d182bd85991d44ea155796`

[SHA256SUMS](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/download/v1.5.0/SHA256SUMS)

실행 전 파일별 SHA-256을 위 GitHub 릴리스 값과 대조하세요.

### 확인한 범위와 한계

Ubuntu 두 판에서 각각 965건 통과. 합성 자료 100만 건 첫 반입이 이전 후보보다 6.4~8.7% 느려졌습니다. 장기 처리율은 미확인입니다.

위 근거는 링크한 발행판 기준입니다. 아래에는 기본 브랜치의 상세 사용법과 이전 판의 기록이 포함될 수 있습니다.
