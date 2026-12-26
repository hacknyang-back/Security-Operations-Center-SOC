# Sentinel (센티넬) 마스코트 출처 / mascot provenance

| | |
|---|---|
| 원본 | 핵냥 홈페이지(https://hacknyang-back.github.io/)의 `img/face/sentinel.webp`, Sentinel 카드에 쓰는 그림. 2026-12-26에 그대로 받아 `assets/brand/sentinel-card.webp`로 둔다. 홈페이지는 프로젝트 소유자가 준 냥이 사무실 그림에서 자른 것이다. |
| 모습 | 레이더 눈이 비치는 분홍 고글을 쓰고 경광등과 모니터를 든 고양이 |
| 만든 방법 | `python3 scripts/brand_crop.py`가 홈페이지와 같은 굵기와 색(`#ff4fa3`, `#3b2519`)의 둥근 테두리를 두르고 줄인다. 고양이를 다시 그리거나 색을 바꾸지 않는다. |
| 브라우저 탭 | 작게 보여도 알아보도록 얼굴을 가까이 잡는다. 그 범위가 원본 위로 4px 넘어가 맨 윗줄 픽셀을 늘려 채운다. |
| 이전 | v1.3.0까지는 분홍 귀의 로봇 고양이(`soc-sentinel-card.png`에서 자른 그림)를 썼다. 옛 파일은 지웠다(v1.3.0 태그에 남아 있다). |

## 파일

| 파일 | 크기 | SHA-256 | 쓰는 곳 |
|---|---|---|---|
| `assets/brand/sentinel-card.webp` | 300×300, 사각 | `99d0340fa8fd9852f701f106505548b1930c389a01299bd129f92123baaee41f` | 아래 모두의 원본 |
| `web/static/brand/sentinel-96.png` | 96×96, 둥근 카드 | `af61b2d324f03a55bead30297a31b71cadc5747336108aae958442b9ce2cfcbb` | 메뉴, 사건 보고서, README 끝 |
| `web/static/brand/sentinel-384.png` | 384×384, 둥근 카드 | `d5aa0616dd7f73f01714a84a1b473120577cee49bffaf6aab0abe7ffc421129e` | 로그인, 보안 개요 카드 |
| `web/static/favicon.png` | 64×64, 얼굴 가까이 | `81db3fc67e50f698cdae452b11de830c21327a6efbce84dd9639abd5e9640643` | 브라우저 탭 |
| `web/static/brand/apple-touch-icon.png` | 180×180, 테두리 없는 사각 | `3b67301324a0899a1a96084ea758cbf60b2af4fcc1a25eed5e0a8f1a22942f2b` | 휴대폰 홈 화면 |
| `assets/brand/sentinel.png` | 352×352, 둥근 카드 | `5440133c7071602c7fe3b0f9eaf44a82ba93093268c70da764247e405e1796d3` | README 머리 |
