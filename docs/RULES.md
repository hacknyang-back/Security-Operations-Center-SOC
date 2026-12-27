# SOC Sentinel이 지키는 규칙

[README](../README.md) · [고친 약점에서 배우기](SECURITY_LESSONS.md) · [개발](DEVELOPMENT.md) · [정한 것](DECISIONS.md)

로그가 몰리고, 끊기고, 섞여 들어오고, 프로그램이 도중에 꺼져도 어기지 않으려는 규칙이다. 1.4.0에서 코드와 문서에 흩어져 있던 것을 모았다. 규칙마다 그것을 깨 보려는 시험이 있다. **막지 못하고 알리기만 하는 것**은 아래에 따로 적었다.

탐지는 두 부분이 나눠 맡는다. 로그 한 줄을 보고 경보를 울리는 것은 **Wazuh의 규칙**이다. 그 경보와 로그를 받아서 저장하고, 사건으로 묶고, 증거를 붙이고, 찾게 하고, 대응하는 것이 **이 제품의 코드**다. 이 문서는 뒤쪽의 규칙이다.

## 1. 언제나 지키는 것

| 번호 | 규칙 | 맡은 코드 | 깨 보는 시험 |
| --- | --- | --- | --- |
| R1-1 | 받은 줄은 한 번만, 빠짐없이 저장한다. 읽은 자리와 저장한 로그는 한 트랜잭션에 함께 남는다 | `soc/ingest.py` | `test_soc_model.py`, `test_ingest_recovery.py` |
| R1-2 | 잃었거나 읽지 못한 구간은 엔진 상태 화면의 "수집 오류"에 남는다. 파일이 잘린 것은 크기뿐 아니라 읽은 자리 앞의 내용으로도 알아챈다 | `soc/ingest.py` | 〃 |
| R1-3 | 깨진 줄과 끝없이 긴 줄은 한 번만 적고 건너뛴다. 뒤의 줄을 막지 않는다 | `soc/ingest.py` | 〃 |
| R2-1 | 수집이 멈췄거나 밀렸거나, 로그가 한 시간 넘게 오지 않거나, 빠진 구간이 있거나, Manager에 닿지 않거나, 상관분석이 밀렸으면 어느 화면도 "이상 없음"이라고 하지 않는다 | `soc/webcore.py topbar_health` | `test_web.py`, 모델 |
| R2-2 | 비어 있는 화면은 "공격 없음"이 아니라 왜 비었는지를 말한다 | `web/templates/_macros.html unsure` | `test_web.py` |
| R2-4 | 꾸준히 로그를 보내던 노드가 한 시간 넘게 조용하면 끊긴 지 이레가 될 때까지 계속 말한다 | `soc/store.py silent_nodes` | `test_web.py` |
| R2-3 | 다 나았으면 이상이 있다고 하지 않는다 | 〃 | 모델 |
| R3-1 | 공격 하나는 열린 사건 하나다. 증거는 그 공격의 줄 전부이고, 남의 줄은 섞이지 않는다 | `soc/correlate.py`, `soc/related.py` | 채점표(`tests/scorecard.py`), 모델 |
| R3-2 | 늦게 오거나, 순서가 바뀌거나, 두 번 온 로그 때문에 결과가 달라지지 않는다 | 〃 | 〃 |
| R3-3 | 같은 계정 이름이나 같은 사설 주소만으로는 노드 둘을 한 사건으로 묶지 않는다 | 〃 | 채점표, `test_related.py` |
| R4-1 | 승인 없이 대응이 나가지 않는다. 요청한 사람은 다른 승인자가 있으면 스스로 승인하지 못한다 | `soc/soar.py` | `test_self_approval.py`, 모델 |
| R4-2 | 승인한 것과 실행되는 것이 같다. 다르면 실행하지 않는다 | 〃 | `test_soar.py`, `test_hardening.py`, 모델 |
| R4-3 | 같은 노드에서 같은 주소를, 앞의 차단이 풀린 것을 보기 전에 다시 차단하지 않는다 | `_claim` | `test_soar.py`, 모델 |
| R4-4 | 모든 차단은 풀린 것을 확인했거나, 확인하지 못했다고 알린다. 실행이 중지되거나 콘솔이 꺼졌다 켜져도 같다 | `watch_unblocks` | 〃 |
| R4-5 | 보냈는지 모르는 명령은 "결과를 모름"이다. 성공이라고 하지 않고 다시 보내지도 않는다 | `_claim`, `mark_interrupted` | 〃 |
| R5 | 꺼진 콘솔이 하던 실행은 "실행 중"으로 남지 않는다 | `mark_interrupted`, `close_orphans` | 모델 |
| R6-1 | viewer가 글자를 찾거나 거르면 가린 사본에서만 찾는다. 결과, 순서, 개수가 가려진 값에 따라 달라지지 않는다. 답은 0.25초 단위로 맞춰 내보낸다 | `soc/maskcheck.py`, `soc/web.py even_time` | `test_viewer_secrecy.py`, `test_maskcheck.py`, `test_web.py` |
| R6-2 | 가리지 않은 글에서 계산한 값(로그 고유 번호, SHA-256)도 viewer에게 주지 않는다. 맞는지 대조할 수 있으면 준 것과 같다. viewer의 화면에서 로그는 `n:줄 번호`로 불린다 | `soc/store.py public_uid` | `test_web.py`, `test_viewer_secrecy.py` |
| R6-3 | 사람이 적은 글(제목, 메모, 억제 까닭)에 비밀번호가 들어 있어도 viewer에게는 가려진다. 칸마다 가리지 않고 화면으로 나가는 마지막 자리에서 한꺼번에 가린다 | `soc/webcore.py _show` | `test_web.py` |
| R7-1 | 로그의 내용은 화면의 태그, 속성, 링크가 되지 않는다. 내려받는 보고서와 CSV도 같다 | 템플릿의 자동 이스케이프, CSP | `test_web.py` |
| R7-2 | 로그의 내용은 명령이 되지 않는다. 명령에 들어가는 것은 형식을 확인한 노드 번호와 IP 주소뿐이다 | `protected_reason`, `check_params` | `test_hardening.py` |
| R7-3 | 로그의 내용은 AI에게 하는 지시가 되지 않는다. 믿을 수 없는 글을 담는 칸을 로그가 닫지 못한다. AI는 대응을 실행할 수 없다 | `soc/ai.py` | `test_security.py`, `test_hardening.py` |

## 2. 막지 못하는 것

**막는다고 하지 않는다.** 아는 만큼 말하는 것까지가 제품의 일이다.

- **수집기가 한 번도 보지 못한 줄.** 두 번 읽는 사이(보통 1초 안)에 쓰였다가 지워진 줄은 있었는지조차 알 수 없다. 읽은 적이 있는 파일이 잘린 것은 알아챈다.
- **무엇인지 알아볼 수 없는 파일.** 첫머리가 같은 글자로만 채워진 파일은 어느 날의 것인지 알 수 없다. 짐작해서 건너뛰지 않고 처음부터 다시 읽는다(이미 저장한 로그는 번호로 걸러진다).
- **공격과 겉모습이 같은 정상.** 비밀번호를 여러 번 틀린 직원, 새로 연결한 서버, 열쇠를 바꾸는 날의 자동 작업은 로그만 보면 공격과 같다. 사건으로 올리고 사람이 닫는다. 몇 건이나 되는지는 채점표에 있다.
- **관리자가 정상으로 하는 일과 똑같은 공격.** 훔친 열쇠로 한 번에 들어온 로그인은 정상 로그인과 구별되지 않는다.
- **Wazuh가 경보를 내지 않은 공격.** 상관분석은 Wazuh의 경보에서 시작한다. 제품은 경보가 된 것만 사건으로 만든다.
- **방화벽이 정말 막고 풀었는지.** 노드가 보내는 적용·해제 경보로 확인한다. 노드가 거짓말을 하거나 경보를 보내지 않으면 "확인하지 못함"이라고 한다.

## 3. 어떻게 깨 보나

| 판 | 명령 | 걸리는 시간 |
| --- | --- | --- |
| 짧은 판(시험할 때마다) | `python -m pytest tests/test_soc_model.py tests/test_stories.py tests/test_viewer_secrecy.py` | 약 1분 |
| 긴 판(발행 전) | `python -m tests.soc_model --minutes 50 --workers 4 --seed 1 --out broken/` | 정한 만큼 |
| 깨진 이야기 다시 돌리기 | `python -m tests.soc_model --replay tests/broken/crash-after-sending.json` | 1초 |
| 채점표 | `python tests/scorecard.py --n 3000 --json 결과.json`, 두 판을 견줄 때는 `--table 옛판.json 새판.json` | 이야기 3,000개에 몇 분 |
| 진짜 Wazuh | `scripts/verify_detection.py`, `scripts/verify_counts.py` (설치한 서버에서) | 몇 분 |

**장애 모델**([tests/soc_model.py](../tests/soc_model.py))은 진짜 수집기, 상관분석, 대응 코드에 가짜 시계, 가짜 Wazuh, 가짜 방화벽을 물린다. 그리고 이야기를 지어낸다. 공격과 평소 로그가 오고, 그 사이에 로그 파일이 잘리거나 날이 바뀌고, 수집기와 콘솔이 SQL 몇 번째에서 강제로 끝나고, DB가 잠기거나 디스크가 가득 차고, Wazuh API가 끊기거나 답을 잃어버리고, 보내는 도중에 다른 사람이 승인하거나 취소한다. 디스크가 가득 차는 것과 DB 잠김은 SQLite가 내는 오류를 흉내 낸 것이다. 정말 가득 찬 디스크는 발행 전에 작은 임시 파일시스템으로 한 번 더 본다([evidence/release-1.4.0/check/fulldisk.py](../evidence/release-1.4.0/check/fulldisk.py)). 한 걸음마다 위 규칙을 센다.

규칙이 깨지면 이야기를 가장 짧게 줄여 파일로 남긴다. 한 번 깨졌던 것은 [tests/broken/](../tests/broken)에 있고, 시험할 때마다 다시 돈다.

**시험을 시험한다.** 안전장치를 하나씩 빼고 같은 이야기를 돌려 모델이 정말 알아채는지 본다(`test_soc_model.py`의 `test_without_…`). 아무것도 잡지 못하는 시험은 늘 통과하기 때문이다.

**가려진 값**은 다른 방법으로 본다. 가려지는 값만 다르고 나머지는 똑같은 두 세상을 만들어 viewer로 같은 것을 묻는다. 답이 하나라도 다르면 그 질문으로 값을 알아낼 수 있다는 뜻이다([tests/test_viewer_secrecy.py](../tests/test_viewer_secrecy.py)).
