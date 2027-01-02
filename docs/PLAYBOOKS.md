# Playbooks — HackNyang SOC Sentinel SOAR

플레이북 형식과 실행기의 동작을 `soc/soar.py`와 `soc/routes/respond.py`에서 읽어 정리했다. 기준일 2026-12-10.

상태:

| 항목 | 상태 |
|---|---|
| YAML 정의·검증, 실행 상태 머신, 승인(해시 일치), 보호 대상 차단, 중복 실행 잠금, 재시작 시 `interrupted` | **IMPLEMENTED** (자동 테스트) |
| `pb-enrich-notify` 자동 실행 | **IMPLEMENTED** (Fixture 데이터로 테스트. 실제 Wazuh 연동 검증 전) |
| `wazuh.ar.firewall_drop` 실제 차단, 규칙 651·652 관측, timeout 자동 해제 | **BLOCKED** (Wazuh Manager와 Linux 에이전트 필요) |

SOAR는 범용 원격 셸이 아니다. 레지스트리(`ACTIONS`)에 등록된 Action만 실행한다.

## 1. 파일 위치와 로딩

- 기본 제공: `<코드>/playbooks/*.yaml` (설치 후 `/opt/hacknyang-soc/playbooks`, root 소유).
- 사용자 정의: `data_dir/playbooks/*.yaml`. 화면에서 저장하려면 admin 권한이 필요하다(`POST /playbooks/save`). 검증에 실패하면 저장하지 않는다. 기본 제공과 같은 id로는 저장할 수 없다.
- `load_playbooks`는 호출할 때마다 두 디렉터리를 이름순으로 다시 읽는다. 캐시는 없다. 검증 오류는 플레이북의 `_errors`에 담기고, 오류가 있는 플레이북은 실행할 수 없다. 두 디렉터리에 같은 id가 있으면 나중에 읽은 사용자 정의 쪽이 남는다(화면 저장은 이 경우를 막는다).
- 실행을 요청하면 그 시점의 정의가 `playbook_runs.definition`에 JSON으로 복사된다. 이후 실행은 이 사본으로 한다. 요청 뒤에 YAML을 고쳐도 진행 중인 실행에는 영향이 없다.

## 2. YAML 형식

```yaml
id: pb-example
name: 표시 이름
description: 설명
trigger:
  on: manual                      # 또는 incident_created (+ when: {incident.source: correlation})
target: [agent_id, src_ip]        # 화면 표시용
steps:
  - id: enrich
    action: enrich.search
    params: {window_minutes: 30, by: [ip, user]}
  - id: approval
    type: approval
  - id: block
    action: wazuh.ar.firewall_drop
    params: {agent_id: "{{ target.agent_id }}", src_ip: "{{ target.src_ip }}"}
    when: {incident.severity: [high, critical]}
    retries: 1
```

| 키 | `validate()`가 검사하는 것 | 의미 |
|---|---|---|
| `id` | 필수. `^[a-z0-9][a-z0-9-]{2,40}$`(소문자·숫자·하이픈, 3~41자) | 플레이북 식별자. 사용자 플레이북의 파일 이름이 된다 |
| `name` | 검사 없음 | 표시 이름. 없으면 id를 쓴다 |
| `description` | 검사 없음 | 설명 |
| `trigger.on` | 없거나 `manual` 또는 `incident_created` | 시작 방식. 없으면 수동 |
| `trigger.when` | 검사 없음 | 자동 시작 조건(4절의 `when`과 같은 형식, 범위는 `incident`만) |
| `target` | 검사 없음 | 필요한 대상 이름 목록. 화면에 "대상 필요"로만 쓰인다. 실행기는 읽지 않는다 |
| `steps` | 필수. 비어 있지 않은 목록 | 순서대로 실행 |
| `steps[].id` | 필수, 플레이북 안에서 유일 | 단계 식별자 |
| `steps[].type` | `approval`이면 승인 단계. 이 단계에는 `action`이 필요 없다 | 사람의 승인을 기다린다 |
| `steps[].action` | 승인 단계가 아니면 필수. `ACTIONS`에 등록된 이름이어야 한다 | 실행할 Action |
| `steps[].params` | 키가 Action 스키마에 있어야 한다. 값은 실행 시점에 검사 | Action 입력 |
| `steps[].when` | 검사 없음 | 조건이 맞지 않으면 단계를 `skipped`로 넘긴다 |
| `steps[].retries` | 검사 없음 | 실행 예외 시 재시도 횟수. 2를 넘겨도 2로 자른다 |

그 밖의 검증 규칙:

- `permission`이 `approval`인 Action은 **그 앞에** `type: approval` 단계가 있어야 한다. 없으면 정의가 무효다.
- 등록되지 않은 Action 이름은 무효다.
- 실행기는 단계별 `verify_timeout`(초) 키도 읽어 Action 기본값을 덮어쓴다. 검증 대상은 아니다.

### YAML 1.1의 `on` 키

PyYAML(`yaml.safe_load`)은 YAML 1.1 규칙대로 따옴표 없는 `on`을 불리언 `True`로 읽는다. 그래서 `trigger: {on: manual}`은 `{True: "manual"}`이 된다. `validate()`가 `trigger`에 `True` 키가 있으면 `"on"`으로 옮겨 준다. 기본 제공 플레이북 둘 다 따옴표 없는 `on:`을 쓰고 이 정규화에 기대고 있다. `"on":`처럼 따옴표를 붙여도 된다. 정규화는 읽은 값에만 적용되고 저장된 파일은 그대로다.

## 3. 자리표시자

`params` 안의 문자열(목록·객체 안쪽 포함)에서 `{{ 경로 }}`를 값으로 바꾼다. 표현식 평가는 없다.

- 형식: `\{\{\s*([a-z_.0-9]+)\s*\}\}`. 소문자·숫자·밑줄·점만 쓴다.
- 범위: `target.<키>`(요청 때 지정한 대상. 현재 라우트가 받는 키는 `agent_id`, `src_ip`), `incident.<컬럼>`(`incidents` 행. 예: `incident.id`, `incident.title`, `incident.severity`), `run.id`.
- 값이 없으면 단계가 실패한다("자리표시자 값을 찾을 수 없음"). 실행도 `failed`로 끝난다.
- 치환 결과는 문자열이다. 치환 뒤 Action 스키마로 다시 검사한다(`check_params`).

## 4. 조건(`when`)

`{경로: 값}` 또는 `{경로: [값, …]}` 형식이다. 모든 항목이 맞아야 실행한다(AND). 비교는 단순 일치다.

- 단계의 `when` 범위: `target`, `incident`, `run`.
- `trigger.when` 범위: `incident`만.
- 승인 단계가 `when`으로 건너뛰어져 승인된 적이 없으면, 뒤의 승인 필요 Action은 "승인 없이 실행할 수 없는 Action"으로 실패한다.

## 5. Action 레지스트리

`soc/soar.py`의 `ACTIONS`. 각 Action은 대상, 예상 효과, 권한, 가역성, 실행 방법, 검증, 롤백, 입력 스키마를 선언한다. 화면 `/integrations`와 `/playbooks`가 이 값을 그대로 보여 준다.

| Action | 대상 | 예상 효과 | 권한 | 가역성 | 실행 방법 | 검증(제한 시간) | 롤백 |
|---|---|---|---|---|---|---|---|
| `enrich.search` | incident | 사건에 증거 스냅샷 추가(읽기 위주) | auto | 해당 없음(조회·기록) | `soc/related.py`가 `events.db`에서 노드·시간·주소로 고름 → `evidence` 스냅샷 | 증거 건수 증가 확인(5초) | - |
| `notify.note` | incident | 사건 타임라인에 메모 기록 | auto | 해당 없음 | `timeline` 기록 | 없음 | - |
| `incident.update` | incident | 사건 상태를 investigating/contained로 변경 | auto | 수동으로 되돌릴 수 있음 | `incidents` 상태 전이 | 없음 | - |
| `wazuh.ar.firewall_drop` | agent | 대상 에이전트의 호스트 방화벽에서 `src_ip`를 DROP. timeout 뒤 에이전트(execd)가 자동 해제 | **approval** | 가역(timeout 자동 해제) | Wazuh Server API `PUT /active-response`(대응 전용 RBAC 계정) | 대상 에이전트의 규칙 651 경보 관측(90초). 명령을 받은 기록이고 방화벽의 결과는 아니다 | timeout 만료 시 자동 해제 → 규칙 652 경보로 확인(`wazuh.ar.await_unblock`) |
| `wazuh.ar.await_unblock` | agent | 변경 없음(관측만) | auto | 해당 없음 | `events.db`에서 규칙 652 경보 대기 | 규칙 652 경보 관측(300초) | - |

입력 스키마(`check_params`): 스키마에 없는 키는 거부하고 기본값을 채운다.

| Action | 입력 | 타입·제약 |
|---|---|---|
| `enrich.search` | `window_minutes` | int, 기본 30, 1~1440 |
| | `by` | list, 기본 `[ip, user]`, 허용 값 `ip`·`user`·`host` |
| | `limit` | int, 기본 50, 1~200 |
| `notify.note` | `message` | str, 필수(2000자까지 기록) |
| `incident.update` | `status` | str, 필수, `investigating` 또는 `contained` |
| `wazuh.ar.firewall_drop`, `wazuh.ar.await_unblock` | `agent_id` | str, 필수, `^\d{3,}$` |
| | `src_ip` | ip, 필수(`ipaddress`로 정규화) |

Action별 동작:

- **`enrich.search`**: 사건의 근거 로그 하나하나의 **앞뒤 N분**에서, 아래 이유 가운데 하나가 있는 로그만 `limit`건까지 증거로 추가한다. 이름만 같은 다른 노드의 로그는 붙이지 않는다(v1.1.2까지는 붙었다, `docs/DECISIONS.md` 31번).

  | `by` | 이유(증거 메모에 적힌다) | 무엇을 붙이나 |
  |---|---|---|
  | `ip` | 같은 상대 주소 | 사건의 상대 주소와 주고받은 로그. 노드를 가리지 않는다. 우리 노드의 주소나 바깥 목적지면 경보만 |
  | `ip` | 침입한 노드에서 이어진 접속 | 침입 증거가 있는 노드의 주소에서 다른 노드로 들어간 로그인 성공과, 거기서 또 이어진 것(세 단계까지) |
  | `ip` | 먼저 들어온 로그인 | 공격의 출발지가 우리 노드일 때 그 노드에 앞서 들어온 로그인 성공 |
  | `user` | 같은 노드의 같은 계정 | 그 노드 안에서 같은 계정(srcuser, dstuser)의 로그 |
  | `host` | 같은 노드 | 그 노드의 모든 로그 |

  노드는 에이전트 번호로, 에이전트 없는 Syslog 장비는 보낸 주소로 가른다. `127.0.0.1`은 노드마다 다른 주소로 본다. 많으면 공격의 길에 있는 로그인 성공, 레벨 7 이상, 나머지 순으로, 노드를 돌아가며 고르게 고른다. 실행 결과에 고른 수, 조회를 다 못 했으면 그 사실, 이름만 같아 붙이지 않은 다른 노드의 기록 수가 나온다. `test=1` 데이터는 검색되지 않는다. 검증은 증거 건수가 `이전 + 추가` 이상인지 본다.
- **`notify.note`**: 타임라인에 `response` 유형으로 메시지를 남긴다. 외부로 알림을 보내는 채널은 코드에 없다.
- **`incident.update`**: `incidents.set_status`로 상태를 바꾼다. 사유는 `플레이북 실행 #<id>`.
- **`wazuh.ar.firewall_drop`**: 실행 직전에 보호 대상을 다시 검사한다. 폴러가 가진 목록에서 대상 에이전트가 `active`인지 확인한다. 그다음 `PUT /active-response?agents_list=<agent_id>`를 부른다. 본문은 `command`(설정 `soar.firewall_drop_command`, 기본 `firewall-drop180`)와 `alert`(`data.srcip`, `rule.id=100900`, 설명에 실행 번호)다. 응답에 `requested_at`과 `owner: hnsoc-soar`를 남긴다. 검증은 `ev.events`에서 같은 에이전트의 `rule_id=651` 경보 중 요청 시각 2초 전 이후이고 원문 JSON에 `"<src_ip>"`가 문자열 값 전체로 들어 있는 것을 찾는다(`10.0.0.1`이 `10.0.0.10`에 걸리지 않는다). 100900번 규칙은 일부러 만들지 않았다 — 로그로는 이 대응을 일으킬 수 없다. 찾으면 그 경보를 증거로 추가한다.
- **`wazuh.ar.await_unblock`**: 같은 실행에서 성공한 `wazuh.ar.firewall_drop` 단계의 `requested_at`을 가져와, 같은 조건으로 `rule_id=652` 경보를 기다린다. 엔진에는 아무것도 요청하지 않는다.

명령 이름 `firewall-drop180`, 규칙 651·652가 실제로 이 경로로 관측되는지, timeout 뒤 자동 해제는 모두 실제 Wazuh 연동 검증 전이다. `deploy/wazuh/apply-lab-config.sh`의 timeout(기본 180초)을 바꾸면 `soar.firewall_drop_command`도 맞춰 바꿔야 한다.

### 실행할 수 없는 것(`FORBIDDEN`)

레지스트리에 없으므로 실행 경로 자체가 없다. 코드의 목록은 문서화용이다.

- 관리 경로(Manager·SOC·게이트웨이·보호 목록) 차단
- 임의 셸 명령
- 증거 원본 수정·삭제
- 실험 범위 밖 대상

## 6. 실행 상태 머신

```text
pending → running → waiting_approval → running → verifying → running → … → succeeded
                          |                          |
                          +→ cancelled(거부·중지)      +→ failed(검증 실패) / cancelled(검증 중 중지)
서비스 재시작: pending · running · verifying → interrupted
```

실행(`playbook_runs.status`):

| 상태 | 되는 때 |
|---|---|
| `pending` | 실행 요청이 기록된 직후 |
| `running` | 실행기가 단계를 처리하는 중. 승인 뒤, 검증 성공 뒤에도 이 상태로 돌아온다 |
| `waiting_approval` | `type: approval` 단계에 도달해 멈춘 상태 |
| `verifying` | 검증 함수가 있는 Action을 실행한 뒤 독립 기록을 확인하는 중(차단은 대상이 명령을 받은 기록) |
| `succeeded` | 모든 단계가 `succeeded` 또는 `skipped`로 끝남 |
| `failed` | 입력 검사 실패, Action 예외(재시도 소진), 검증 시간 초과, 승인 없는 승인 필요 Action, 무결성 검사 실패, 실행기 자체 오류 |
| `cancelled` | 사용자 중지 또는 승인 거부 |
| `interrupted` | 서비스 재시작으로 중단 |

단계(`run_steps.status`): `pending`, `running`, `waiting_approval`, `verifying`, `succeeded`, `failed`, `skipped`, `cancelled`.

단계 처리 순서(`execute`):

1. 이미 `succeeded`나 `skipped`인 단계는 넘어간다(승인 뒤 이어서 실행할 때).
2. 중지 요청이 있으면 `cancelled`로 끝낸다.
3. `when`이 맞지 않으면 `skipped`.
4. 승인 단계면 `waiting_approval`로 바꾸고 멈춘다.
5. 승인 필요 Action인데 `approved_by`가 비어 있으면 `failed`.
6. 자리표시자를 채우고 스키마로 검사한 입력을 `run_steps.request`에 기록한다.
7. Action을 실행한다. 단계에 `retries`가 있으면 예외가 났을 때 2초 뒤 재시도한다(최대 2회, 기본 0회). "서버 측 차단" 오류와, 요청을 보낸 뒤 응답을 받지 못한 경우(대상에서 실행됐을 수 있음)는 재시도하지 않는다.
8. 검증 함수가 있으면 `verifying`으로 바꾸고 2초마다 확인한다. 제한 시간 안에 확인되면 `succeeded`, 아니면 단계와 실행이 `failed`다.

**API 성공은 대응 성공이 아니다.** 검증 함수가 독립 관측을 찾은 경우에만 단계가 `succeeded`가 된다. 차단의 독립 관측은 규칙 651(Windows는 657) 경보이고, 에이전트가 명령을 받았다는 기록이다. Wazuh 4.14의 `firewall-drop`은 받은 명령을 먼저 적고 그다음 `iptables`를 부르므로, 실제로 막혔는지는 대상에서 `sudo iptables -S INPUT`과 접속으로 확인한다.

실행이 `succeeded`가 아닌 상태로 끝났는데 차단 요청이 이미 나갔다면, 타임라인에 "이미 요청된 차단은 timeout 만료 전까지 대상에 남아 있을 수 있음"을 덧붙인다(`_finish`). 응답을 받지 못했거나 저장하지 못한 요청, 확인하는 중에 중지한 요청도 여기에 든다.

## 7. 실행 요청, 승인, 중지

| 동작 | 라우트 | 필요한 권한 |
|---|---|---|
| 실행 요청 | `POST /runs` (`playbook`, `incident_id`, `agent_id`, `src_ip`) | `respond`(analyst 이상) |
| 승인 / 거부 | `POST /runs/{id}/approve`, `/reject` (`hash`, `reason`) | `respond` + `responder` 플래그 |
| 중지 | `POST /runs/{id}/cancel` | `respond` |

요청은 사건이 있어야 하고 플레이북에 검증 오류가 없어야 한다. 단계 행을 미리 만든 뒤 실행기 풀(워커 2)에 넘긴다.

### 승인 무결성(내용 해시)

- 요청 때 `params_hash = sha256(JSON([definition, 대상, 대상 문자열]))`을 저장한다(키 정렬).
- 승인 화면은 이 해시를 숨은 필드로 갖고 있다가 승인·거부 요청에 실어 보낸다.
- `approve()`는 두 가지를 확인한다. (1) 화면이 보낸 해시가 저장된 해시와 같다. (2) 저장된 `definition`·`params`·`target`으로 다시 계산한 해시가 저장된 해시와 같다. 하나라도 다르면 승인을 거부한다. 승인·거부·중지가 동시에 들어오면 먼저 상태를 바꾼 하나만 유효하고 나머지는 "다른 사람이 먼저 처리했습니다"로 거부된다.
- 실행기도 시작할 때마다 해시를 다시 계산한다. 다르면 "무결성 검사 실패"로 `failed`다.
- 승인하면 승인자, 해시, 사유가 승인 단계의 `response`와 감사 로그 `soar.approve`에 남는다. 거부하면 실행은 `cancelled`, 남은 단계는 `skipped`가 된다.
- 한계: 해시는 키가 없고 데이터와 같은 행에 있다. 승인한 내용과 실행 내용이 어긋나는 것을 잡는 장치이고, DB를 직접 고칠 수 있는 사람까지 막지는 못한다.
- **요청자와 승인자**: 사람이 요청한 실행은 다른 사람이 승인한다. 승인할 수 있는 다른 활성 계정이 있으면 자기 요청의 승인은 400으로 거절되고 감사 기록 `denied`에 남는다. 다른 승인자가 없으면 본인이 승인할 수 있고, 승인 단계의 `response`와 감사 기록에 `"self": "only"`가, 타임라인에 "요청자 본인"이 남는다. 관리자가 **설정 → 승인 정책**에서 허용했으면 `"self": "setting"`이다. 거부와 중지는 본인도 할 수 있다. 임시 비밀번호를 아직 바꾸지 않은 계정은 승인자로 세지 않는다.

### 보호 대상(`protected_reason`)

`wazuh.ar.*` Action이 든 플레이북은 요청 시점에 대상을 검사한다. `wazuh.ar.firewall_drop`은 실행 직전에 한 번 더 검사한다. 막히면 "서버 측 차단" 오류가 나고 요청 시점 차단은 감사 로그 `soar.blocked`에 남는다.

| 대상 | 막는 조건 |
|---|---|
| 에이전트 | `protected.agents`에 있거나 `000`(Manager 자신) |
| IP | 형식이 IP가 아님 / 루프백·미지정·멀티캐스트·링크로컬 주소 / `protected.ips`에 있음 / `protected.cidrs` 범위 안 / 등록된 에이전트의 주소(폴러 목록 기준) |

`protected`의 코드 기본값은 `agents: ["000"]`, `ips: ["127.0.0.1"]`, `cidrs: []`다. `install.sh`는 웹 바인딩 주소를 `ips`에 더한다. 이와 별도로 Wazuh RBAC에서 대응 계정의 `agent:id:000` 대상 Active Response를 거부하도록 설정한다(`deploy/wazuh/setup-api.sh`, **NOT TESTED**).

### 중복 실행 잠금

`playbook_runs`의 고유 부분 인덱스 `run_lock`이 (플레이북, 사건, 대상)별로 활성 상태(`pending`, `running`, `waiting_approval`, `verifying`) 실행을 하나로 제한한다. 두 번째 요청은 "같은 사건·플레이북·대상의 실행이 이미 진행 중입니다"로 거부된다. 앞의 실행이 끝나면 다시 요청할 수 있다.

### 중지

`cancel()`은 `cancel_requested`를 1로 올린다. `pending`이나 `waiting_approval`이면 바로 `cancelled`가 된다. 실행 중이면 실행기가 다음 단계 앞이나 검증 대기 중에 알아채고 멈춘다. 이미 엔진에 적용된 차단은 제거하지 않는다. 해제는 timeout 만료의 일이다.

### 승인 화면과 저장할 때의 검사

- 승인 화면은 실제로 나갈 입력값을 보여 준다. 승인할 때 값이 정해지지 않으면 승인할 수 없다.
- 그래서 승인이 필요한 Action의 `params`에는 고정된 값이나 `{{ target.* }}`만 쓸 수 있다. 앞 단계의 결과나 사건의 값은 저장할 때 거부한다.
- `when`, `target`, `retries`, `verify_timeout`의 형식도 저장할 때 검사한다. 형식이 틀린 파일은 목록에 오류와 함께 나오고, 다른 플레이북의 자동 실행을 막지 않는다.
- 콘솔 자신의 주소(`web.host`, `web.advertise_ip`)와 에이전트의 주소는 보호 목록에 적지 않아도 차단할 수 없다.

### 재시작 시 interrupted

서비스가 뜰 때 `mark_interrupted`가 `pending`, `running`, `verifying` 실행을 `interrupted`로 바꾼다. 진행 중이던 단계는 `failed`("서비스 재시작으로 중단됨"), 남은 단계는 `skipped`가 된다. 자동으로 다시 실행하지 않는다. 오류 문구는 "대상의 실제 상태를 다시 확인해야 함"이다. `waiting_approval` 실행은 그대로 두며 재시작 뒤에도 승인할 수 있다.

## 8. 자동 시작(`trigger.on: incident_created`)

- 상관분석 루프가 사건을 **새로 만들었을 때** `on_incident_created`가 불린다. 화면에서 수동으로 만든 사건이나 헌팅에서 승격한 사건에서는 불리지 않는다.
- `trigger.when`이 맞고 검증 오류가 없는 플레이북만 요청한다. 요청자는 `automation`이다.
- `wazuh.ar.*` Action이 든 플레이북은 자동으로 시작하지 않는다. 대상은 사람이 지정해야 한다.
- 자동으로 시작한 실행도 승인 단계에서는 멈춘다.

## 9. 기본 제공 플레이북

### pb-enrich-notify — 증거 보강 및 알림

조회와 기록만 하므로 승인 없이 자동으로 돈다. 다른 제품 없이 SOC 단독으로 동작한다.

- 트리거: `incident_created`, 조건 `incident.source: correlation`.

| 단계 | Action | 입력 | 결과 |
|---|---|---|---|
| `enrich` | `enrich.search` | 앞뒤 30분, `by: [ip, user]`, 50건까지 | 노드·시간·주소가 맞는 로그를 증거로 추가하고 건수 증가를 확인(5절) |
| `notify` | `notify.note` | "자동 증거 보강 완료. 분석가 확인 필요 — 사건 #{{ incident.id }} ({{ incident.title }})" | 타임라인에 메모 |

### pb-block-ip — 출발지 IP 시간 제한 차단

- 트리거: `manual`. 대상: `agent_id`, `src_ip`(요청할 때 사람이 지정).

| 단계 | Action | 입력 | 결과 |
|---|---|---|---|
| `enrich` | `enrich.search` | 앞뒤 15분, `by: [ip]`, 30건까지 | 승인자가 볼 증거 보강 |
| `approval` | (승인) | - | `waiting_approval`에서 멈춘다. responder가 해시가 같은 내용을 승인해야 진행 |
| `block` | `wazuh.ar.firewall_drop` | `target.agent_id`, `target.src_ip` | Active Response 요청 → 규칙 651 경보로 명령 수신 확인(90초). 실제 차단은 대상의 방화벽 규칙과 접속으로 확인 |
| `contained` | `incident.update` | `status: contained` | 사건 상태 변경 |
| `await-unblock` | `wazuh.ar.await_unblock` | 같은 대상 | timeout 만료 뒤 규칙 652 경보로 해제 명령 수신 확인(300초) |
| `notify` | `notify.note` | 차단·해제 명령을 받은 기록을 확인했다는 문장 | 타임라인에 메모 |

승인 전 단계에서 실패하거나 거부되면 차단 요청은 나가지 않는다. `block` 검증이 90초 안에 되지 않으면 실행은 `failed`다. 요청이 이미 나갔다면 차단은 대상에 남아 있을 수 있다는 문구가 타임라인에 붙는다. 이 플레이북의 `block` 이후 단계는 **BLOCKED** 상태다(Scenario 01B).

## 10. 기록

- 감사 로그: `playbook.save`, `soar.request`, `soar.blocked`, `soar.approve`, `soar.reject`, `soar.cancel`, `soar.finish`. 요청자·승인자·행위자 유형(`human`/`automation`)이 함께 남는다.
- 사건 타임라인(`type=response`, `ref=run:<id>`): 실행 요청, 승인 대기, 승인·거부, 종료.
- 단계 이력: `run_steps`의 `request`, `response`, `verification`, `error`, 시작·종료 시각. 실행 이력은 지우지 않는다.

## v1.5.0의 시각 편집

기본 제공 플레이북에서 시작하면 새 id를 입력한다. 저장 거부 시 기존 정의와 이력은 유지된다. 편집 화면을 열어 둔 동안 다른 사람이 수정했다면 최신 정의를 다시 열고 조건과 실행 순서를 비교한다. 미리보기 뒤에도 실행 요청·승인·효과 확인은 별도 단계다.

사건의 **대응 미리보기** 또는 대응 메뉴의 **드래그 편집기**를 연다. 분석가 이상은 단계를 끌거나 위·아래 버튼을 키보드로 눌러 옮긴다. 조건은 기존 `when`과 같은 JSON 객체로 편집한다. 예를 들어 `{"incident.severity":"high"}`는 사건의 저장된 심각도를 검사한다. 단계에서 새로 생길 값이나 현장 효과는 미리 확인할 수 없다.

내장 정의를 수정할 때는 다른 ID를 지정한다. 대상과 조건을 확인하고 미리보기에서 변경점, 실패 시 동작과 보호 대상을 확인한다. 저장은 관리자만 가능하며 이전 파일이 달라지거나 10분이 지나면 다시 검토한다. 이전 판을 불러와 다시 미리보기 후 저장할 수 있다. YAML 주석과 서식은 재직렬화 과정에서 달라질 수 있다. 원본은 저장 전에 이력에 보존한다. 48단계 또는 입력 한도 초과, 중복 키, 앵커와 미지원 정의는 편집을 거부한다.

편집과 저장은 실행 요청을 만들지 않는다. 이후 트리거가 설정된 정의에는 기존 실행기 규칙이 적용된다. 실제 요청 시 승인자가 보는 단계별 입력에는 정의에 고정한 대상이 포함될 수 있다. 폼의 대상과 다르면 승인하지 않는다. 승인 후 실행 사본의 해시, 대상 보호와 중복 잠금, 독립 효과 관찰, 미확인 처리와 감사 정책은 기존 실행기를 따른다.
