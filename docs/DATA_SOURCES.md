# 데이터 소스 연결 — HackNyang SOC Sentinel

Sentinel은 로그를 직접 받지 않는다. 모든 로그는 **Wazuh Manager**가 받아 디코딩하고, Sentinel은 Manager가 쓴
`alerts.json`(경보)과 `archives.json`(전체 이벤트)을 읽는다. 따라서 소스를 붙이는 일은 전부 Wazuh 설정이다.

> 상태(2026-12-14): Windows 에이전트(설치·시험 이벤트·방화벽 차단), Syslog(UDP·TCP, 두 장비), 에이전트의 JSON 파일 소스를 실제로 받아
> 파싱·탐지·검색까지 확인했다(`docs/STEP03_REPORT.md`). Syslog·JSON의 내용은 `logger`와 샘플 줄이고 실제 센서·방화벽 장비는 아니다.
> Syslog로 받은 장비는 화면에서 **보낸 주소**가 자산 이름이다(헤더의 호스트 이름은 신뢰하지 않는다). Sysmon은 선택 사양이다(부담은 쟀고 SOC로 받는 것은 확인하지 않았다).

| 소스 | 방법 | 화면에서 보이는 곳 |
|---|---|---|
| Linux 서버 | Wazuh Agent (`deploy/agents/install-linux-agent.sh`) | 자산·에이전트, 데이터 소스(자산×location) |
| Windows | Wazuh Agent (`deploy/agents/install-windows-agent.ps1`) | 같음. `data.win.system.eventID`로 검색 |
| 에이전트를 못 넣는 장비 | Manager의 syslog 수신 | 데이터 소스에 `location`이 장비 IP로 표시 |
| JSON 로그 파일 (Suricata EVE 등) | 에이전트 또는 Manager의 `localfile` | 데이터 소스에 파일 경로로 표시 |

## 1. Linux 에이전트

대상 VM에서 실행한다. 등록 비밀번호는 SOC VM의 `/var/ossec/etc/authd.pass`에 있다(root만 읽을 수 있음).

```bash
sudo bash install-linux-agent.sh 192.168.111.155      # --group, --version은 선택
```

등록 비밀번호는 실행하면 물어본다(화면에 보이지 않는다). 명령에 붙이면 셸 기록과 sudo 로그에 남으므로 받지 않는다. 등록이 끝나면 대상 VM의 `authd.pass`는 지워진다.

기본 수집: `/var/log/auth.log`·`syslog`(또는 journald), dpkg, 명령 출력, FIM(`/etc`, `/usr/bin` 등), SCA, syscollector.
journald만 쓰는 배포판(Ubuntu 24.04 최소 설치 등)은 에이전트 `ossec.conf`에 다음을 넣는다.

```xml
<localfile>
  <log_format>journald</log_format>
  <location>journald</location>
</localfile>
```

SOC VM 방화벽은 실습망에서 1514/tcp(이벤트), 1515/tcp(등록)만 허용한다. 55000(API)은 열지 않는다.

## 2. Windows 에이전트

관리자 PowerShell에서 실행한다. Security·System·Application 채널은 기본 수집 대상이다.

```powershell
.\install-windows-agent.ps1 -Manager 192.168.111.155
```

- 등록 비밀번호는 실행 중에 묻는다(입력이 보이지 않음). 명령 인자가 아니므로 PowerShell 기록과 프로세스 목록에 남지 않고,
  등록이 끝나면 에이전트 폴더의 `authd.pass`를 지운다. 비밀번호는 SOC VM에서 `sudo less /var/ossec/etc/authd.pass`로 확인한다.
- 내려받은 MSI의 서명(Wazuh)을 확인한 뒤 설치한다.
- 감사 정책 세 가지를 켠다: 로그온 성공·실패(4624/4625), 사용자 계정 관리(4720/4726), 보안 그룹 관리(4732/4733).
  원래 정책은 `C:\ProgramData\hnsoc-auditpol-before.csv`에 한 번 저장한다(`auditpol /restore /file:<파일>`로 되돌림).
- 파일을 옮기기 번거로우면 붙여 넣을 한 덩어리로 만든다(SOC VM에서). 주석과 빈 줄을 빼고 `& { … }`로 감싼 것이다.

```bash
{ echo '& {'; grep -v '^\s*#' deploy/agents/install-windows-agent.ps1 | grep -v '^\s*$'; echo '} -Manager 192.168.111.155'; }
```

Scenario 03의 시험 이벤트(로그온 실패 8회, 임시 계정 생성 → Administrators 추가 → 제거 → 삭제)는
`deploy/agents/windows-scenario03.ps1`이 만든다. `-AllowSmbFrom <SOC 주소>`를 주면 차단 시험에 쓸 방화벽 규칙(그 주소의 TCP 445만 허용)을
하나 만들고, `-Cleanup`으로 지운다.

차단 대응: Windows 에이전트에는 `firewall-drop`이 없어 플레이북 `pb-block-ip`가 `netsh`(Windows 방화벽 인바운드 차단 규칙)를 요청한다.
Windows 방화벽이 꺼져 있으면 효과가 없다. 차단·해제 명령을 받은 것은 규칙 657 경보로 확인한다(winuser에서 실제 차단·180초 뒤 해제 확인).
화면에서 끝까지 실행하는 점검: `scripts/capture/run.sh actions.js ops <출력 폴더> win`(SMB 로그온 실패는 `scripts/capture/smb_fail.py`).

Sysmon은 **선택 사양**이고 기본은 설치하지 않는다. winuser에서 잰 부담(기본 설정, 쉬는 데스크톱 3분): 내려받기 3.65 MB, 설치 41초,
메모리 11.4 MB, CPU 0.1초, 분당 3.7건. 사용 중인 PC나 네트워크 감시 설정에서는 더 많다. 같은 측정은 `deploy/agents/windows-sysmon-measure.ps1`
(설치 → 측정 → 제거, `-Keep`이면 남김). Sysmon 이벤트를 SOC로 받는 것은 확인하지 않았다. Sysmon을 설치했다면 에이전트 `ossec.conf`(`C:\Program Files (x86)\ossec-agent\ossec.conf`)에 채널을 추가하고 서비스를 재시작한다.

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

실습 Scenario 03에서 보는 이벤트: 4625(로그온 실패), 4720(계정 생성), 4732(로컬 그룹에 구성원 추가).

## 3. Syslog (방화벽·스위치·보안 장비)

보내는 장비의 주소를 주고 설정 스크립트를 다시 실행한다. 그 주소에서 오는 514/udp·tcp만 받고, 그 장비 쪽 내 주소에만 바인딩한다.

```bash
sudo HNSOC_SYSLOG_FROM=192.168.111.30 bash deploy/wazuh/apply-lab-config.sh        # 여러 개는 쉼표, CIDR도 가능
sudo HNSOC_SYSLOG_FROM= bash deploy/wazuh/apply-lab-config.sh                      # 수신 끄기
```

한 번 주면 값이 `ossec.conf`에 남아, 인자 없이 다시 실행해도 유지된다. ufw를 켰다면 같은 주소의 514/udp·tcp를 허용한다.
UDP Syslog는 보낸 주소를 속일 수 있으므로 허용 주소는 장비 단위로 좁게 둔다.

장비 쪽에서 시험으로 보내기(Linux):

```bash
logger -n 192.168.111.155 -P 514 -d --rfc3164 -t sshd --id=4242 "Failed password for invalid user admin from 203.0.113.77 port 51111 ssh2"   # UDP
logger -n 192.168.111.155 -P 514 -T --rfc3164 -t kernel "[86400.1] [UFW BLOCK] IN=ens33 OUT= SRC=203.0.113.77 DST=192.168.111.30 PROTO=TCP SPT=51515 DPT=23"   # TCP
```

`wazuh-logtest`로 확인한 것: sshd 줄은 규칙 5710, UFW 차단 줄은 출발지·목적지·포트가 디코딩되지만 Wazuh 기본 규칙에는 경보가 없어
사용자 규칙 100200(차단 1건)·100201(같은 출발지 60초 12건, 포트 스캔 의심)을 추가했다.
Wazuh에 디코더가 없는 형식은 경보가 되지 않고 `archives.json`에만 남는다. 로그 탐색에서 종류를 "이벤트"로 두고 전문 검색하면 보인다.
경보로 만들려면 `deploy/wazuh/hacknyang_rules.xml`과 같은 방식으로 사용자 디코더·규칙(ID 100000~120000)을 추가하고, **탐지 규칙 → 로그 테스트** 화면에서 샘플 한 줄로 먼저 확인한다.

## 4. JSON 로그 파일

한 줄에 JSON 객체 하나인 파일은 그대로 필드가 된다(`data.*`). Suricata EVE의 `event_type: alert`는 Wazuh 기본 규칙 86601이 경보로 만든다.

센서 호스트에 에이전트가 있으면 그 호스트를 건드리지 않고 SOC VM에서 등록한다. `/var/ossec/etc/shared/default/agent.conf`:

```xml
<agent_config name="db-02">
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/hnsoc-s02/eve.json</location>
  </localfile>
</agent_config>
```

`sudo /var/ossec/bin/verify-agent-conf`로 문법을 확인한다. 에이전트는 다음 동기화 때 설정을 받는다(STEP 03에서는 Manager를 재시작한 뒤 `agent_groups -S -i 001`이 synchronized인 것을 확인했다).
파일이 Manager에 있으면 같은 `<localfile>`을 Manager의 `ossec.conf`에 넣는다.

## 5. 다른 HackNyang 제품 (선택)

FAC Aegis 등은 없어도 Sentinel이 동작한다. 연결할 때의 수집 경로는 위 3·4번과 같고(방화벽 로그는 syslog, EVE는 JSON),
대응 연동은 `docs/CONNECTOR_CONTRACT.md`의 계약을 따른다. 현재 상태는 NOT CONNECTED다.

## 들어왔는지 확인

1. **데이터 소스** 화면: 자산×location 줄이 생기고 "마지막 수신"이 갱신되는지.
2. **로그 탐색**: 자산이나 location으로 필터.
3. 아무것도 없으면 **엔진 상태**에서 반입 지연·오류를 보고, Manager의 `/var/ossec/logs/ossec.log`에서 `wazuh-remoted`·`wazuh-logcollector` 줄을 확인한다.
