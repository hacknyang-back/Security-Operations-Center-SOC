# 설치와 올리기

Ubuntu 22.04, RAM 4 GiB, 2 vCPU 이상에서 실행합니다([환경](ENVIRONMENT.md)). 아래 절차는 v1.5.0까지 Ubuntu 22.04.5에서 실행해 확인했고, 2026-12-14에는 제품이 없는 새 VM에서 저장소만 가지고 약 5분 만에 점검까지 통과했습니다.

## 기존 설치에서 올리기

v1.4.0이나 v1.5.0을 사용 중이면 [v1.5.1 배포 파일](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.1) 두 개를 빈 폴더에 받으세요. 먼저 백업 공간을 확인하고 오류가 나면 다음 명령으로 진행하지 마세요.

```bash
sha256sum -c SHA256SUMS
tar xzf hacknyang-soc-sentinel-1.5.1.tar.gz
cd hacknyang-soc-sentinel-1.5.1
sudo soc-ctl backup --with-events
sudo soc-ctl update "$PWD"
sudo soc-ctl verify
sudo bash scripts/verify_install.sh
```

올린 뒤 다시 로그인해 사건과 증거, 연결된 노드, 수집 시각과 권한을 확인하세요. `sudo soc-ctl rollback`은 직전 코드로 돌립니다. v1.5.1은 DB의 표를 바꾸지 않아 v1.5.0으로 되돌려도 쓰던 자료가 그대로 열립니다. 다만 v1.5.1에서 내보낸 Academy 진도 파일은 v1.5.0에서 복원되지 않습니다. DB와 설정 복구는 별도 절차입니다. 로그 반입기와 콘솔의 SQLite 임시 파일을 서비스 전용 폴더에 두므로 해당 디스크의 여유 공간을 확인하세요.

## 1. 새 설치

```bash
# 릴리스에서 tar.gz와 SHA256SUMS를 같은 폴더에 내려받은 뒤
sha256sum -c SHA256SUMS && tar xzf hacknyang-soc-sentinel-1.5.1.tar.gz
cd hacknyang-soc-sentinel-1.5.1

# 1) Wazuh Manager 4.14.x (공식 저장소, Manager만)
sudo apt-get install -y gnupg apt-transport-https curl
sudo bash deploy/wazuh/add-key.sh             # 서명 키를 받아 지문을 확인하고 등록. 지문이 다르면 멈춘다
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo apt-get install -y wazuh-manager=4.14.11-1 && sudo apt-mark hold wazuh-manager
sudo systemctl enable --now wazuh-manager

# 2) Lab Edition 설정, API 보안 계정
sudo bash deploy/wazuh/apply-lab-config.sh
sudo bash scripts/install.sh --no-start        # 계정·디렉터리·설정 파일
sudo bash deploy/wazuh/setup-api.sh            # 기본 비밀번호 변경, RBAC 계정, 인증서 고정

# 3) 서비스 시작과 점검
sudo soc-ctl start
sudo bash scripts/verify_install.sh     # 서비스·권한·바인딩·무결성 목록 점검
```

## 2. 최초 로그인

```bash
sudo cat /var/lib/hacknyang-soc/initial-admin-password   # "admin <비밀번호>" 한 줄
```

`https://<SOC VM 주소>:8443`에서 `admin`으로 로그인하면 비밀번호 변경을 요구합니다. 인증서는 설치 때 만든 자체 서명 인증서입니다. 비밀번호를 잃었다면 서버에서 `sudo soc-ctl passwd admin`으로 다시 정합니다(값은 화면에 보이지 않고 감사 기록에 남습니다).

## 3. 에이전트와 로그 소스

- **Linux**: 대상 VM에서 `sudo bash deploy/agents/install-linux-agent.sh <SOC 주소>`. 등록 비밀번호는 실행 중에 보이지 않게 입력합니다(이 방식은 실제 VM에서 아직 확인하지 않음, [TO_VERIFY](TO_VERIFY.md))
- **Windows**: 관리자 PowerShell에서 `.\install-windows-agent.ps1 -Manager <SOC 주소>`. 등록 비밀번호는 실행 중에 보이지 않게 입력합니다. Sysmon은 선택입니다.
- **Syslog·JSON 파일**: [DATA_SOURCES](DATA_SOURCES.md)

호스트 방화벽은 제품이 건드리지 않습니다. 켠다면 규칙을 먼저 넣고 켭니다(주소는 환경에 맞게 바꿉니다).

```bash
sudo ufw default deny incoming && sudo ufw default allow outgoing
for p in 22 8443 1514 1515; do sudo ufw allow from 192.0.2.0/24 to any port $p proto tcp; done   # SSH, 콘솔, 에이전트
sudo ufw allow from 192.0.2.30 to any port 514    # Syslog를 받을 때만, 보내는 장비 주소로
sudo ufw enable
```

## 운영 명령

| 명령 | 설명 |
|---|---|
| `soc-ctl status` | 서비스·포트·메모리·디스크 |
| `sudo soc-ctl update <저장소 경로>` | DB 백업과 직전 코드 보관 뒤 설치본 교체, 서비스 재시작 |
| `sudo soc-ctl rollback` | 직전 update 이전의 코드로 되돌림(설정·데이터는 그대로) |
| `sudo soc-ctl verify` | 설치본이 설치 때 기록한 sha256 목록과 같은지 확인 |
| `sudo soc-ctl passwd <아이디>` | 콘솔 계정의 비밀번호를 서버에서 다시 정함 |
| `soc-ctl backup [--with-events]` / `soc-ctl restore <파일>` | SQLite 온라인 백업과 복구(복구 전 상태는 보관) |
| `scripts/verify_slice.sh` | 실제 로그 한 줄이 이벤트·경보로 들어오는지 확인 |
| `sudo python3 scripts/verify_counts.py` | Wazuh가 쓴 줄 수(회전·압축본 포함)와 DB 건수 대조 |
| `sudo env HNSOC_SECRETS=/etc/hacknyang-soc/secrets.env .venv/bin/python scripts/verify_detection.py` | 로그 32종을 실제 규칙 엔진에 넣어 규칙 번호, 출발지, 계정, 한 줄 문장 대조(경보를 남기지 않음) |
| `scripts/loadgen.py --eps 50 --seconds 900 --verify` | 실제 수집 경로로 부하를 흘리고 유실·중복 확인 |
| `scripts/measure --label S1 --seconds 900` | RAM·swap·프로세스 RSS·반입 지연·OOM 측정 |

[첫 화면](../README.md) · [English](INSTALL.en.md) · [개발 실행](DEVELOPMENT.md)
