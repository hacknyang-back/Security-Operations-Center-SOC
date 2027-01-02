# Install and upgrade

Ubuntu 22.04, 4 GiB RAM, 2 vCPU or more. Use an isolated server.

## Upgrade an existing installation

From v1.4.0 or v1.5.0: download the two [v1.5.1 files](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.1) into an empty folder. Stop at the first error.

```bash
sha256sum -c SHA256SUMS
tar xzf hacknyang-soc-sentinel-1.5.1.tar.gz
cd hacknyang-soc-sentinel-1.5.1
sudo soc-ctl backup --with-events
sudo soc-ctl update "$PWD"
sudo soc-ctl verify
sudo bash scripts/verify_install.sh
```

Sign in again and check incidents, evidence, connected nodes and the last time data arrived. `sudo soc-ctl rollback` returns to the previous code. v1.5.1 changes no database table, so the data opens in v1.5.0 as before. An Academy progress file exported by v1.5.1 cannot be restored in v1.5.0.

## 1. New installation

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

## 2. First sign-in

```bash
sudo cat /var/lib/hacknyang-soc/initial-admin-password   # "admin <비밀번호>" 한 줄
```

Open `https://<SOC VM address>:8443` and sign in as `admin`. You must change the password. The certificate is self-signed and made during installation. If you lose the password, set a new one on the server with `sudo soc-ctl passwd admin`.

[Home](../README.en.md) · [Korean, with agents, firewall and operation commands](INSTALL.md)
