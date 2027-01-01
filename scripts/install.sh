#!/usr/bin/env bash
# HackNyang SOC Sentinel 설치 (root). 여러 번 실행해도 안전하며 기존 설정·데이터를 덮어쓰지 않는다.
#   sudo bash scripts/install.sh [--bind <IP>] [--no-start]
# 전제: Wazuh Manager 4.14.x가 설치되어 있고 deploy/wazuh/apply-lab-config.sh, setup-api.sh를 실행했다.
# 배치: /opt/hacknyang-soc(코드, root 소유·읽기 전용), /etc/hacknyang-soc(설정·비밀값),
#       /var/lib/hacknyang-soc(DB·백업, hnsoc 소유). 서비스 계정 hnsoc는 로그인할 수 없다.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root로 실행하세요: sudo bash $0" >&2; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
APP=/opt/hacknyang-soc ETC=/etc/hacknyang-soc DATA=/var/lib/hacknyang-soc
BIND="" START=1
while [ $# -gt 0 ]; do case "$1" in --bind) BIND="$2"; shift 2;; --no-start) START=0; shift;; *) echo "알 수 없는 옵션 $1" >&2; exit 1;; esac; done
# 이미 설치된 곳이면 설정의 주소를, 아니면 바깥으로 나가는 주소를 쓴다. 바깥으로 가는 길이 없는 망에서는 ip가 실패하는데, 여기서 멈추면
# (set -e, pipefail) update가 옛 코드를 비운 뒤라 콘솔이 사라진다. 그래서 실패해도 다음 줄로 간다.
[ -n "$BIND" ] || [ ! -f "$ETC/soc.yaml" ] || BIND="$(awk '/^  host:/{gsub(/["\x27]/, "", $2); print $2; exit}' "$ETC/soc.yaml")"
[ -n "$BIND" ] || BIND="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1)" || true
[ -n "$BIND" ] || BIND=127.0.0.1

echo "== 1/7 패키지"
command -v setfacl >/dev/null && python3 -I -c 'import venv, ensurepip' 2>/dev/null || {
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq acl python3-venv openssl >/dev/null; }

echo "== 2/7 계정·디렉터리"
getent passwd hnsoc >/dev/null || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin hnsoc
install -d -o root -g root -m 0755 "$APP"
install -d -o root -g hnsoc -m 0750 "$ETC"
install -d -o hnsoc -g hnsoc -m 0750 "$DATA"
# 안쪽 폴더는 서비스 계정이 만든다: 다시 설치할 때 root로 만들면 그 자리에 심어 둔 링크를 따라가 다른 폴더의 주인을 바꾼다
for d in backups playbooks measure; do (cd / && sudo -u hnsoc mkdir -p -m 0750 "$DATA/$d"); done

echo "== 3/7 코드 배치 ($SRC → $APP)"
if [ "$SRC" != "$APP" ]; then
  tar -C "$SRC" --exclude=.git --exclude=.venv --exclude=var --exclude=evidence --exclude=__pycache__ --exclude=.pytest_cache --exclude=node_modules --exclude=./memory --exclude=./CLAUDE.md -cf - . | tar -C "$APP" -xf -
fi
chown -R root:root "$APP"; chmod -R go-w "$APP"
[ -x "$APP/.venv/bin/python" ] || python3 -I -m venv "$APP/.venv"
"$APP/.venv/bin/pip" install -q --disable-pip-version-check --require-hashes -r "$APP/requirements.txt"   # 고정된 버전·해시만
# 무결성 목록: 지금 배치한 파일의 sha256. 서비스 계정은 이 파일을 고칠 수 없다(root 소유). 확인: sudo soc-ctl verify
(cd "$APP" && find . -path ./.venv -prune -o -name __pycache__ -prune -o \( -type f -o -type l \) -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) > "$ETC/MANIFEST.sha256"
chown root:root "$ETC/MANIFEST.sha256"; chmod 600 "$ETC/MANIFEST.sha256"   # 설정 폴더에는 모두가 읽는 파일을 두지 않는다(공개 인증서 제외)

echo "== 4/7 설정 ($ETC)"
bash "$APP/scripts/gen-tls.sh" "$ETC/tls" "$BIND" "$(hostname)" >/dev/null
chgrp -R hnsoc "$ETC/tls"; chmod 750 "$ETC/tls"; chmod 640 "$ETC/tls/server.key"; chmod 600 "$ETC/tls/ca.key"
if [ ! -f "$ETC/soc.yaml" ]; then
  cat > "$ETC/soc.yaml" <<YAML
# HackNyang SOC Sentinel 설정. 바꾼 뒤: sudo soc-ctl restart
data_dir: $DATA
timezone: Asia/Seoul
wazuh:
  logs_dir: /var/ossec/logs
  api_url: https://127.0.0.1:55000
  api_cert: $ETC/wazuh-api.crt
web:
  host: $BIND          # 실습망 주소에만 바인딩. 0.0.0.0으로 두지 않는다
  port: 8443
  tls_cert: $ETC/tls/server.crt
  tls_key: $ETC/tls/server.key
  advertise_ip: $BIND
retention: {event_days: 7, alert_days: 30}
protected:             # 대응(차단) 대상이 될 수 없는 관리 경로
  agents: ["000"]
  ips: ["127.0.0.1", "$BIND"]
  cidrs: []
ai:
  cli_path: ""         # claude_cli Provider의 실행 파일 경로(웹에서 바꿀 수 없음)
  allowed_hosts: []    # openai_compat Provider가 접속할 수 있는 호스트
connectors: {allowed_hosts: []}
YAML
fi
chown root:hnsoc "$ETC/soc.yaml"; chmod 640 "$ETC/soc.yaml"
[ -f "$ETC/secrets.env" ] || { install -o root -g hnsoc -m 0640 /dev/null "$ETC/secrets.env"; echo "  secrets.env가 비어 있습니다 → deploy/wazuh/setup-api.sh 실행 필요"; }
chown root:hnsoc "$ETC/secrets.env"; chmod 640 "$ETC/secrets.env"
[ -f "$ETC/wazuh-api.crt" ] && chmod 644 "$ETC/wazuh-api.crt"

echo "== 5/7 Wazuh 로그 읽기 권한 (ACL, 읽기 전용)"
# wazuh 그룹에 넣지 않는다(그룹은 설정·키까지 읽을 수 있다). 필요한 두 디렉터리만 읽기 ACL을 준다.
if [ -d /var/ossec/logs ]; then
  setfacl -m u:hnsoc:x /var/ossec /var/ossec/logs
  for d in alerts archives; do
    [ -d "/var/ossec/logs/$d" ] || continue
    setfacl -R -m u:hnsoc:rX "/var/ossec/logs/$d"
    find "/var/ossec/logs/$d" -type d -exec setfacl -d -m u:hnsoc:rX {} +   # 회전으로 새로 생기는 파일·디렉터리
  done
else
  echo "  /var/ossec/logs가 없습니다(Wazuh 미설치). 설치 후 이 스크립트를 다시 실행하세요."
fi

echo "== 6/7 systemd"
(cd / && sudo -u hnsoc python3 -I "$APP/scripts/private_db.py" "$DATA")
install -m 0644 "$APP"/deploy/systemd/*.service /etc/systemd/system/
install -m 0755 "$APP/scripts/soc-ctl" /usr/local/bin/soc-ctl
systemctl daemon-reload
systemctl enable -q hnsoc-ingest hnsoc-web
if [ "$START" = 1 ]; then systemctl restart hnsoc-ingest hnsoc-web; sleep 4; fi

echo "== 7/7 확인"
systemctl is-active hnsoc-ingest hnsoc-web || true
if [ -f "$DATA/initial-admin-password" ]; then
  echo "초기 관리자 비밀번호 파일: $DATA/initial-admin-password (sudo cat 으로 확인, 첫 로그인 때 변경)"
fi
echo "웹 콘솔: https://$BIND:8443/   (브라우저에 $ETC/tls/ca.crt 를 신뢰 CA로 등록하면 경고가 없어집니다)"
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  echo "ufw가 켜져 있습니다. 실습망에서만 열려면(예): ufw allow from <실습망 CIDR> to any port 8443,1514,1515 proto tcp"
else
  echo "방화벽(ufw)은 건드리지 않았습니다. 켤 때는 SSH부터 허용하세요: ufw allow OpenSSH"
fi
