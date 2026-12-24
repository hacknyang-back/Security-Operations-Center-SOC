#!/usr/bin/env bash
# HackNyang SOC Sentinel — Linux 에이전트 설치·등록 (대상 VM에서 root로 실행. Debian/Ubuntu)
#   sudo bash install-linux-agent.sh <SOC VM IP> [--group 그룹] [--version 4.14.11-1]
# 등록 비밀번호는 실행하면 물어본다(입력이 화면에 보이지 않는다). 값은 SOC VM에서: sudo cat /var/ossec/etc/authd.pass
# 명령 인자로는 받지 않는다: 인자는 셸 기록과 프로세스 목록, 그리고 sudo 로그를 통해 SIEM에까지 남는다.
# 등록이 끝나면 이 VM의 authd.pass를 지운다. 에이전트 버전은 Manager와 같거나 낮아야 한다. 이 스크립트는 이 VM에만 영향을 준다.
set -euo pipefail
usage() { echo "사용: sudo bash install-linux-agent.sh <SOC VM IP> [--group 그룹] [--version 버전]" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "root로 실행하세요" >&2; exit 1; }
MANAGER="" GROUP=default VER=4.14.11-1
while [ $# -gt 0 ]; do case "$1" in
  --group) GROUP="${2:-}"; shift 2 || usage;;
  --version) VER="${2:-}"; shift 2 || usage;;
  -*) usage;;
  *) [ -z "$MANAGER" ] || { echo "인자가 너무 많습니다. 등록 비밀번호는 인자로 주지 않습니다. 실행하면 물어봅니다(방금 적은 값은 셸 기록에 남았을 수 있으니 지우세요: history -d)." >&2; usage; }
     MANAGER="$1"; shift;;
esac; done
[[ "$MANAGER" =~ ^[A-Za-z0-9.:-]+$ && "$GROUP" =~ ^[A-Za-z0-9_.,-]+$ && "$VER" =~ ^[0-9.-]+$ ]] || usage
# Manager도 같은 자리에 등록 비밀번호를 둔다. 여기서 돌리면 아래에서 그 파일을 지우게 된다
if dpkg -s wazuh-manager >/dev/null 2>&1; then echo "이 서버에는 Wazuh Manager가 있습니다. 에이전트는 다른 VM에 설치하세요" >&2; exit 1; fi
OSSEC=/var/ossec PASSFILE=/var/ossec/etc/authd.pass
enrolled() { [ -s "$OSSEC/etc/client.keys" ]; }
t=""; trap 'rm -f "$PASSFILE" ${t:+"$t"}' EXIT          # 끝까지 못 가도 비밀번호 파일은 남기지 않는다
PASS=""
if ! enrolled; then
  while [ -z "$PASS" ]; do read -rsp "등록 비밀번호(화면에 보이지 않습니다): " PASS || [ -n "$PASS" ] || { echo "입력을 읽지 못했습니다" >&2; exit 1; }; echo; done
fi
if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq gnupg apt-transport-https curl >/dev/null
  curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_GROUP="$GROUP" DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "wazuh-agent=$VER"
  apt-mark hold wazuh-agent >/dev/null   # Manager보다 높은 버전으로 자동 업그레이드되지 않게
else
  echo "wazuh-agent가 이미 설치되어 있습니다. Manager 주소만 확인합니다."
  sed -i "s|<address>.*</address>|<address>$MANAGER</address>|" "$OSSEC/etc/ossec.conf"
fi
if [ -n "$PASS" ]; then
  # 서비스를 켜기 전에 넣는다. printf는 셸 내장이라 값이 프로세스 목록에 나오지 않는다. 에이전트(wazuh 그룹)만 읽는다.
  # root만 쓰는 임시 파일에 적은 뒤 옮긴다: 그 폴더는 wazuh 그룹도 쓸 수 있어, 바로 적으면 심어 둔 링크를 따라갈 수 있다
  t="$(mktemp)"; printf '%s\n' "$PASS" > "$t"; PASS=""
  rm -f "$PASSFILE"; install -o root -g wazuh -m 0640 "$t" "$PASSFILE"; rm -f "$t"
fi
systemctl daemon-reload
systemctl enable -q wazuh-agent
systemctl restart wazuh-agent
for _ in $(seq 1 45); do enrolled && break; sleep 2; done
rm -f "$PASSFILE"
grep -E "Connected to the server|ERROR" "$OSSEC/logs/ossec.log" | tail -5 || true
enrolled || { echo "등록하지 못했습니다. 비밀번호와 Manager 주소(1515 포트)를 확인하고 다시 실행하세요." >&2; exit 1; }
echo "등록했습니다. SOC 화면 '자산·에이전트'에서 active로 보이면 연결된 것입니다."
