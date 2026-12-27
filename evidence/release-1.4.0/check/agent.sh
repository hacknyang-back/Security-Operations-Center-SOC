#!/usr/bin/env bash
# 일회용 우분투 안에 컨테이너 둘: 진짜 Wazuh 에이전트가 도는 노드(web)와 거기에 접속하는 노드(client). root로.
set -euo pipefail
GW="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')"
docker run -d --name hnsoc-client ubuntu:22.04 sleep infinity >/dev/null
docker run -d --name hnsoc-web --hostname web-01 --cap-add NET_ADMIN ubuntu:22.04 sleep infinity >/dev/null
docker cp /usr/share/keyrings/wazuh.gpg hnsoc-web:/usr/share/keyrings/wazuh.gpg
docker exec -i -e DEBIAN_FRONTEND=noninteractive hnsoc-client bash -euc 'apt-get update -qq; apt-get install -y -qq netcat-openbsd >/dev/null'
docker exec -i -e DEBIAN_FRONTEND=noninteractive -e WAZUH_MANAGER="$GW" hnsoc-web bash -euc '
  touch /var/log/auth.log
  apt-get update -qq; apt-get install -y -qq iptables ca-certificates procps lsb-release netcat-openbsd >/dev/null
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -qq; apt-get install -y -qq wazuh-agent=4.14.11-1 >/dev/null
  grep -q "/var/log/auth.log" /var/ossec/etc/ossec.conf || printf "<ossec_config>\n  <localfile>\n    <log_format>syslog</log_format>\n    <location>/var/log/auth.log</location>\n  </localfile>\n</ossec_config>\n" >> /var/ossec/etc/ossec.conf'
cat /var/ossec/etc/authd.pass | docker exec -i hnsoc-web sh -c 'umask 027; cat > /var/ossec/etc/authd.pass; chgrp wazuh /var/ossec/etc/authd.pass'
docker exec hnsoc-web /var/ossec/bin/wazuh-control start | tail -3
docker exec -d hnsoc-web sh -c 'while :; do echo hello | nc -l -p 8080 -q 1; done'
for _ in $(seq 1 60); do /var/ossec/bin/agent_control -l | grep -q "web-01.*Active" && break; sleep 2; done
/var/ossec/bin/agent_control -l | sed -E 's/IP: [^,]*/IP: -/'
