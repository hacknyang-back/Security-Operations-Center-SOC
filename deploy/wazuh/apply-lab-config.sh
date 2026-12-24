#!/usr/bin/env bash
# HackNyang SOC Sentinel — Wazuh Manager "Lab Edition" 설정 적용 (root). 여러 번 실행해도 같은 결과.
#   - alerts.json + archives.json(JSON) 출력, 평문 archives.log 끔
#   - Indexer 의존 기능(취약점 탐지, indexer 연결) 끔
#   - 에이전트 등록에 비밀번호 요구(authd.pass)
#   - SOAR용 Active Response(Linux firewall-drop, Windows netsh, timeout) 정의, 사용자 규칙 배포
#   - (선택) 에이전트를 못 넣는 장비의 Syslog 수신: HNSOC_SYSLOG_FROM="192.168.111.30,192.168.111.0/24" 처럼
#     보내는 쪽 주소를 주면 그 주소에서 오는 514/udp·tcp만 받는다. 한 번 주면 다시 실행해도 유지되고,
#     HNSOC_SYSLOG_FROM= (빈 값)으로 실행하면 수신을 끈다. 기본은 받지 않는다.
# 적용 전 원본을 ossec.conf.orig-<날짜>로 한 번만 백업한다.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root로 실행하세요: sudo bash $0" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
CONF=/var/ossec/etc/ossec.conf
AR_TIMEOUT="${HNSOC_AR_TIMEOUT:-180}"
[ -f "$CONF" ] || { echo "Wazuh Manager가 설치되어 있지 않습니다($CONF 없음)" >&2; exit 1; }
ls "$CONF".orig-* >/dev/null 2>&1 || cp -p "$CONF" "$CONF.orig-$(date +%Y%m%d)"
SYSLOG_FROM="${HNSOC_SYSLOG_FROM-$(grep -oP 'HNSOC-SYSLOG-FROM: \K[0-9a-fA-F.:/,]+' "$CONF" || true)}"
SYSLOG_BIND=""
if [ -n "$SYSLOG_FROM" ]; then
  [[ "$SYSLOG_FROM" =~ ^[0-9a-fA-F.:/,]+$ ]] || { echo "HNSOC_SYSLOG_FROM 형식 오류(IP 또는 CIDR, 쉼표 구분)" >&2; exit 1; }
  first="${SYSLOG_FROM%%,*}"   # 첫 주소로 가는 길의 내 주소에만 바인딩한다(모든 인터페이스에 열지 않는다)
  SYSLOG_BIND="$(ip -o route get "${first%%/*}" | grep -oP 'src \K\S+')"
fi

python3 -I - "$CONF" "$AR_TIMEOUT" "$SYSLOG_FROM" "$SYSLOG_BIND" <<'PY'
import re, sys
path, timeout, syslog_from, syslog_bind = sys.argv[1:5]
s = open(path, encoding="utf-8").read()

def set_tag(s, tag, value, within=None):
    """<tag>…</tag>의 값을 바꾼다. within이 있으면 그 블록 안에서만."""
    pat = re.compile(rf"(<{tag}>)[^<]*(</{tag}>)")
    if within:
        blk = re.search(rf"<{within}>.*?</{within}>", s, re.S)
        if not blk:
            return s, False
        new = pat.sub(rf"\g<1>{value}\g<2>", blk.group(0), count=1)
        return s[:blk.start()] + new + s[blk.end():], new != blk.group(0) or f"<{tag}>{value}</{tag}>" in new
    new = pat.sub(rf"\g<1>{value}\g<2>", s, count=1)
    return new, f"<{tag}>{value}</{tag}>" in new

report = []
for tag, value, within in [("jsonout_output", "yes", "global"), ("alerts_log", "yes", "global"), ("logall", "no", "global"),
                           ("logall_json", "yes", "global"), ("enabled", "no", "vulnerability-detection"),
                           ("enabled", "no", "indexer"), ("use_password", "yes", "auth")]:
    s, ok = set_tag(s, tag, value, within)
    report.append(f"{'OK ' if ok else 'MISSING'} {within}/{tag}={value}")

syslog = "".join(f"""
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>{proto}</protocol>
{"".join(f"    <allowed-ips>{a}</allowed-ips>" + chr(10) for a in syslog_from.split(","))}    <local_ip>{syslog_bind}</local_ip>
  </remote>""" for proto in ("udp", "tcp")) if syslog_from else ""
if syslog:
    syslog = f"\n  <!-- HNSOC-SYSLOG-FROM: {syslog_from} (이 주소에서 오는 Syslog만 받는다) -->{syslog}"
    report.append(f"OK  syslog 514/udp·tcp 수신: {syslog_from} → {syslog_bind}")
# HackNyang 전용 블록(표식 사이)을 통째로 다시 쓴다
block = f"""<!-- HNSOC-BEGIN (deploy/wazuh/apply-lab-config.sh가 관리. 직접 고치지 마세요) -->
<ossec_config>
  <!-- SOAR 승인 기반 차단: API가 'firewall-drop{timeout}' 명령을 대상 에이전트에 요청한다.
       100900번 규칙은 일부러 만들지 않았으므로 로그로는 차단이 일어나지 않는다. timeout 뒤 에이전트(execd)가 해제한다. -->
  <active-response>
    <disabled>no</disabled>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>100900</rules_id>
    <timeout>{timeout}</timeout>
  </active-response>
  <!-- Windows 에이전트용: 같은 방식으로 'netsh{timeout}'(Windows 방화벽 인바운드 차단 규칙)을 요청한다. -->
  <active-response>
    <disabled>no</disabled>
    <command>netsh</command>
    <location>local</location>
    <rules_id>100900</rules_id>
    <timeout>{timeout}</timeout>
  </active-response>{syslog}
</ossec_config>
<!-- HNSOC-END -->
"""
s = re.sub(r"<!-- HNSOC-BEGIN.*?<!-- HNSOC-END -->\n?", "", s, flags=re.S).rstrip("\n") + "\n\n" + block
open(path, "w", encoding="utf-8").write(s)
print("\n".join(report))
PY

install -o wazuh -g wazuh -m 0660 "$HERE/hacknyang_rules.xml" /var/ossec/etc/rules/hacknyang_rules.xml

# 에이전트 등록 비밀번호(없을 때만 생성). root와 wazuh만 읽는다.
PASS=/var/ossec/etc/authd.pass
if [ ! -s "$PASS" ]; then
  # 그 폴더는 wazuh 그룹도 쓸 수 있다. root만 쓰는 임시 파일에 적은 뒤 옮겨, 심어 둔 링크를 따라가지 않게 한다
  t="$(mktemp)"; trap 'rm -f "$t"' EXIT; head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 24 > "$t"
  rm -f "$PASS"; install -o root -g wazuh -m 0640 "$t" "$PASS"; rm -f "$t"
  echo "에이전트 등록 비밀번호를 만들었습니다: $PASS (sudo cat 으로 확인)"
fi

# 문법 검증 후 재시작. 실패하면 재시작하지 않는다.
/var/ossec/bin/wazuh-analysisd -t
systemctl restart wazuh-manager
sleep 5
systemctl is-active wazuh-manager
echo "적용 완료. 오류 확인: grep -E 'ERROR|CRITICAL' /var/ossec/logs/ossec.log | tail"
