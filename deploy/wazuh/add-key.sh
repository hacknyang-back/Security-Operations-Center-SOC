#!/usr/bin/env bash
# HackNyang SOC Sentinel — Wazuh 저장소의 서명 키를 받아 지문을 확인하고 등록한다 (root). 여러 번 실행해도 같은 결과.
# wazuh_key 함수는 deploy/agents/install-linux-agent.sh와 같다(그 스크립트는 파일 하나만 노드에 옮겨 쓴다). 시험이 둘이 같은지 본다.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root로 실행하세요: sudo bash $0" >&2; exit 1; }
# Wazuh 패키지에 서명하는 키의 지문. Wazuh가 공개 저장소(wazuh-ansible, wazuh-installation-assistant)와 문서에 적어 둔 값이다. 유효 기간만 늘린 키는 지문이 같다
WAZUH_KEY_FPR=0DCFCA5547B19D2A6099506096B3EE5F29111145
k=""; trap '[ -z "$k" ] || rm -rf -- "$k"' EXIT
# 받은 키를 지문으로 확인한 뒤에만 apt가 믿는 자리에 둔다. 내려받는 길이 바뀌었으면(가로챈 연결, 뚫린 서버) 그 키로 서명한 가짜 패키지가 root로 설치된다
wazuh_key() {
  k="$(mktemp -d)"
  curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH -o "$k/key"
  # 빈 고리에 넣어 본 뒤, 고리에 들어간 주 키의 지문 전부를 본다. 파일만 훑으면 비밀 키 꾸러미에 딸려 들어가는 공개 키를 놓친다
  local got ring=(--homedir "$k" --batch --quiet --no-default-keyring --keyring "gnupg-ring:$k/ring")
  gpg "${ring[@]}" --import "$k/key" 2>/dev/null || true
  got="$(gpg "${ring[@]}" --with-colons --list-keys 2>/dev/null | awk -F: '$1=="pub"{p=1} $1=="fpr"&&p{print $10; p=0}' | paste -sd, -)" || true
  if [ "$got" != "$WAZUH_KEY_FPR" ]; then
    echo "Wazuh 서명 키의 지문이 다릅니다. 설치를 멈춥니다(apt에는 아무것도 추가하지 않았습니다)." >&2
    echo "  받은 키: ${got:-읽을 수 없음}" >&2; echo "  기대한 키: $WAZUH_KEY_FPR" >&2
    echo "Wazuh가 키를 바꿨다는 공지를 공식 문서에서 확인했을 때만 이 스크립트의 WAZUH_KEY_FPR을 고치세요." >&2
    return 1
  fi
  install -o root -g root -m 0644 "$k/ring" /usr/share/keyrings/wazuh.gpg
  rm -rf -- "$k"; k=""
}
wazuh_key
echo "Wazuh 서명 키를 등록했습니다(지문 $WAZUH_KEY_FPR)."
