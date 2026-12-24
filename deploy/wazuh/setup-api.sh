#!/usr/bin/env bash
# HackNyang SOC Sentinel — Wazuh Server API 보안 설정 (root). 여러 번 실행해도 안전.
#   1) API를 127.0.0.1에만 바인딩   2) 기본 계정(wazuh, wazuh-wui) 비밀번호를 무작위로 변경
#   3) SOC 전용 RBAC 계정 생성: hnsoc-ro(조회·logtest), hnsoc-ar(Active Response만, Manager 000 제외)
#   4) API 인증서를 /etc/hacknyang-soc/wazuh-api.crt로 고정(pin)   5) 계정 비밀값을 secrets.env에 기록
# 관리자 비밀번호는 /etc/hacknyang-soc/wazuh-admin.pass(root 0600)에만 남기고 SOC 설정에는 넣지 않는다.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root로 실행하세요: sudo bash $0" >&2; exit 1; }
ETC=/etc/hacknyang-soc
API=https://127.0.0.1:55000
APICONF=/var/ossec/api/configuration/api.yaml
CRT=/var/ossec/api/configuration/ssl/server.crt
install -d -m 0750 "$ETC"
getent group hnsoc >/dev/null && chgrp hnsoc "$ETC"

genpw() { echo "$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 26)aZ9@"; }  # API 정책: 대·소문자, 숫자, 기호
# 자체 서명 인증서는 이름 검증이 불가능하므로(SAN 없음) 공개키를 고정한다. -k여도 고정값이 다르면 curl이 연결을 끊는다.
api() { curl -sS -k --pinnedpubkey "$PIN" "$@"; }
# 토큰·비밀번호·본문은 명령 인자가 아니라 fd로 넘긴다(다른 로컬 사용자가 /proc에서 볼 수 없게). printf는 bash 내장.
bearer() { printf 'header = "Authorization: Bearer %s"\n' "$TOKEN"; }
call() { # call METHOD PATH [JSON]
  local m="$1" p="$2" d="${3:-}"
  if [ -n "$d" ]; then printf '%s' "$d" | api -X "$m" "$API$p" -K <(bearer) -H 'Content-Type: application/json' --data-binary @-
  else api -X "$m" "$API$p" -K <(bearer); fi
}
jget() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {'d': d}))" "$1"; }

# 1) 바인딩: host 줄을 127.0.0.1로(주석 포함 기존 host 줄 제거 후 추가)
if ! grep -qE "^host: \['127\.0\.0\.1'\]" "$APICONF"; then
  cp -pn "$APICONF" "$APICONF.orig-$(date +%Y%m%d)" || true
  sed -i -E '/^#? ?host:/d' "$APICONF"
  printf "host: ['127.0.0.1']\n" >> "$APICONF"
  systemctl restart wazuh-manager
fi
for i in $(seq 1 60); do curl -sk -o /dev/null "$API/" && break; sleep 2; done
[ -s "$CRT" ] || { echo "API 인증서가 없습니다: $CRT" >&2; exit 1; }
PIN="sha256//$(openssl x509 -in "$CRT" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)"

# 2) 관리자 인증: 저장된 비밀번호가 있으면 그것으로, 없으면 설치 기본값으로 로그인해 즉시 변경
ADMIN_PASS_FILE="$ETC/wazuh-admin.pass"
login() { api -K <(printf 'user = "%s:%s"\n' "${2:-wazuh}" "$1") -X POST "$API/security/user/authenticate?raw=true"; }
userid() { call GET "/security/users?search=$1" | jget "[u['id'] for u in d['data']['affected_items'] if u['username']=='$1'][0]"; }
if [ -s "$ADMIN_PASS_FILE" ]; then
  TOKEN="$(login "$(cat "$ADMIN_PASS_FILE")")"
else
  TOKEN="$(login wazuh)"
  case "$TOKEN" in eyJ*) ;; *) echo "기본 계정으로 로그인하지 못했습니다: $TOKEN" >&2; exit 1;; esac
  NEW="$(genpw)"
  call PUT "/security/users/$(userid wazuh)" "{\"password\": \"$NEW\"}" | jget "d['error']" | grep -qx 0 \
    || { echo "wazuh 비밀번호 변경 실패" >&2; exit 1; }
  (umask 077; printf '%s' "$NEW" > "$ADMIN_PASS_FILE")   # 바뀐 것을 확인한 뒤에만 기록
  echo "  wazuh password changed"
  sleep 2; TOKEN="$(login "$NEW")"                         # 비밀번호를 바꾸면 기존 토큰은 무효가 된다
fi
case "$TOKEN" in eyJ*) ;; *) echo "관리자 로그인 실패: $TOKEN" >&2; exit 1;; esac

# wazuh-wui(쓰지 않는 계정): 기본 비밀번호로 로그인되면 버리는 무작위 값으로 바꾼다
case "$(login wazuh-wui wazuh-wui)" in eyJ*)
  call PUT "/security/users/$(userid wazuh-wui)" "{\"password\": \"$(genpw)\"}" | jget "'  wazuh-wui password changed: '+str(d['error'])";;
esac

# 3) RBAC: 정책·역할·사용자를 이름으로 찾아 없으면 만든다
ensure() { # ensure KIND NAME JSON → id   (KIND: policies|roles|users)
  local kind="$1" name="$2" body="$3" key=name id
  [ "$kind" = users ] && key=username
  id="$(call GET "/security/$kind?search=$name&limit=500" | jget "next((str(x['id']) for x in d['data']['affected_items'] if x['$key']=='$name'), '')")"
  if [ -z "$id" ]; then
    id="$(call POST "/security/$kind" "$body" | jget "str(d['data']['affected_items'][0]['id']) if d.get('data',{}).get('affected_items') else ''")"
  fi
  [ -n "$id" ] || { echo "$kind '$name'을(를) 만들지 못했습니다" >&2; return 1; }
  echo "$id"
}
# Wazuh는 내용이 같은 정책을 두 번 만들 수 없다(오류 4009). 기본 정책에 같은 것이 있는 둘은 그것을 쓴다.
P_LOGTEST="$(ensure policies logtest_all_logtest '{}')"        # logtest:run / *:*:* / allow
P_AR="$(ensure policies agents_commands_agents '{}')"          # active-response:command / agent:id:* / allow
P_AR_DENY="$(ensure policies hnsoc_ar_deny_manager '{"name":"hnsoc_ar_deny_manager","policy":{"actions":["active-response:command"],"resources":["agent:id:000"],"effect":"deny"}}')"
P_AGENT_READ="$(ensure policies hnsoc_agent_read '{"name":"hnsoc_agent_read","policy":{"actions":["agent:read"],"resources":["agent:id:*"],"effect":"allow"}}')"
R_RO_BUILTIN="$(call GET '/security/roles?search=readonly&limit=500' | jget "next(str(x['id']) for x in d['data']['affected_items'] if x['name']=='readonly')")"
R_RO="$(ensure roles hnsoc_observe '{"name":"hnsoc_observe"}')"
R_AR="$(ensure roles hnsoc_respond '{"name":"hnsoc_respond"}')"
call POST "/security/roles/$R_RO/policies?policy_ids=$P_LOGTEST" >/dev/null
# 정책은 순서대로 적용되어 뒤의 것이 이긴다 → 거부(Manager 000)를 마지막에 둔다
call POST "/security/roles/$R_AR/policies?policy_ids=$P_AGENT_READ,$P_AR,$P_AR_DENY" >/dev/null

SECRETS="$ETC/secrets.env"
touch "$SECRETS"; chmod 640 "$SECRETS"; getent group hnsoc >/dev/null && chown root:hnsoc "$SECRETS"
setsecret() { sed -i "/^$1=/d" "$SECRETS"; printf '%s=%s\n' "$1" "$2" >> "$SECRETS"; }
mkuser() { # mkuser NAME ROLE_IDS ENV_PREFIX — 매번 비밀번호를 새로 발급해 secrets.env와 일치시킨다
  local name="$1" roles="$2" prefix="$3" pw id
  pw="$(genpw)"
  id="$(ensure users "$name" "{\"username\":\"$name\",\"password\":\"$pw\"}")"
  call PUT "/security/users/$id" "{\"password\": \"$pw\"}" >/dev/null
  call POST "/security/users/$id/roles?role_ids=$roles" >/dev/null
  setsecret "${prefix}_USER" "$name"; setsecret "${prefix}_PASS" "$pw"
  echo "  $name (id $id) roles=$roles"
}
mkuser hnsoc-ro "$R_RO_BUILTIN,$R_RO" HNSOC_WAZUH_RO
mkuser hnsoc-ar "$R_AR" HNSOC_WAZUH_AR

# 대응 계정으로 직접 로그인해, 적용된 정책에서 Manager(000)가 거부인지 확인한다(읽기 전용 조회)
AR_PASS="$(grep '^HNSOC_WAZUH_AR_PASS=' "$SECRETS" | cut -d= -f2-)"
sleep 2   # Wazuh는 보안 설정이 바뀐 초(秒)와 같거나 이전에 발급된 토큰을 무효로 본다
TOKEN="$(login "$AR_PASS" hnsoc-ar)" call GET /security/users/me/policies | python3 -I -c '
import json, sys
p = json.load(sys.stdin)["data"].get("active-response:command", {})
print("  hnsoc-ar active-response:command =", p)
sys.exit(0 if p.get("agent:id:000") == "deny" and p.get("agent:id:*") == "allow" else 1)
' || { echo "RBAC 확인 실패: hnsoc-ar가 Manager(000)에 대응할 수 있거나 정책 형태가 예상과 다릅니다." >&2; exit 1; }

# 4) 인증서 고정
install -m 0644 "$CRT" "$ETC/wazuh-api.crt"
echo "API 인증서 SHA-256: $(openssl x509 -in "$ETC/wazuh-api.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
echo "완료. 바인딩 확인: ss -ltnp | grep 55000"
