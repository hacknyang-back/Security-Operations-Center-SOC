#!/usr/bin/env bash
# installbox.sh가 이름공간 안에서 부른다.
set -uo pipefail
ip link set lo up; ip addr add 192.0.2.10/32 dev lo; bad=0; cd /root
route() { if [ "$1" = on ]; then ip route replace default dev lo src 192.0.2.10; else ip route del default 2>/dev/null; fi; }   # 바깥으로 가는 길이 있는 척(밖으로 나가지는 않는다)
route on
PY=/opt/hacknyang-soc/.venv/bin/python CHK=/mnt/check/upgrade.py
step() { echo; echo "== $*"; }
want() { local d="$1"; shift; if "$@" > /tmp/out 2>&1; then echo "PASS  $d"; else echo "FAIL  $d"; tail -15 /tmp/out; bad=$((bad+1)); fi; }
refuse() { local d="$1"; shift; if "$@" > /tmp/out 2>&1; then echo "FAIL  $d (성공해 버림)"; bad=$((bad+1)); else echo "PASS  $d — 종료 코드 $?: $(grep -v '^$' /tmp/out | tail -1 | cut -c1-160)"; fi; }
run() { $PY "$@" || bad=$((bad+1)); }
logs() { rm -rf /var/ossec; mkdir -p /var/ossec/logs/alerts /var/ossec/logs/archives; cp /mnt/work/logs/alerts.json /var/ossec/logs/alerts/; cp /mnt/work/logs/archives.json /var/ossec/logs/archives/
  sed -n '$s/"full_log":.*/"full_log":"hnsoc-app: hnsoc-secret login password=Hunter-9x user=bob","decoder":{},"location":"journald"}/p' /mnt/work/logs/archives.json | sed 's/"id":"1[0-9.]*"/"id":"1798351999.1"/' >> /var/ossec/logs/archives/archives.json; }

step "새로 설치: 새 판"
want "install.sh" bash /mnt/new/scripts/install.sh --bind 127.0.0.1
want "설치본이 목록과 같음" soc-ctl verify
want "로그인 화면이 열림" bash -c 'for i in $(seq 40); do curl -sk https://127.0.0.1:8443/login | grep -q "v'"$WANT"'\|password" && exit 0; sleep .5; done; exit 1'
want "개발용 파일이 설치본에 없음" bash -c '! ls -d /opt/hacknyang-soc/memory /opt/hacknyang-soc/CLAUDE.md /opt/hacknyang-soc/evidence 2>/dev/null | grep .'
want "한 번 더 설치해도 됨" bash /mnt/new/scripts/install.sh --bind 127.0.0.1
soc-ctl stop; rm -rf /opt/hacknyang-soc* /etc/hacknyang-soc /var/lib/hacknyang-soc /etc/systemd/system/*

step "옛 판을 설치하고 쓰던 사람처럼 자료를 만듦"
want "옛 판 install.sh" bash /mnt/old/scripts/install.sh --bind 127.0.0.1
[ -f /etc/hacknyang-soc/wazuh-api.crt ] || cp /etc/hacknyang-soc/tls/server.crt /etc/hacknyang-soc/wazuh-api.crt      # Wazuh가 없어 setup-api.sh가 만드는 것을 대신한다
sleep 3; logs; sleep 6
run $CHK before

step "올리다가 실패하고 되돌림"
cp -r /mnt/new /tmp/broken-start; sed -i 's/^if __name__/raise RuntimeError("일부러 못 켜지게 한 판")\n&/' /tmp/broken-start/soc/web.py
cp -r /mnt/new /tmp/broken-pip; echo 'colorama==0.4.6 --hash=sha256:0000000000000000000000000000000000000000000000000000000000000000' >> /tmp/broken-pip/requirements.txt
for b in broken-start broken-pip; do
  run $CHK again
  soc-ctl update /tmp/$b > /tmp/out 2>&1; echo "$b: 옛 판의 update 종료 코드 $?, 끝줄: $(grep -v '^$' /tmp/out | tail -1 | cut -c1-140)"
  echo "$b 뒤의 로그인 화면: $(curl -sk -m 5 -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/login) (000이면 열리지 않음. pip에서 멈추면 돌던 옛 콘솔이 그대로 떠 있다)"
  want "$b: rollback" soc-ctl rollback
  want "$b: 되돌린 설치본이 목록과 같음" soc-ctl verify
  run $CHK kept
done

step "새 판으로 올림"
run $CHK again
want "backup" soc-ctl backup
want "update" soc-ctl update /mnt/new
want "설치본이 목록과 같음" soc-ctl verify
sleep 3; run $CHK after

step "백업과 복구, 되돌리기와 다시 올리기"
run $CHK restore
want "rollback" soc-ctl rollback; want "verify" soc-ctl verify; run $CHK opens
want "다시 update" soc-ctl update /mnt/new; want "verify" soc-ctl verify; run $CHK opens
refuse "켜지지 않는 판으로 올리면 update가 그렇게 말함" soc-ctl update /tmp/broken-start
want "rollback" soc-ctl rollback; want "verify" soc-ctl verify; run $CHK opens
step "바깥으로 가는 길이 없는 망에서"
route off
want "새 판: update" soc-ctl update /mnt/new; want "verify" soc-ctl verify; run $CHK opens
want "새 판에서 옛 판으로 rollback" soc-ctl rollback; want "verify" soc-ctl verify; run $CHK opens
want "새 판의 soc-ctl로 옛 판을 올림" soc-ctl update /mnt/old; want "verify" soc-ctl verify
soc-ctl update /mnt/old > /tmp/out 2>&1; echo "견줌: 옛 판을 옛 판으로 update하면 종료 코드 $?, 나온 글 $(wc -c < /tmp/out)바이트, 설치본의 코드: $(ls /opt/hacknyang-soc/soc 2>/dev/null | wc -l)개"
refuse "견줌: 옛 판은 여기서 rollback도 되지 않음" soc-ctl rollback
want "새 소스의 soc-ctl로 rollback하면 됨" bash /mnt/new/scripts/soc-ctl rollback; want "verify" soc-ctl verify; run $CHK opens
want "새 판으로 update" soc-ctl update /mnt/new; want "verify" soc-ctl verify; run $CHK opens
step "서비스 로그의 오류(일부러 못 켜지게 한 것은 뺌)"
grep -E "Traceback|ERROR|RuntimeError" /run/hnsoc-*.log | sort | uniq -c | head
soc-ctl stop
echo; echo "단계 실패 $bad건"; exit $((bad > 0))
