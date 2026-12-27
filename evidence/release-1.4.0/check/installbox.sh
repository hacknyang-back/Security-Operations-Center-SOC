#!/usr/bin/env bash
# root 없이 설치본을 확인한다: 빈 /opt, /etc, /var를 가진 이름공간(bwrap, 네트워크 없음) 안에서 진짜 install.sh와 soc-ctl을 돌린다.
#   installbox.sh <옛 소스> <새 소스> <일할 폴더>      일할 폴더의 wheels/에 requirements.txt의 꾸러미를 미리 받아 둔다
# 진짜가 아닌 것: systemd(유닛 파일의 ExecStart와 Environment를 읽어 그대로 띄우는 대역. 격리와 메모리 상한은 걸리지 않는다),
# 계정 분리(이 이름공간에는 사용자가 하나라 hnsoc도 root도 같은 번호다), Wazuh(받아 둔 로그 파일만 있다). 그래서 권한에 관한 확인은 여기서 하지 않는다.
set -euo pipefail
OLD="$(realpath "$1")" NEW="$(realpath "$2")" W="$(realpath "$3")" HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$W/bin" "$W/etc"
printf 'root:x:0:0:root:/root:/bin/sh\nhnsoc:x:0:0::/var/lib/hacknyang-soc:/usr/sbin/nologin\n' > "$W/etc/passwd"; printf 'root:x:0:\nhnsoc:x:0:\n' > "$W/etc/group"
cat > "$W/bin/sudo" <<'X'
#!/bin/bash
while [[ "$1" == -* ]]; do case "$1" in -u) shift 2;; *) shift;; esac; done; exec "$@"
X
cat > "$W/bin/systemctl" <<'X'
#!/bin/bash
op=$1; shift; rc=0
for u in "$@"; do case "$u" in -*|MainPID) continue;; esac
  u=${u%.service}; f=/etc/systemd/system/$u.service; p=/run/$u.pid; up() { [ -f $p ] && kill -0 "$(cat $p)" 2>/dev/null; }
  case $op in
    stop|restart|start) [ -f $f ] || continue
      [ $op = start ] && up && continue
      if up; then kill "$(cat $p)"; while up; do sleep .1; done; fi; [ $op = stop ] && continue
      ( cd "$(sed -n 's/^WorkingDirectory=//p' $f)" && set -a && eval "$(sed -n 's/^Environment=//p' $f | tr ' ' '\n')" && for e in $(sed -n 's/^EnvironmentFile=-*//p' $f); do [ ! -f $e ] || . $e; done
        setsid $(sed -n 's/^ExecStart=//p' $f) >> /run/$u.log 2>&1 < /dev/null & echo $! > $p );;
    show) if up; then cat $p; else echo 0; fi;;
    is-active) if up; then echo active; else echo inactive; rc=3; fi;;
  esac
done; exit $rc
X
chmod +x "$W"/bin/*
etc=(); for e in /etc/*; do n=${e##*/}; case "$n" in passwd|group|shadow|gshadow|sudoers*|systemd|hacknyang-soc|ssl) continue;; esac; [ -r "$e" ] || continue
  if [ -L "$e" ]; then etc+=(--symlink "$(readlink "$e")" "$e"); else etc+=(--ro-bind "$e" "$e"); fi; done
exec bwrap --unshare-user --uid 0 --gid 0 --unshare-net --unshare-pid --unshare-ipc --unshare-uts --hostname soc-box --cap-add ALL --die-with-parent \
  --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run --tmpfs /var --dir /var/tmp --dir /var/lib --tmpfs /opt --tmpfs /root --tmpfs /usr/local/bin --tmpfs /etc "${etc[@]}" --ro-bind /etc/ssl/openssl.cnf /etc/ssl/openssl.cnf \
  --dir /etc/systemd/system --tmpfs /mnt --ro-bind "$W/etc/passwd" /etc/passwd --ro-bind "$W/etc/group" /etc/group --ro-bind "$OLD" /mnt/old --ro-bind "$NEW" /mnt/new --ro-bind "$HERE" /mnt/check --ro-bind "$W" /mnt/work \
  --setenv PATH "/mnt/work/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin" --setenv PIP_NO_INDEX 1 --setenv PIP_FIND_LINKS /mnt/work/wheels --setenv HNSOC_BASE https://127.0.0.1:8443 --setenv WANT "$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$NEW/soc/config.py")" \
  bash /mnt/check/installbox-steps.sh
