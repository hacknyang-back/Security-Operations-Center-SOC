#!/bin/bash
# 진짜 sshd가 틀린 비밀번호 한 번에 남기는 줄의 순서를 다시 얻는 방법. 네트워크가 없는 임시 컨테이너 안에서만 돌린다.
#   docker run --rm --network none -v "$PWD/out:/out" -v "$PWD/sshd-order.sh:/run.sh:ro" <아래 꾸러미를 넣은 ubuntu:24.04> bash /run.sh
#   꾸러미: openssh-server openssh-client rsyslog sshpass iproute2 python3, 계정: student
# 나온 /out/auth.log를 공식 이미지 wazuh/wazuh-manager의 /var/ossec/bin/wazuh-logtest에 넣으면 sshd_alerts.json의 경보가 나온다.
# inside a container without network: real sshd, wrong passwords only
sed -i 's/^module(load="imklog".*//' /etc/rsyslog.conf; rsyslogd; sleep 1
ssh-keygen -A >/dev/null; /usr/sbin/sshd -p 2222; sleep 1
try(){ local src=$1 user=$2 n=$3; echo "## src=$src user=[$user] prompts=$n pw=${4:-wrong}" >> /out/marks; logger -p auth.info -t MARK "src=$src user=[$user] n=$n ${4:-wrong}"
  sshpass -p "${4:-wrong}" ssh -b $src -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=$n -l "$user" 127.0.0.1 true 2>/dev/null; sleep 1.2; }
rm -f /out/marks
try 127.0.0.11 ghost 1
try 127.0.0.12 student 1
try 127.0.0.13 Root 1
try 127.0.0.14 root 1
try 127.0.0.15 "" 1
try 127.0.0.16 student 1 right-lab-only
# several passwords on one connection (expect types each time)
cat > /tmp/multi.py <<'P'
import pty,os,sys,time,select
src,user,n=sys.argv[1],sys.argv[2],int(sys.argv[3])
pid,fd=pty.fork()
if pid==0: os.execvp("ssh",["ssh","-b",src,"-p","2222","-o","StrictHostKeyChecking=no","-o","UserKnownHostsFile=/dev/null","-o","PubkeyAuthentication=no","-o","NumberOfPasswordPrompts=%d"%n,"-l",user,"127.0.0.1"])
buf=b""
try:
    while True:
        r,_,_=select.select([fd],[],[],8)
        if not r: break
        d=os.read(fd,1000); buf+=d
        if b"assword:" in buf: buf=b""; os.write(fd,b"wrong\n")
except OSError: pass
P
for a in "127.0.0.21 ghost2 3" "127.0.0.22 student 3" "127.0.0.23 ghost3 6"; do set -- $a; logger -p auth.info -t MARK "multi src=$1 user=$2 n=$3"; python3 /tmp/multi.py $1 $2 $3; sleep 1.2; done
cp /var/log/auth.log /out/auth.log; sshd -V 2>&1 | head -1; chmod 644 /out/*
