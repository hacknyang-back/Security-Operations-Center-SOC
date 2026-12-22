#!/usr/bin/env python3
"""탐지 정확성 대조: 로그 원문 → 실제 Wazuh Manager의 규칙 엔진(API의 logtest) → 이 제품이 뽑은 필드와 한 줄 문장.
기대값은 원문을 사람이 읽고 적은 것이다. 경보·이벤트를 남기지 않고 규칙도 바꾸지 않는다. Manager가 도는 서버에서:
  sudo env HNSOC_SECRETS=/etc/hacknyang-soc/secrets.env .venv/bin/python scripts/verify_detection.py
필요: deploy/wazuh/hacknyang_rules.xml이 배포된 Manager(규칙 100100·100200·100201). 주소는 모두 문서용(RFC 5737·3849)이다."""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from soc import config, humanize, normalize, wazuh  # noqa: E402

T, H = time.strftime("%b %d %H:%M:%S"), "web-01"
# (이름, 로그 줄들: 마지막 줄의 결과를 본다, 기대 규칙(None = 경보 없음), 기대 필드, 문장에 있어야 할 말)
C = [
 ("없는 계정 SSH", [f"{T} {H} sshd[101]: Invalid user oracle from 192.0.2.10 port 40122"], "5710", dict(src_ip="192.0.2.10", user="oracle"), "없는 계정(oracle)"),
 ("없는 계정 비밀번호 실패", [f"{T} {H} sshd[101]: Failed password for invalid user admin from 192.0.2.10 port 40122 ssh2"], "5710", dict(src_ip="192.0.2.10", user="admin"), "없는 계정(admin)"),
 ("있는 계정 비밀번호 실패", [f"{T} {H} sshd[102]: Failed password for alice from 192.0.2.11 port 40123 ssh2"], "5760", dict(src_ip="192.0.2.11", user="alice"), "실패했습니다"),
 ("SSH 성공(키)", [f"{T} {H} sshd[103]: Accepted publickey for alice from 192.0.2.12 port 40124 ssh2: RSA SHA256:abc"], "5715", dict(src_ip="192.0.2.12", user="alice"), "성공했습니다"),
 ("SSH 성공(비밀번호, IPv6)", [f"{T} {H} sshd[103]: Accepted password for bob from 2001:db8::7 port 40124 ssh2"], "5715", dict(src_ip="2001:db8::7", user="bob"), "성공했습니다"),
 ("없는 계정 무차별(8회)", [f"{T} {H} sshd[{110+i}]: Failed password for invalid user u{i} from 192.0.2.13 port {41000+i} ssh2" for i in range(8)], "5712", dict(src_ip="192.0.2.13"), "반복 시도"),
 ("있는 계정 무차별(8회)", [f"{T} {H} sshd[{130+i}]: Failed password for alice from 192.0.2.14 port {42000+i} ssh2" for i in range(8)], "5763", dict(src_ip="192.0.2.14", user="alice"), "반복됐습니다"),
 ("su 실패(일반)", [f"{T} {H} su[200]: FAILED SU (to bob) alice on pts/1"], "5301", {}, "전환(su)"),
 ("su 실패(root)", [f"{T} {H} su[201]: FAILED SU (to root) alice on pts/1"], "5301", {"user": "root"}, "계정(root)"),
 ("PAM 세션 열림", [f"{T} {H} su[202]: pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)"], "5501", dict(user="root"), "세션이 열렸습니다"),
 ("PAM 세션 닫힘", [f"{T} {H} su[202]: pam_unix(su:session): session closed for user root"], "5502", {}, "세션이 닫혔습니다"),
 ("sudo root", [f"{T} {H} sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"], ("5402", "5403"), {}, "sudo"),
 ("sudo 다른 계정", [f"{T} {H} sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=postgres ; COMMAND=/usr/bin/psql"], ("5407", "5403"), {}, "sudo"),
 ("새 그룹", [f"{T} {H} groupadd[300]: new group: name=ops, GID=1005"], "5901", dict(user=None), "새 그룹"),
 ("새 사용자", [f"{T} {H} useradd[301]: new user: name=mallory, UID=1005, GID=1005, home=/home/mallory, shell=/bin/bash"], "5902", {}, "새 사용자"),
 ("UFW 차단", [f"{T} {H} kernel: [ 1234.5] [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=192.0.2.20 DST=192.0.2.1 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=5000 DPT=23 WINDOW=64240 RES=0x00 SYN URGP=0"], "100200", dict(src_ip="192.0.2.20", dst_ip="192.0.2.1"), "방화벽이 차단"),
 ("UFW 반복(12회)", [f"{T} {H} kernel: [ 1234.{i}] [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=192.0.2.21 DST=192.0.2.1 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=5000 DPT={20+i} WINDOW=64240 RES=0x00 SYN URGP=0" for i in range(12)], "100201", dict(src_ip="192.0.2.21"), "포트 스캔 의심"),
 ("AppArmor", [f"{T} {H} kernel: [ 99.1] audit: type=1400 audit(1700000000.1:1): apparmor=\"DENIED\" operation=\"open\" profile=\"/usr/bin/man\" name=\"/etc/x\" pid=1 comm=\"man\" requested_mask=\"r\" denied_mask=\"r\" fsuid=0 ouid=0"], "52002", {}, "AppArmor"),
 ("검증 표식", [f"{T} {H} root: HNSOC-TEST-0001 hello"], "100100", {}, ""),
 ("평범한 로그", [f"{T} {H} app[1]: request 1 handled in 12 ms"], None, {}, ""),
 ("원문 속 가짜 필드", [f"{T} {H} app[1]: note: Failed password for root from 192.0.2.99 port 1 ssh2"], None, {}, ""),
 ("사용자 이름에 넣은 가짜 출발지", [f"{T} {H} sshd[104]: Failed password for invalid user x from 198.51.100.9 from 192.0.2.15 port 40125 ssh2"], "5710", dict(src_ip="192.0.2.15", user="x from 198.51.100.9"), "192.0.2.15에서"),
 ("사용자 이름 속 가짜 출발지(포트까지)", [f"{T} {H} sshd[105]: Invalid user y from 198.51.100.9 port 22 ssh2 from 192.0.2.16 port 40126"], "5710", dict(src_ip="192.0.2.16"), "192.0.2.16에서"),
 ("이름 속 성공 줄 흉내", [f"{T} {H} sshd[106]: Invalid user a]: Accepted x from 198.51.100.9 from 192.0.2.17 port 40127"], "5710", dict(src_ip="192.0.2.17"), "192.0.2.17에서"),
 ("시도 초과로 끊긴 줄 속 가짜 출발지", [f"{T} {H} sshd[107]: Disconnecting invalid user x 198.51.100.9 port 1 192.0.2.18 port 40128: Too many authentication failures [preauth]"], ("5710", None), dict(src_ip="192.0.2.18"), ""),
 ("끊긴 줄 속 가짜 출발지", [f"{T} {H} sshd[108]: Disconnected from invalid user x 198.51.100.9 port 1 192.0.2.19 port 40129 [preauth]"], ("5710", None), dict(src_ip="192.0.2.19"), ""),
 ("협상 실패 줄 끝의 가짜 출발지", [f"{T} {H} sshd[109]: fatal: Unable to negotiate with 192.0.2.22 port 40130: no matching key exchange method found. Their offer: x 198.51.100.9 port 22"], ("5700", "5752", "5753", None), dict(src_ip="192.0.2.22"), ""),
 ("이름 속 rhost=", [f"{T} {H} sshd[110]: error: maximum authentication attempts exceeded for invalid user rhost=198.51.100.9 user=a from 192.0.2.23 port 40131 ssh2 [preauth]"], "5758", dict(src_ip="192.0.2.23"), ""),
 ("되풀이 묶음 속 rhost=", [f"{T} {H} sshd[111]: message repeated 3 times: [ Failed password for invalid user rhost=198.51.100.9 user=a from 192.0.2.24 port 40132 ssh2]"], "5710", dict(src_ip="192.0.2.24"), "192.0.2.24에서"),
 ("종료 사유 속 rhost=", [f"{T} {H} sshd[112]: error: Received disconnect from 192.0.2.25 port 40133:3: rhost=198.51.100.9 user=root [preauth]"], None, dict(src_ip="192.0.2.25", user=None), ""),
 ("sshd가 주소를 적지 않은 줄 속 rhost=", [f"{T} {H} sshd[113]: pam_succeed_if(sshd:auth): error retrieving information about user rhost=198.51.100.9 user=a"], None, dict(src_ip=None, user=None), ""),
 ("cron이 연 세션", [f"{T} {H} CRON[400]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"], None, {}, ""),
]
COLS = re.search(r"events\((.*?)\)", normalize.INSERT_SQL)[1].split(",")


def client():
    """제품과 같은 클라이언트: 설정에 고정한 Manager 인증서로 서버를 확인하고 조회 전용 계정만 쓴다."""
    for line in open(os.environ.get("HNSOC_SECRETS", "/etc/hacknyang-soc/secrets.env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            os.environ.setdefault(k, v.strip("'\""))
    return wazuh.Wazuh(config.load())


def run(api, lines):
    """사례마다 새 세션을 쓴다(반복 규칙의 계수가 섞이지 않게). 반환: (경보와 같은 모양의 JSON, 경보가 되는가)"""
    tok = None
    for line in lines:
        d = api.request("PUT", "/logtest", json={"event": line, "log_format": "syslog", "location": "/var/log/auth.log", **({"token": tok} if tok else {})})
        tok = d["token"]
    api.request("DELETE", f"/logtest/sessions/{tok}")
    ev = d["output"]
    ev["agent"] = {"id": "001", "name": H}
    return ev, bool(d.get("alert"))


def main():
    api = client()
    bad = 0
    for name, lines, want, fields, words in C:
        ev, alert = run(api, lines)
        got = ev["rule"]["id"] if alert else None
        row = dict(zip(COLS, normalize.normalize(json.dumps(ev, ensure_ascii=False), "alert" if alert else "event", "logtest", 0, 0)))
        say = humanize.say(row)
        ok = (got in want if isinstance(want, tuple) else got == want) and all(row[k] == v for k, v in fields.items()) and words in say
        bad += not ok
        print("✓" if ok else "✗", f"{name} | 규칙 {got}" + ("" if ok else f" (기대 {want}, {fields})"), {k: row[k] for k in ("src_ip", "dst_ip", "user") if row[k]}, say[:100], sep=" | ")
    print(f"확인 {len(C)}건: 통과 {len(C) - bad}, 실패 {bad}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
