#!/usr/bin/env python3
"""STEP 05 호스트 검사(비밀값·네트워크·행위·무결성). 설치된 SOC VM에서 root로 실행한다.
     sudo -n python3 scripts/security/host_checks.py <출력 폴더> [secrets,network,behavior,integrity]
   결과는 <출력 폴더>/step05-results.tsv 에 덧붙인다(PASS/FAIL, 분야, 항목, 실제 값).
   비밀값은 읽어서 '몇 번 나오는지'만 센다. 값·그 일부·해시를 화면과 파일에 남기지 않는다.
   바꾸는 것: 없음(백업 복원 확인은 임시 폴더에 풀고 지운다, 초기 관리자 비밀번호 확인은 로그인 한 번 뒤 로그아웃)."""
import csv, glob, hashlib, base64, json, os, pwd, re, sqlite3, ssl, stat, subprocess, sys, tarfile, tempfile, time
import ipaddress
import urllib.parse, urllib.request, http.cookiejar

OUT = sys.argv[1]
ONLY = (sys.argv[2] if len(sys.argv) > 2 else "secrets,network,behavior,integrity").split(",")
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ETC, VAR, OPT = "/etc/hacknyang-soc", "/var/lib/hacknyang-soc", "/opt/hacknyang-soc"
# Read the same root-owned, single IPv4 bind address written by install.sh.
# Never send verification credentials to an arbitrary environment URL.
with open(f"{ETC}/soc.yaml", encoding="utf8") as config_file:
    address = next(line.split()[1] for line in config_file if line.startswith("  host: "))
HOST = str(ipaddress.IPv4Address(address.strip("'\"")))
BASE = f"https://{HOST}:8443"
rows = []


def note(area, what, ok, actual=""):
    rows.append(["PASS" if ok else "FAIL", area, what, str(actual)[:300]])
    print(("✓" if ok else "✗"), area, "›", what, ("⇒ " + str(actual)[:300]) if actual != "" else "")


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, errors="replace", **k).stdout


def mode(p):
    st = os.stat(p)
    return f"{stat.S_IMODE(st.st_mode):04o} {pwd.getpwuid(st.st_uid).pw_name}"


def pids(unit):
    main = sh("systemctl", "show", unit, "-p", "MainPID", "--value").strip()
    kids = sh("pgrep", "-P", main).split() if main != "0" else []
    return [main] + kids


def secret_values():
    """이름 → 값. 계정 이름(_USER)은 비밀이 아니라 뺀다. 8자 미만은 우연히 겹치므로 뺀다."""
    vals = {}
    for line in open(f"{ETC}/secrets.env", encoding="utf-8"):
        k, _, v = line.strip().partition("=")
        if k and not k.endswith("_USER"):
            vals[k] = v.strip("'\"")
    for name, p in (("verify-account.pass", f"{ETC}/verify-account.pass"), ("wazuh-admin.pass", f"{ETC}/wazuh-admin.pass"),
                    ("authd.pass", "/var/ossec/etc/authd.pass"), ("initial-admin-password", f"{VAR}/initial-admin-password")):
        if os.path.exists(p):
            vals[name] = open(p, encoding="utf-8").read().strip()
    return {k: v for k, v in vals.items() if len(v) >= 8}


def count_in(data: bytes, vals):
    """값 자체와 흔한 변형(base64, URL 인코딩)이 나오는 횟수. 이름별 개수만 돌려준다."""
    hit = {}
    for k, v in vals.items():
        n = sum(data.count(x) for x in {v.encode(), base64.b64encode(v.encode()), urllib.parse.quote(v, safe="").encode()})
        if n:
            hit[k] = n
    return hit


def count_stream(chunks, vals):
    """큰 입력을 조각으로 읽으며 센다(조각 경계에 걸친 값도 잡도록 끝 512바이트를 겹친다)."""
    hit, tail = {}, b""
    for chunk in chunks:
        for k, n in count_in(tail + chunk, vals).items():
            hit[k] = hit.get(k, 0) + n
        tail = chunk[-512:]
    return hit


def cmd_chunks(*a):
    with subprocess.Popen(a, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as pr:
        while chunk := pr.stdout.read(8 << 20):
            yield chunk


def file_chunks(paths):
    for p in paths:
        with open(p, "rb") as f:
            while chunk := f.read(8 << 20):
                yield chunk
        yield b"\0" * 600


def secrets():
    want = {f"{ETC}/secrets.env": "0640 root", f"{ETC}/soc.yaml": "0640 root", f"{ETC}/verify-account.pass": "0600 root",
            f"{ETC}/wazuh-admin.pass": "0600 root", f"{ETC}/tls/server.key": "0640 root", f"{ETC}/tls/ca.key": "0600 root",
            f"{VAR}": "0750 hnsoc", f"{VAR}/soc.db": "0600 hnsoc", f"{VAR}/events.db": "0600 hnsoc", f"{VAR}/backups": "0750 hnsoc"}
    wrong = {p: mode(p) if os.path.exists(p) and not os.path.islink(p) else "missing or symlink" for p, m in want.items() if not os.path.exists(p) or os.path.islink(p) or mode(p) != m}
    note("비밀", f"비밀값·키·DB 파일 {len(want)}개의 소유자와 권한이 기대와 같음", not wrong, wrong or "")
    loose = [p for d in (ETC, VAR) for r, ds, fs in os.walk(d) for p in (os.path.join(r, f) for f in fs)
             if os.stat(p).st_mode & 0o004 and not p.endswith((".crt",)) and "/ai-work/" not in p and "/measure/" not in p]
    note("비밀", "설정·데이터 폴더에 모든 사용자가 읽을 수 있는 파일은 공개 인증서뿐", not loose, loose[:5] or "")
    readable = [p for p in list(want) + [f"{VAR}/initial-admin-password", "/var/ossec/etc/authd.pass"] if os.path.isfile(p)
                and subprocess.run(["sudo", "-n", "-u", "nobody", "cat", p], capture_output=True).returncode == 0]
    note("비밀", "다른 사용자(nobody)로는 비밀값·키·DB를 읽지 못함", not readable, readable or "")
    ingest_env = open(f"/proc/{pids('hnsoc-ingest')[0]}/environ", "rb").read()
    vals = secret_values()
    note("비밀", "수집 서비스(hnsoc-ingest)의 환경에는 비밀값이 없음(대응·AI 권한은 콘솔 서비스만)", not count_in(ingest_env, vals), count_in(ingest_env, vals) and list(count_in(ingest_env, vals)) or "")

    # 비밀값이 새어 나갈 수 있는 곳마다 횟수를 센다
    places = {
        "모든 프로세스의 명령 인자": b"\0".join(open(p, "rb").read() for p in glob.glob("/proc/[0-9]*/cmdline") if os.path.exists(p)),
        "콘솔·수집 서비스가 아닌 프로세스의 환경": b"\0".join(
            open(p, "rb").read() for p in glob.glob("/proc/[0-9]*/environ")
            if p.split("/")[2] not in pids("hnsoc-web") + [str(os.getpid())] and os.path.exists(p) and _readable(p)),
        "soc.db(+WAL): 감사 기록·설정·AI 분석 기록": b"".join(open(p, "rb").read() for p in glob.glob(f"{VAR}/soc.db*")),
        "Wazuh 로그(ossec.log, api.log)": b"".join(open(p, "rb").read() for p in glob.glob("/var/ossec/logs/*.log")),
        "설치 폴더(/opt/hacknyang-soc, .venv 제외)": _tree(OPT, skip=("/.venv/",)),
        "저장소 작업 폴더(.git 포함)": _tree(REPO, skip=("/node_modules/", "/.venv/")),
        "셸 기록(.bash_history)": b"".join(open(p, "rb").read() for p in glob.glob("/home/*/.bash_history") + glob.glob("/root/.bash_history")),
    }
    for t in sorted(glob.glob(f"{VAR}/backups/*.tar.gz")):
        with tarfile.open(t) as tf:
            places.setdefault("백업 묶음 전체", b"")
            places["백업 묶음 전체"] += b"".join(tf.extractfile(m).read() for m in tf.getmembers() if m.isfile())
    places["백업 DB(*.db)"] = b"".join(open(p, "rb").read() for p in glob.glob(f"{VAR}/backups/*.db"))
    for where, data in places.items():
        hit = count_in(data, vals)
        note("비밀", f"비밀값 {len(vals)}종이 나오지 않음: {where}", not hit, hit or f"{len(data) >> 20} MiB 검사")
    streams = {
        "journald(hnsoc-web·hnsoc-ingest, 전체 기간)": cmd_chunks("journalctl", "-u", "hnsoc-web", "-u", "hnsoc-ingest", "--no-pager", "-o", "cat"),
        "journald(모든 유닛, 7일)": cmd_chunks("journalctl", "--since", "-7d", "--no-pager", "-o", "cat"),
        "git 이력 전체(모든 커밋의 내용)": cmd_chunks("git", "-c", "safe.directory=*", "-C", REPO, "log", "--all", "-p", "--no-color"),
        "events.db(+WAL), 오늘의 alerts.json·archives.json": file_chunks(glob.glob(f"{VAR}/events.db*") + glob.glob("/var/ossec/logs/alerts/alerts.json") + glob.glob("/var/ossec/logs/archives/archives.json")),
    }
    for where, chunks in streams.items():
        hit = count_stream(chunks, vals)
        note("비밀", f"비밀값 {len(vals)}종이 나오지 않음: {where}", not hit, hit or "")

    # 콘솔 응답: 관리자 화면 어디에도 비밀값이 실려 나오지 않는다
    ctx = ssl.create_default_context(cafile=f"{ETC}/tls/ca.crt")
    def client():
        return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def login(op, user, pw):
        try:
            op.open(urllib.request.Request(BASE + "/login", urllib.parse.urlencode({"username": user, "password": pw}).encode()), timeout=20)
            return True
        except urllib.error.HTTPError as e:
            return False if e.code == 401 else None
    op = client()
    if login(op, "soc-verify", vals["verify-account.pass"]):
        seen = {}
        for path in ("/", "/settings", "/ai/provider", "/ai", "/integrations", "/health", "/api/health", "/sources", "/audit", "/agents", "/playbooks", "/runs", "/trust"):
            body = op.open(BASE + path, timeout=30).read()
            for k, n in count_in(body, vals).items():
                seen[f"{path}:{k}"] = n
        note("비밀", "관리자 화면 13개의 응답에 비밀값이 없음(설정·AI·연동·상태·감사)", not seen, seen or "")
    else:
        note("비밀", "관리자 화면 응답 검사", False, "검증 계정 로그인 실패")
    if "initial-admin-password" in vals:
        op2 = client()
        still = login(op2, "admin", vals["initial-admin-password"])
        if still:
            page = op2.open(BASE + "/account/password", timeout=20).read().decode()
            tok = re.search(r'name="csrf" content="([^"]+)"', page)
            op2.open(urllib.request.Request(BASE + "/logout", urllib.parse.urlencode({"_csrf": tok.group(1)}).encode()), timeout=20)
        note("비밀", "초기 관리자 비밀번호 파일의 값으로는 더 이상 로그인되지 않음", still is False, "아직 유효함" if still else ("파일은 남아 있음" if still is False else "확인 실패"))
    else:
        note("비밀", "초기 관리자 비밀번호 파일이 남아 있지 않음", True)


def _readable(p):
    try:
        open(p, "rb").read(1)
        return True
    except OSError:
        return False


def _tree(root, skip=()):
    out = []
    for r, ds, fs in os.walk(root):
        for f in fs:
            p = os.path.join(r, f)
            if not any(s in p + "/" for s in skip) and os.path.isfile(p) and os.path.getsize(p) < (64 << 20):
                out.append(open(p, "rb").read())
    return b"\0".join(out)


def network():
    listen = sorted({f"{l.split()[0]} {l.split()[4]}" for l in sh("ss", "-ltnuH").splitlines()})
    outside = [x for x in listen if not re.search(r" (127\.|\[::1\]|127\.0\.0\.53%lo)", x)]
    product = {f"tcp {HOST}:8443": "콘솔", "tcp 0.0.0.0:1514": "Wazuh 에이전트 수신", "tcp 0.0.0.0:1515": "Wazuh 에이전트 등록",
               f"tcp {HOST}:514": "Syslog(허용 주소만)", f"udp {HOST}:514": "Syslog(허용 주소만)"}
    other = [x for x in outside if x not in product]
    note("네트워크", "제품이 바깥에 여는 포트는 5개(콘솔 8443, Wazuh 1514·1515, Syslog 514 tcp·udp)", all(p in outside for p in product), ", ".join(sorted(set(outside) & set(product))))
    note("네트워크", "Wazuh API(55000)는 루프백에서만 수신", "tcp 127.0.0.1:55000" in listen and not any(":55000" in x for x in outside), "")
    note("네트워크", "제품 밖의 수신 포트(운영체제 몫: SSH·mDNS 등)를 기록", True, ", ".join(other))
    ufw = sh("ufw", "status").strip().splitlines()[:1]
    note("네트워크", "호스트 방화벽(ufw)이 켜져 있음", bool(ufw) and "inactive" not in ufw[0] and "비활성" not in ufw[0], ufw[0] if ufw else "ufw 없음")
    allow = re.findall(r"<allowed-ips>([^<]+)</allowed-ips>", open("/var/ossec/etc/ossec.conf", encoding="utf-8").read())
    note("네트워크", "Syslog 수신은 지정한 주소만 허용(0.0.0.0/0·any 없음)", bool(allow) and not any(a.strip() in ("0.0.0.0/0", "any") for a in allow), ", ".join(sorted(set(allow))))
    # 두 서비스가 실제로 맺는 연결을 60초 동안 5초마다 본다
    seen = set()
    for _ in range(12):
        for unit in ("hnsoc-web", "hnsoc-ingest"):
            for pid in pids(unit):
                for l in sh("ss", "-tnpH", "state", "connected").splitlines():
                    if f"pid={pid}," in l:
                        local, peer = l.split()[3], l.split()[4]     # State Recv-Q Send-Q Local Peer
                        if not local.endswith(":8443"):              # 8443으로 들어온 것은 콘솔 접속(받은 연결)
                            seen.add(f"{unit}→{peer}")
        time.sleep(5)
    bad = [s for s in seen if not s.split("→")[1].startswith("127.0.0.1:55000")]
    note("네트워크", "60초 동안 두 서비스가 스스로 맺은 연결은 Wazuh API(127.0.0.1:55000)뿐", not bad, ", ".join(sorted(seen)) or "연결 없음")


def behavior():
    for unit in ("hnsoc-web", "hnsoc-ingest"):
        main = pids(unit)[0]
        st = open(f"/proc/{main}/status").read()
        uid = re.search(r"^Uid:\s+(\d+)", st, re.M).group(1)
        caps = re.search(r"^CapEff:\s+(\w+)", st, re.M).group(1)
        nnp = re.search(r"^NoNewPrivs:\s+(\d)", st, re.M).group(1)
        note("행위", f"{unit}: root가 아닌 hnsoc 계정, 권한(capability) 없음, 새 권한 획득 금지", pwd.getpwuid(int(uid)).pw_name == "hnsoc" and int(caps, 16) == 0 and nnp == "1", f"uid={uid} CapEff={caps} NoNewPrivs={nnp}")
        fds = set()
        for fd in glob.glob(f"/proc/{main}/fd/*"):
            try:
                t = os.readlink(fd)
            except OSError:
                continue
            if t.startswith("/") and not t.startswith(("/dev/null", "/dev/urandom", "/dev/random", VAR, OPT, "/var/ossec/logs", "/usr/lib", "/usr/share", "/proc/")):
                fds.add(t)
        note("행위", f"{unit}: 열어 둔 파일은 데이터 폴더·설치 폴더·Wazuh 로그 안에만 있음", not fds, sorted(fds)[:5] or "")
    writable = [p for p in (OPT, f"{OPT}/soc", ETC, f"{ETC}/secrets.env", "/var/ossec/etc", "/var/ossec/etc/ossec.conf", "/etc/systemd/system", "/usr/local/bin/soc-ctl")
                if subprocess.run(["sudo", "-n", "-u", "hnsoc", "test", "-w", p]).returncode == 0]
    note("행위", "서비스 계정은 코드·설정·비밀값·Wazuh 설정·systemd를 고칠 수 없음", not writable, writable or "")
    can = [p for p in ("/var/ossec/etc/authd.pass", f"{ETC}/verify-account.pass", f"{ETC}/wazuh-admin.pass", f"{ETC}/tls/ca.key", "/etc/shadow")
           if subprocess.run(["sudo", "-n", "-u", "hnsoc", "cat", p], capture_output=True).returncode == 0]
    note("행위", "서비스 계정은 등록 비밀번호·검증 계정·Wazuh 관리자 비밀번호·CA 개인키를 읽지 못함", not can, can or "")
    sudoers = sh("sudo", "-n", "-l", "-U", "hnsoc")
    note("행위", "서비스 계정에 sudo 권한이 없음", "not allowed" in sudoers or "허용되지" in sudoers or "허가받지" in sudoers or "may not run" in sudoers or "할 수 없습니다" in sudoers, sudoers.strip().splitlines()[-1][:120] if sudoers.strip() else "")
    shell = pwd.getpwnam("hnsoc").pw_shell
    note("행위", "서비스 계정은 로그인 셸이 없음", shell.endswith(("nologin", "false")), shell)
    for unit in ("hnsoc-web", "hnsoc-ingest"):
        score = sh("systemd-analyze", "security", unit).strip().splitlines()[-1]
        m = re.search(r"([\d.]+) (\w+)", score.split("→")[-1])
        note("행위", f"{unit}: systemd 격리 노출 점수 5.0 이하", bool(m) and float(m.group(1)) <= 5.0, score.split("→")[-1].strip()[:60])


def integrity():
    head = sh("git", "-C", REPO, "rev-parse", "--short", "HEAD").strip()
    diff = []
    files = [f for f in sh("git", "-C", REPO, "ls-files", "soc", "web", "playbooks", "deploy", "scripts", "requirements.txt").splitlines()]
    for f in files:
        a, b = os.path.join(REPO, f), os.path.join(OPT, f)
        if not os.path.exists(b):
            if f.startswith(("soc/", "web/", "playbooks/")):
                diff.append("없음 " + f)
        elif hashlib.sha256(open(a, "rb").read()).digest() != hashlib.sha256(open(b, "rb").read()).digest():
            diff.append("다름 " + f)
    extra = [os.path.relpath(os.path.join(r, f), OPT) for d in ("soc", "web", "playbooks") for r, ds, fs in os.walk(os.path.join(OPT, d)) for f in fs
             if not f.endswith(".pyc") and os.path.relpath(os.path.join(r, f), OPT) not in files]
    note("무결성", f"설치본의 코드·화면·플레이북이 저장소(작업 폴더, HEAD {head})와 바이트 단위로 같고 남는 파일이 없음", not diff and not extra, (diff + ["남음 " + e for e in extra])[:6] or f"{len(files)}개 대조")
    bad, n = [], 0
    for rec in glob.glob(f"{OPT}/.venv/lib/python*/site-packages/*.dist-info/RECORD"):
        site = os.path.dirname(os.path.dirname(rec))
        for name, h, _ in csv.reader(open(rec, encoding="utf-8")):
            if h.startswith("sha256="):
                p = os.path.normpath(os.path.join(site, name))
                n += 1
                if not os.path.exists(p) or base64.urlsafe_b64encode(hashlib.sha256(open(p, "rb").read()).digest()).rstrip(b"=").decode() != h[7:]:
                    bad.append(os.path.relpath(p, site))
    note("무결성", f"가상환경 패키지 파일 {n}개의 해시가 설치 기록(RECORD)과 같음", n > 500 and not bad, bad[:5] or "")
    c = sqlite3.connect(f"file:{VAR}/soc.db?mode=ro", uri=True)
    ev = c.execute("SELECT id, snapshot, sha256 FROM evidence").fetchall()
    broken = [i for i, snap, h in ev if hashlib.sha256(snap.encode()).hexdigest() != h]
    note("무결성", f"증거 스냅샷 {len(ev)}건의 해시를 다시 계산하면 기록과 같음", not broken, broken[:5] or "")
    note("무결성", "soc.db·events.db 무결성 검사(integrity_check) ok",
         c.execute("PRAGMA integrity_check").fetchone()[0] == "ok" and sqlite3.connect(f"file:{VAR}/events.db?mode=ro", uri=True).execute("PRAGMA quick_check").fetchone()[0] == "ok", "")
    latest = sorted(glob.glob(f"{VAR}/backups/*.tar.gz"))[-1]
    with tempfile.TemporaryDirectory() as d, tarfile.open(latest) as tf:
        tf.extractall(d, filter="data")  # 3.10.12 이상
        dbp = glob.glob(f"{d}/*/soc.db")[0]
        b = sqlite3.connect(dbp)
        ok = b.execute("PRAGMA integrity_check").fetchone()[0]
        counts = {t: b.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("users", "incidents", "audit")}
    note("무결성", "가장 최근 백업 묶음을 임시 폴더에 풀어 열 수 있고 내용이 온전함", ok == "ok" and counts["users"] > 0, f"{os.path.basename(latest)} {counts}")
    # 실제 DB의 사본(메모리)에 대고 고치기·지우기를 시도한다. 실제 DB는 건드리지 않는다
    m = sqlite3.connect(":memory:")
    c.backup(m)
    refused = 0
    for sql in ("UPDATE audit SET actor='x' WHERE id=(SELECT max(id) FROM audit)", "DELETE FROM audit WHERE id=(SELECT max(id) FROM audit)",
                "INSERT OR REPLACE INTO audit(id,ts,actor,action) VALUES ((SELECT max(id) FROM audit),0,'x','y')"):
        try:
            m.execute(sql)
        except sqlite3.DatabaseError:
            refused += 1
    note("무결성", "감사 기록은 추가만 됨: DB가 고치기·지우기·덮어쓰기를 거부(한계: DB 파일을 직접 고쳐 트리거를 없애는 것은 감지하지 못함)", refused == 3, f"거부 {refused}/3")


if __name__ == "__main__":
    try:
        for k in ONLY:
            print(f"\n== {k}")
            globals()[k]()
    finally:
        path = os.path.join(OUT, "step05-results.tsv")
        with open(path, "a", encoding="utf-8") as f:
            f.writelines("\t".join(r) + "\n" for r in rows)
        if os.environ.get("SUDO_UID"):
            os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
        fail = sum(r[0] == "FAIL" for r in rows)
        print(f"\n확인 {len(rows)}건: 통과 {len(rows) - fail}, 실패 {fail}")
