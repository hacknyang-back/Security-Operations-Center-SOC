"""운영 명령(soc-ctl·설치 스크립트). 경로와 sudo·systemctl·id를 가짜로 바꾼 사본을 임시 폴더에서 돌린다(실제 서비스와 계정은 건드리지 않는다).
서비스 계정(hnsoc)이 뚫렸을 때 root가 돌리는 명령을 통해 서버 전체로 번지지 않는가를 본다."""
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def box(tmp_path):
    app, etc, data, fake = (tmp_path / n for n in ("app", "etc", "data", "bin"))
    for d in (app / ".venv" / "bin", etc, data / "backups", data / "playbooks", fake):
        d.mkdir(parents=True)
    (etc / "soc.yaml").write_text("x: 1\n")
    (app / ".venv" / "bin" / "python").symlink_to(sys.executable)
    log = tmp_path / "sudo.log"
    for name, body in {"id": "echo 0", "systemctl": "exit 0",
                       "sudo": f'printf "%s\\n" "$*" >> {log}\n[ "$1" = -u ] && [ "$2" = hnsoc ] || exit 9\nshift 2\nexec "$@"'}.items():
        (fake / name).write_text("#!/bin/sh\n" + body + "\n")
        (fake / name).chmod(0o755)
    ctl = tmp_path / "soc-ctl"
    text = (ROOT / "scripts" / "soc-ctl").read_text(encoding="utf-8")
    ctl.write_text(re.sub(r"^APP=.*$", f"APP={app} ETC={etc} DATA={data}", text, count=1, flags=re.M), encoding="utf-8")
    c = sqlite3.connect(data / "soc.db")
    c.execute("CREATE TABLE t(a)")
    c.execute("CREATE TABLE sessions(token_hash)")
    c.execute("INSERT INTO sessions VALUES ('old')")
    c.commit()
    c.close()

    def run(*args, cwd="/"):
        return subprocess.run(["bash", str(ctl), *map(str, args)], cwd=cwd, text=True, capture_output=True, timeout=60,
                              env={**os.environ, "PATH": f"{fake}:{os.environ['PATH']}"})
    run.data, run.log, run.fake, run.tmp = data, log, fake, tmp_path
    return run


def test_backup_then_restore_brings_the_state_back(box):
    (box.data / "playbooks" / "a.yaml").write_text("id: a\n")
    r = box("backup")
    assert r.returncode == 0, r.stderr
    made = r.stdout.strip().splitlines()[-1]
    (box.data / "playbooks" / "a.yaml").write_text("changed\n")
    sqlite3.connect(box.data / "soc.db").execute("CREATE TABLE later(a)")
    r = box("restore", made)
    assert r.returncode == 0, r.stderr
    assert (box.data / "playbooks" / "a.yaml").read_text() == "id: a\n"
    assert [x[0] for x in sqlite3.connect(box.data / "soc.db").execute("SELECT name FROM sqlite_master")] == ["t", "sessions"]
    # 백업 뒤에 끊은 세션이 되살아나지 않는다
    assert sqlite3.connect(box.data / "soc.db").execute("SELECT count(*) FROM sessions").fetchone()[0] == 0 and "다시 로그인" in r.stdout
    kept = next((box.data / "backups").glob("pre-restore-*"))
    assert (kept / "soc.db").exists() and not list((box.data / "backups").glob(".restore.*"))      # 직전 상태는 남고 임시 폴더는 없다


def fake_tar(box, script):
    """tar가 백업을 푼 결과를 흉내 낸다: 링크가 든 백업은 이 시험 환경의 tar에 따라 풀리는 모양이 달라 결과를 직접 만든다."""
    (box.fake / "tar").write_text('#!/bin/sh\nwhile [ "$1" != -C ]; do shift; done\ncat >/dev/null\nmkdir "$2/b" && cd "$2/b" || exit 1\n' + script + "\n")
    (box.fake / "tar").chmod(0o755)
    f = box.tmp / "b.tar.gz"
    f.write_bytes(b"x")
    return f


def test_restore_refuses_a_backup_with_links(box):
    """v1.1.2까지: 백업에 events.db라는 이름의 링크를 넣어 두면, root가 그 링크를 따라가 root만 읽는 파일을 서비스 계정에게 복사해 주었다."""
    secret = box.tmp / "root-only"
    secret.write_text("secret")
    f = fake_tar(box, f"cp {box.data}/soc.db soc.db; ln -s {secret} events.db")
    r = box("restore", f)
    assert r.returncode != 0 and "심볼릭 링크" in r.stderr
    assert not (box.data / "events.db").exists() and (box.data / "soc.db").exists()


def test_restore_does_not_write_through_a_planted_link(box):
    """v1.1.2까지: playbooks 폴더에 링크를 심어 두면 root의 cp가 그 링크가 가리키는 파일을 덮어썼다."""
    victim = box.tmp / "victim"
    victim.write_text("untouched")
    (box.data / "playbooks" / "p.yaml").symlink_to(victim)
    f = fake_tar(box, f"cp {box.data}/soc.db soc.db; mkdir playbooks; echo id > playbooks/p.yaml")
    r = box("restore", f)
    assert r.returncode == 0, r.stderr
    assert victim.read_text() == "untouched" and (box.data / "playbooks" / "p.yaml").read_text() == "id\n"


def test_restore_touches_the_data_folder_only_as_the_service_account(box):
    f = box("backup").stdout.strip().splitlines()[-1]
    text = (ROOT / "scripts" / "soc-ctl").read_text(encoding="utf-8")
    body = text[text.index("  restore)\n"):text.index("  update)\n")]
    assert box("restore", f).returncode == 0
    for line in body.splitlines():       # root가 직접 부르는 파일 명령이 없다(서비스 계정의 sh -c 안쪽은 들여쓰기 6칸)
        assert not re.match(r"    (?:mv|cp|install|chown|chmod|rm|tar|mkdir)\b", line), line


def test_commands_do_not_import_modules_from_the_callers_folder(box):
    """v1.1.2까지: 누구나 쓸 수 있는 폴더(/tmp 등)에서 명령을 치면 그곳의 sqlite3.py가 서비스 계정(복구는 root) 권한으로 실행됐다."""
    here = box.tmp / "cwd"
    here.mkdir()
    (here / "sqlite3.py").write_text(f"open({str(box.tmp / 'ran')!r}, 'w').write('x')\nraise ImportError\n")
    r = box("backup", cwd=here)
    assert r.returncode == 0, r.stderr
    assert box("restore", r.stdout.strip().splitlines()[-1], cwd=here).returncode == 0
    assert not (box.tmp / "ran").exists()


def test_root_scripts_run_python_isolated():
    for p in [*ROOT.glob("scripts/*.sh"), ROOT / "scripts" / "soc-ctl", *ROOT.glob("deploy/**/*.sh")]:
        if p.name.startswith("verify_"):
            continue            # 저장소에서 개발자가 돌리는 시험 스크립트
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.lstrip().startswith("#"):
                assert not re.search(r"(?:python3|\bpy) (?:-c|- |-m venv)", line), f"{p.name}: {line}"


def test_reinstall_does_not_change_the_owner_of_a_linked_folder():
    """v1.1.2까지: 데이터 폴더 안에 링크를 심어 두면 다시 설치할 때 root의 install -d가 링크를 따라가 다른 폴더의 주인을 바꿨다."""
    text = (ROOT / "scripts" / "install.sh").read_text(encoding="utf-8")
    assert re.findall(r"^install -d -o hnsoc.*$", text, re.M) == ['install -d -o hnsoc -g hnsoc -m 0750 "$DATA"']


def test_backup_chosen_inside_the_data_folder_is_read_as_the_service_account(box):
    """백업 폴더에 심어 둔 링크를 root가 열어 주면, root만 읽는 압축 파일이 서비스 계정의 폴더에 풀린다."""
    made = box("backup").stdout.strip().splitlines()[-1]
    outside = box.tmp / "outside.tar.gz"
    os.rename(made, outside)
    os.symlink(outside, made)
    box.log.write_text("")
    assert box("restore", made).returncode == 0
    assert "hnsoc cat -- " + str(outside) in box.log.read_text()


# ---- Wazuh 서명 키: 지문이 맞는 키만 apt가 믿는 자리에 둔다 ----------------------------
def _key_function():
    text = (ROOT / "deploy" / "agents" / "install-linux-agent.sh").read_text(encoding="utf-8")
    return re.search(r"^wazuh_key\(\) \{\n.*?^\}\n", text, re.S | re.M).group(0)


@pytest.fixture
def keys(tmp_path):
    if not shutil.which("gpg"):
        pytest.skip("gpg가 없다")
    home = Path(tempfile.mkdtemp(prefix="hnsoc-gpg-", dir="/tmp"))      # gpg-agent의 소켓 경로는 길면 안 된다
    gpg = ["gpg", "--homedir", str(home), "--batch", "--quiet", "--passphrase", "", "--pinentry-mode", "loopback"]
    out = {}
    for name in ("good", "evil"):
        subprocess.run([*gpg, "--quick-gen-key", f"{name}@example.com", "ed25519", "sign", "1d"], check=True, capture_output=True)
        out[name] = subprocess.run([*gpg, "--armor", "--export", f"{name}@example.com"], check=True, capture_output=True, text=True).stdout
        found = subprocess.run([*gpg, "--with-colons", "--fingerprint", f"{name}@example.com"], check=True, capture_output=True, text=True).stdout
        out[name + "_secret"] = subprocess.run([*gpg, "--armor", "--export-secret-keys", f"{name}@example.com"], check=True, capture_output=True, text=True).stdout
        out[name + "_fpr"] = re.search(r"^fpr:+([0-9A-F]{40}):", found, re.M).group(1)
    subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)
    shutil.rmtree(home)
    return out


def _import_key(tmp_path, served, fpr):
    """curl과 등록 자리를 가짜로 바꿔 함수만 돌린다."""
    ring = tmp_path / "wazuh.gpg"
    (tmp_path / "served").write_text(served)
    me = f"{os.getuid()} -g {os.getgid()}"
    body = _key_function().replace("/usr/share/keyrings/wazuh.gpg", str(ring)).replace("-o root -g root", f"-o {me}")
    r = subprocess.run(["bash", "-c", f'set -euo pipefail\nWAZUH_KEY_FPR={fpr}\ncurl() {{ cp "{tmp_path}/served" "${{@: -1}}"; }}\nk=""; trap \'[ -z "$k" ] || rm -rf -- "$k"\' EXIT\n{body}\nwazuh_key'],
                       capture_output=True, text=True, timeout=60)
    return r, ring


def test_only_the_expected_signing_key_is_trusted(tmp_path, keys):
    r, ring = _import_key(tmp_path, keys["good"], keys["good_fpr"])
    assert r.returncode == 0 and ring.stat().st_size > 0, r.stderr
    ring.unlink()
    # 다른 키, 진짜 키에 다른 키를 덧붙인 것, 비밀 키 꾸러미를 덧붙인 것(고리에는 그 공개 키가 들어간다), 키가 아닌 것(안내 페이지), 빈 응답
    for served in (keys["evil"], keys["good"] + keys["evil"], keys["evil"] + keys["good"], keys["good"] + keys["evil_secret"], keys["evil_secret"] + keys["good"], "<html>sign in</html>", ""):
        r, ring = _import_key(tmp_path, served, keys["good_fpr"])
        assert r.returncode != 0 and not ring.exists() and "지문" in r.stderr


def test_both_installers_check_the_same_key():
    agent, manager = ((ROOT / "deploy" / p).read_text(encoding="utf-8") for p in ("agents/install-linux-agent.sh", "wazuh/add-key.sh"))
    assert _key_function() in manager
    for text in (agent, manager):
        assert re.search(r"^WAZUH_KEY_FPR=0DCFCA5547B19D2A6099506096B3EE5F29111145$", text, re.M)
    for text in (agent, manager, (ROOT / "README.md").read_text(encoding="utf-8")):
        assert not re.search(r"GPG-KEY-WAZUH[^\n]*\|", text)      # 받은 것을 확인 없이 gpg로 흘려 넣지 않는다


def test_restore_does_not_add_group_read_access(box):
    db = box.data / "soc.db"
    db.chmod(0o600)
    saved = box("backup")
    assert not saved.returncode
    assert not box("restore", saved.stdout.strip().splitlines()[-1]).returncode
    assert db.stat().st_mode & 0o777 == 0o600


def test_upgrade_private_database_files(box):
    def upgrade():
        return subprocess.run([sys.executable, "-I", ROOT / "scripts/private_db.py", box.data],
                              timeout=10, capture_output=True)
    files = [box.data / name for name in ("soc.db", "events.db", "events.db-wal", "soc.db-shm")]
    for path in files:
        path.touch()
        path.chmod(0o640)
    assert not upgrade().returncode
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in files)
    outside = box.tmp / "outside"
    outside.touch(0o644)
    mode = outside.stat().st_mode
    (box.data / "soc.db-wal").symlink_to(outside)
    assert upgrade().returncode and outside.stat().st_mode == mode


def test_fulldisk_counter_releases_sqlite_before_unmount(tmp_path, monkeypatch):
    from contextlib import closing
    from tests import fulldisk

    # Retain a reference as in Python versions with connection cycles.
    with closing(sqlite3.connect(":memory:")) as handle:
        handle.execute("CREATE TABLE events(uid TEXT)")
        monkeypatch.setattr(fulldisk.sqlite3, "connect", lambda *a, **kw: handle)
        assert fulldisk.count(tmp_path) == (0, 0)
        with pytest.raises(sqlite3.ProgrammingError):
            handle.execute("SELECT 1")
