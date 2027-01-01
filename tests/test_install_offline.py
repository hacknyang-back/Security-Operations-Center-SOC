"""바깥으로 가는 길이 없는 망에서도 install.sh가 주소를 정하고 다음으로 넘어가는가.

v1.3.1까지는 `ip route get`이 실패하면 set -e와 pipefail 때문에 아무 말 없이 끝났다. update는 그 전에 옛 코드를 비우므로 콘솔이 사라졌다."""
import pathlib
import re
import subprocess

import pytest

ROOT = pathlib.Path(__file__).parent.parent
YAML = 'web:\n  host: {}          # 실습망 주소에만 바인딩\n  port: 8443\n'


def bind(tmp_path, ip, yaml=None, *args):
    """install.sh의 첫머리(주소를 정하는 곳까지)만 그대로 돌린다. root 확인과 설정 폴더만 바꾼다."""
    head = (ROOT / "scripts/install.sh").read_text().split('echo "== 1/7')[0]
    head = re.sub(r'^\[ "\$\(id -u\)" = 0 \].*$', "", head, flags=re.M).replace("ETC=/etc/hacknyang-soc", f"ETC={tmp_path}")
    if yaml:
        (tmp_path / "soc.yaml").write_text(YAML.format(yaml))
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/ip").write_text(f"#!/bin/sh\n{ip}\n")
    (tmp_path / "bin/ip").chmod(0o755)
    r = subprocess.run(["bash", "-c", head + '\necho "BIND=$BIND"', "install.sh", *args], capture_output=True, text=True,
                       env={"PATH": f"{tmp_path}/bin:/usr/bin:/bin"})
    assert r.returncode == 0, (r.returncode, r.stderr)
    return r.stdout.strip()


OFFLINE, ONLINE = "exit 2", "echo '1.1.1.1 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 0'"


@pytest.mark.parametrize("ip,yaml,args,want", [
    (OFFLINE, None, [], "127.0.0.1"),
    (ONLINE, None, [], "192.0.2.10"),
    (OFFLINE, "192.0.2.77", [], "192.0.2.77"),
    (ONLINE, "192.0.2.77", [], "192.0.2.77"),
    (OFFLINE, '"192.0.2.77"', [], "192.0.2.77"),
    (OFFLINE, "192.0.2.77", ["--bind", "192.0.2.5"], "192.0.2.5"),
])
def test_bind_address(tmp_path, ip, yaml, args, want):
    assert bind(tmp_path, ip, yaml, *args) == f"BIND={want}"


def test_update_passes_the_configured_address(tmp_path):
    """되돌릴 때는 옛 판의 install.sh가 돈다. 그 판도 멈추지 않게 soc-ctl이 주소를 넘긴다."""
    line = next(x for x in (ROOT / "scripts/soc-ctl").read_text().splitlines() if x.strip().startswith('bind="$(awk'))
    (tmp_path / "soc.yaml").write_text(YAML.format("192.0.2.77"))
    (tmp_path / "flow").mkdir()
    (tmp_path / "flow/soc.yaml").write_text("web: {host: 192.0.2.77, port: 8443}\n")      # 읽지 못하는 모양이어도 넘긴다
    for etc, want in ((tmp_path, "--bind 192.0.2.77"), (tmp_path / "flow", "--bind 127.0.0.1"), (tmp_path / "none", "")):
        r = subprocess.run(["bash", "-c", f'set -euo pipefail; ETC={etc}\n{line}\necho ${{bind:+--bind "$bind"}}'], capture_output=True, text=True)
        assert (r.returncode, r.stdout.strip()) == (0, want), r.stderr
    assert '--no-start ${bind:+--bind "$bind"}' in (ROOT / "scripts/soc-ctl").read_text()


@pytest.mark.parametrize("service", ["ingest", "web"])
def test_sqlite_scratch_stays_in_private_state_directory(service):
    unit = (ROOT / f"deploy/systemd/hnsoc-{service}.service").read_text().splitlines()
    assert "Environment=SQLITE_TMPDIR=/var/lib/hacknyang-soc" in unit
    assert "ReadWritePaths=/var/lib/hacknyang-soc" in unit
    assert "UMask=0077" in unit
    assert "PrivateTmp=yes" in unit
