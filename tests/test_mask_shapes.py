"""명령줄과 토큰에서 비밀값을 알아보는 모양. 앞의 판에서 그대로 남던 것과, 비슷하지만 비밀이 아닌 것을 함께 본다."""
import json
import time

import pytest

from soc import masking
from soc.masking import mask

COMMANDS = [
    'zip -r -P hunter2x a.zip b', 'unzip -P hunter2x a.zip', '7z a -phunter2x a.7z b',
    'ipmitool -I lanplus -H 10.0.0.1 -U root -P hunter2x power status', 'mosquitto_pub -h x -u bob -P hunter2x -t a',
    'snmpwalk -v2c -c hunter2x 10.0.0.1', 'snmpget -v3 -u bob -a SHA -A hunter2x -x AES -X hunter2x 10.0.0.1 oid',
    'evil-winrm -i 10.0.0.1 -u bob -p hunter2x', 'nxc smb 10.0.0.1 -u bob -p hunter2x', 'xfreerdp /u:bob /p:hunter2x /v:10.0.0.1',
    'lftp -u bob,hunter2x sftp://h', 'openssl enc -aes-256-cbc -k hunter2x -in a', 'mysqladmin -u root password hunter2x',
    'wpa_passphrase cafe hunter2x', 'htpasswd -b /etc/x bob hunter2x', 'htpasswd -cb /etc/x bob hunter2x', 'htpasswd -nb bob hunter2x',
    'htpasswd -B -b /etc/x bob hunter2x', 'htpasswd -bnBC 10 bob hunter2x', 'htpasswd -b -c /etc/x bob hunter2x', 'htpasswd -n -b bob hunter2x', 'htpasswd -C 12 -B -b /etc/x bob hunter2x',
    'htpasswd -5 -b /etc/x bob hunter2x', 'htpasswd -2 -b5 /etc/x bob hunter2x', 'htpasswd -BC10 -b /etc/x bob hunter2x', 'htpasswd -5 -nb bob hunter2x', 'htpasswd -b -r 10000 /etc/x bob hunter2x', 'psexec.py corp/bob:12:hunter2x@10.0.0.1', 'reg add HKLM\\x /v DefaultPassword /t REG_SZ /d hunter2x /f', 'echo hunter2x | sudo -S id',
    'htpasswd -nb 1234 hunter2x; exit', 'htpasswd -nb 20241234 hunter2x >>/etc/nginx/.htpasswd', 'htpasswd -nbB 2024 hunter2x 2>/dev/null', 'htpasswd -nb 7 hunter2x #new',
    'htpasswd -5 -r 1000000 -b /etc/x bob hunter2x', 'htpasswd -b /etc/x 1234 hunter2x; exit',
    "echo 'hunter2x' | sudo -u bob -S id", 'echo hunter2x | kinit bob', 'sqlplus bob/hunter2x@db', 'sqlplus -S bob/hunter2x@db',
    'secretsdump.py corp/bob:hunter2x@10.0.0.1', "wmiexec.py bob:'hunter2x'@h",
]
PLAIN = [
    'unzip -p a.zip b', '7z x a.7z -oout', 'snmpd[12]: Connection from UDP: [10.0.0.1]:1', 'snmpd -c /etc/snmp/snmpd.conf',
    'openssl enc -aes -kfile /x', 'openssl s_client -key /x', 'hydra -P words.txt ssh://h', 'echo hello | grep h', 'echo done | sudo tee /etc/x',
    'python3 app.py run a:b', 'python3 smbclient.py --help', 'htpasswd -c /etc/x bob', 'zip error: Nothing to do', 'mysqladmin status',
    'sqlplus /nolog', 'sqlplus / as sysdba', 'xapp-config loaded', 'npm_config_cache=/x', 'lftp -u bob sftp://h', '/usr/bin/zip -r a.zip b -P-x',
    'snmpwalk -A', 'wmiexec.py started at 10:22:33', 'psexec.py -h 10.0.0.5:445', 'docker run --name hydra serve -p 4444:4444', 'docker run nxc -p 8080:80',
    'pypi-mirror-sync-service-production-cluster-01-node-0042.example.com', 'htpasswd -B /etc/x bob', 'htpasswd -b',
]
# 진짜 토큰이 아니다. 저장소 검사 도구가 오해하지 않게 나눠 적는다
TOKENS = ["xox" + "b-123456789012-abcdefABCDEF", "gl" + "pat-abcdefghij0123456789", "github_" + "pat_11ABCDE0abcdefghijKLMN", "AI" + "za" + "a1B2c" * 7,
          "np" + "m_" + "a1B2c3" * 6, "h" + "f_" + "abcDEF" * 6, "dckr_" + "pat_abcdefghij0123456789", "sk_" + "live_abcdefgh12345678",
          "https://hooks.slack.com/" + "services/T0ABCDEF/B0ABCDEF/abcdefABCDEF1234567890"]


@pytest.mark.parametrize("text", COMMANDS)
def test_secret_in_a_command_is_hidden(text):
    assert "hunter2x" not in masking.mask(f"sudo: bob : COMMAND=/usr/bin/{text}")[0]
    if "|" not in text:      # auditd는 인자를 하나씩 따로 적는다
        args = {f"a{i}": a for i, a in enumerate(text.replace("'", "").split())}
        assert "hunter2x" not in json.dumps(masking.mask_obj(args)[0]) and "hunter2x" not in masking.mask(" ".join(f'{k}="{v}"' for k, v in args.items()))[0]


@pytest.mark.parametrize("text", TOKENS)
def test_service_token_is_hidden(text):
    out, n = masking.mask(f"curl -d x {text} y")
    assert n == 1 and text[-12:] not in out and out.endswith(" y")


@pytest.mark.parametrize("text", PLAIN)
def test_lookalike_is_left_alone(text):
    assert masking.mask(text) == (text, 0)


def test_the_rest_of_the_command_stays_readable():
    assert masking.mask("mosquitto_pub -h x -u bob -P hunter2x -t a; reboot")[0] == "mosquitto_pub -h x -u bob -P [MASKED:secret] -t a; reboot"
    assert masking.mask("sqlplus bob/hunter2x@db @x.sql")[0] == "sqlplus bob/[MASKED:secret]@db @x.sql"


@pytest.mark.parametrize("seed", ["zip ", "snmpget -a ", "snmpwalk -v3 -A - ", "htpasswd -b a ", "sqlplus -S ", "smbclient.py a:", "echo 'a", "DefaultPassword ", "xoxb-", "SG.a", "openssl enc ",
                                  "lftp -u ", "sk_live_a", "hooks.slack.com/services/A", "rman target "])
def test_cost_stays_in_proportion_to_the_length(seed):
    text = (seed * 70000)[:65536]
    t = time.perf_counter()
    masking.mask(text)
    assert time.perf_counter() - t < 2      # 지금은 0.1초 아래. 컴퓨터마다 달라 넉넉히 잡는다


@pytest.mark.parametrize("text", [r"password=ab\cdTAIL12", 'password=ab"cdTAIL12', 'password=P@ss"w0rdTAIL12', "password=P@ss'w0rdTAIL12", r'{"password":"abc\"defTAIL12"}', "password=P@ss}wordTAIL12",
                                  r'{"full_log":"password=ab\"cdTAIL12"}', "mysql --password ab\"cdTAIL12 shop"])
def test_quotes_and_backslashes_do_not_end_a_password(text):
    """v1.3.1까지 따옴표나 역슬래시가 든 비밀번호는 그 앞까지만 가려지거나 아예 가려지지 않았다."""
    out, n = mask(text)
    assert n and "TAIL" not in out and "ab" not in out.split("=", 1)[-1].replace("[MASKED:secret]", "")


def test_the_quote_that_closes_a_value_still_closes_it():
    assert mask(r'{"m":"password=abcdef","user":"bob"}')[0] == '{"m":"password=[MASKED:secret]","user":"bob"}'
    assert mask("token='abcdef', user='bob'")[0] == "token='[MASKED:secret]', user='bob'"
    assert mask("a {password=abcdef} keep")[0] == "a {password=[MASKED:secret]} keep"


@pytest.mark.parametrize("text", [r'{"log":"{\"token\":null,\"password\":\"hunter2x\"}\n","stream":"stdout"}', r'{\"token_ttl\":3600,\"secret\":\"hunter2x\"}', r'{\"password_expired\":false,\"password\":\"hunter2x\"}',
                                  "{token:abc}password: hunter2x", "token=abc'password': 'hunter2x'", r'Password="D:\share\" Token="hunter2x"'])
def test_a_value_does_not_swallow_the_name_after_it(text):
    """따옴표가 든 값을 끝까지 가리려고 식을 넓혔더니 다음 이름까지 삼켜 그 비밀이 드러났다(고친 곳을 다시 보다가 찾음)."""
    assert "hunter2x" not in mask(text)[0]


@pytest.mark.parametrize("text", ["kim@corp.example님이 로그인", "주민번호900101-1234567입니다", "카드1234-5678-9012-3456번"])
def test_values_touching_hangul_are_masked(text):
    assert "[MASKED:" in mask(text)[0]
