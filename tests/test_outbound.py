"""관리자가 적은 주소로 나가는 연결: 검사한 주소로만 가는가, 정한 시간 안에 끝나는가. 상대는 모두 이 컴퓨터 안에 띄운다."""
import json
import shutil
import socket
import ssl
import subprocess
import threading
import time

import httpcore
import httpx
import pytest

from soc import ai, outbound      # soc.routes는 여기서 불러오지 않는다: 설정이 그 자리에서 굳어 뒤에 도는 test_web이 다른 DB를 본다

REAL = socket.getaddrinfo


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    for k in ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "HNSOC_OPENAI_API_KEY"):
        monkeypatch.delenv(k, raising=False)


@pytest.fixture
def names(monkeypatch):
    """이름 → 주소들. 물어본 이름을 차례로 적어 둔다."""
    table, asked = {}, []

    def dns(host, port, *a, **kw):
        if host not in table:
            return REAL(host, port, *a, **kw)
        asked.append(host)
        ips = table[host].pop(0) if isinstance(table[host][0], list) else table[host]
        return [i for ip in ips for i in REAL(ip, port, *a, **kw)]
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    table["asked"] = asked
    return table


@pytest.fixture
def server():
    """요청을 받아 steps를 차례로 보낸다. steps의 숫자는 쉬는 초다."""
    opened = []

    def start(*steps):
        s, seen = socket.create_server(("127.0.0.1", 0)), []
        opened.append(s)

        def run():
            while True:
                try:
                    c, _ = s.accept()
                except OSError:
                    return
                with c:
                    try:
                        got = c.recv(65536)
                        while b"\r\n\r\n" not in got:
                            got += c.recv(65536)
                        size = next((int(h.split(b":")[1]) for h in got.split(b"\r\n") if h.lower().startswith(b"content-length:")), 0)
                        while len(got.split(b"\r\n\r\n", 1)[1]) < size:
                            got += c.recv(65536)
                        seen.append(got)
                        for x in steps:
                            time.sleep(x) if isinstance(x, (int, float)) else c.sendall(x)
                    except OSError:
                        pass
        threading.Thread(target=run, daemon=True).start()
        return s.getsockname()[1], seen
    yield start
    for s in opened:
        s.close()


ANSWER = json.dumps({"model": "m1", "choices": [{"message": {"content": json.dumps({"ok": 1})}}], "usage": {}}).encode()
OK = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(ANSWER)


def ask(url, host, seconds=5):
    return ai._openai_compat("s", "p", {"base_url": url, "allowed_hosts": [host], "timeout_seconds": seconds, "model": "m"})


def took(f, *errors):
    t = time.monotonic()
    with pytest.raises(errors) as e:
        f()
    return time.monotonic() - t, e.value


# ---- 전체 시간 ---------------------------------------------------------------
@pytest.mark.parametrize("steps", [[b"HTTP/1.1 200 OK\r\nX: "] + [b"a", .2] * 40,      # 머리글을 한 글자씩
                                   [b"HTTP/1.1 100 Continue\r\n\r\n", .2] * 40,         # 끝나지 않는 '잠깐만요'
                                   [8]])                                                 # 아무 말도 없음
def test_request_ends_on_time_however_slowly_the_other_side_answers(server, steps):
    port, _ = server(*steps)
    with outbound.client(["127.0.0.1"], 1) as c:
        seconds, e = took(lambda: c.get(f"http://127.0.0.1:{port}/"), httpx.TimeoutException)
    assert .8 < seconds < 2.5, e


def test_ai_answer_that_never_finishes_ends_on_time(server):
    port, _ = server(OK, *[ANSWER[:1], .2] * 40)
    seconds, e = took(lambda: ask(f"http://127.0.0.1:{port}/v1", "127.0.0.1", 1), ai.AIError)
    assert .8 < seconds < 2.5 and "Timeout" in str(e)


def test_slow_handshake_counts_too():
    """TLS를 맺는 동안 아무 말도 하지 않는 상대."""
    s = socket.create_server(("127.0.0.1", 0))
    with s:
        with outbound.client(["127.0.0.1"], 1) as c:
            seconds, _ = took(lambda: c.get(f"https://h.example:{s.getsockname()[1]}/"), httpx.TimeoutException)
    assert .8 < seconds < 2.5


def test_large_request_to_a_side_that_does_not_read_ends_on_time():
    s = socket.create_server(("127.0.0.1", 0))
    with s, outbound.client(["127.0.0.1"], 1) as c:
        seconds, _ = took(lambda: c.post(f"http://127.0.0.1:{s.getsockname()[1]}/", content=b"x" * 50_000_000), httpx.TimeoutException)
    assert .8 < seconds < 2.5


def test_unanswering_address_leaves_time_for_the_next(monkeypatch):
    waits = []

    def connect(address, timeout, **kw):
        waits.append((address[0], timeout))
        raise socket.timeout("x")
    monkeypatch.setattr(socket, "create_connection", connect)
    with outbound.client(["2001:db8::1", "192.0.2.1", "192.0.2.2"], 9) as c, pytest.raises(httpx.ConnectTimeout):
        c.get("http://h.example/")
    assert [w[0] for w in waits] == ["2001:db8::1", "192.0.2.1", "192.0.2.2"]
    assert waits[0][1] < 3.1 and waits[1][1] < 4.6 and waits[2][1] > 8      # 여기서는 앞의 둘이 바로 끝났으므로 마지막 주소가 남은 시간을 다 쓴다
    waits.clear()
    with outbound.client(["192.0.2.1", "192.0.2.2"], 600) as c, pytest.raises(httpx.ConnectTimeout):
        c.get("http://h.example/")
    assert 9 < waits[0][1] <= outbound.CONNECT_SECONDS and waits[1][1] > 500


# ---- 검사한 주소 ---------------------------------------------------------------
def test_ai_connects_only_to_the_address_it_checked(server, names):
    port, seen = server(OK, ANSWER)
    names["llm.example"] = [["127.0.0.1"], ["192.0.2.99"]]      # 두 번째로 물으면 다른 곳을 댄다
    data, meta = ask(f"http://llm.example:{port}/v1", "llm.example")
    assert data == {"ok": 1} and meta["model"] == "m1"
    assert names["asked"] == ["llm.example"]                    # 한 번만 물었다
    assert f"Host: llm.example:{port}".lower().encode() in seen[0].lower() and seen[0].startswith(b"POST /v1/chat/completions ")


def test_ai_does_not_reach_the_cloud_metadata_address(names, monkeypatch):
    went = []

    def connect(address, *a, **kw):
        went.append(address[0])
        raise ConnectionRefusedError("x")
    monkeypatch.setattr(socket, "create_connection", connect)
    for bad in (["169.254.169.254"], ["::ffff:169.254.169.254"], ["fe80::1"], ["0.0.0.0"]):
        names["llm.example"] = bad
        with pytest.raises(ai.AIError, match="연결할 수 없는 주소"):
            ask("http://llm.example/v1", "llm.example")
    assert went == []
    names["llm.example"] = ["169.254.169.254", "192.0.2.10"]     # 섞여 있으면 괜찮은 것만 쓴다(.local 이름은 링크로컬을 함께 대는 일이 흔하다)
    with pytest.raises(ai.AIError, match="ConnectError"):
        ask("http://llm.example/v1", "llm.example")
    assert went == ["192.0.2.10"]


def test_api_key_goes_over_http_only_to_this_computer(server, names, monkeypatch):
    """localhost라는 이름이 다른 컴퓨터로 풀리면 키가 암호화되지 않은 채 나간다."""
    monkeypatch.setenv("HNSOC_OPENAI_API_KEY", "k-test")
    port, seen = server(OK, ANSWER)
    names["localhost"] = ["192.0.2.10"]
    with pytest.raises(ai.AIError, match="http로 보낼 수 없습니다"):
        ask(f"http://localhost:{port}/v1", "localhost")
    names["localhost"] = ["127.0.0.1"]
    assert ask(f"http://localhost:{port}/v1", "localhost")[0] == {"ok": 1} and b"Bearer k-test" in seen[0]


def test_unknown_name_is_an_error_a_person_can_read(monkeypatch):
    def dns(*a, **kw):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    with pytest.raises(ai.AIError, match="호스트 해석 실패"):
        ask("https://llm.example/v1", "llm.example")


def test_ai_tries_every_address_of_a_large_service(server, names, monkeypatch):
    """IPv6 주소를 여덟 개 대는 서비스가 있다. IPv6가 막힌 컴퓨터는 그 뒤의 IPv4까지 가야 한다."""
    port, _ = server(OK, ANSWER)
    names["llm.example"] = [f"2001:db8::{i}" for i in range(1, 9)] + ["127.0.0.1"]
    real, went = socket.create_connection, []

    def connect(address, *a, **kw):
        went.append(address[0])
        if ":" in address[0]:
            raise OSError(101, "Network is unreachable")
        return real(address, *a, **kw)
    monkeypatch.setattr(socket, "create_connection", connect)
    assert ask(f"http://llm.example:{port}/v1", "llm.example")[0] == {"ok": 1} and len(went) == 9


@pytest.mark.parametrize("silent", [True, False])
def test_address_that_fails_during_tls_does_not_stop_the_next(tmp_path, monkeypatch, silent):
    """받기만 하고 말이 없거나 바로 끊는 주소. 다음 주소에서 인증서까지 맞아야 '닿았다'."""
    if not shutil.which("openssl"):
        pytest.skip("openssl이 없다")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=h.example", "-addext", "subjectAltName=DNS:h.example",
                    "-keyout", tmp_path / "k.pem", "-out", tmp_path / "c.pem"], check=True, capture_output=True)
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "c.pem"))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    good, bad, kept = socket.create_server(("127.0.0.1", 0)), socket.create_server(("127.0.0.1", 0)), []

    def answer():
        with tls.wrap_socket(good.accept()[0], server_side=True) as c:
            c.recv(65536)
            time.sleep(1.2)                        # 대답이 늦어도 남은 시간 안이면 기다린다. 앞 주소 때문에 줄어들지 않는다
            c.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")

    def refuse():
        c = bad.accept()[0]
        kept.append(c) if silent else c.close()
    for f in (answer, refuse):
        threading.Thread(target=f, daemon=True).start()
    real = socket.create_connection
    monkeypatch.setattr(socket, "create_connection", lambda address, *a, **kw: real(("127.0.0.1", (bad if address[0] == "192.0.2.1" else good).getsockname()[1]), *a, **kw))
    t = time.monotonic()
    with good, bad, outbound.client(["192.0.2.1", "192.0.2.2"], 4) as c:
        assert c.get("https://h.example/").status_code == 204
    assert time.monotonic() - t < 4


# ---- 서버가 프록시를 쓰는 곳 ------------------------------------------------------
def test_proxy_of_the_server_is_still_used_for_ai(server, names, monkeypatch):
    """바깥으로 프록시로만 나가는 곳에서는 이 컴퓨터가 이름을 풀지 못할 수도 있다. 프록시에 이름을 그대로 넘긴다."""
    port, seen = server(OK, ANSWER)
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{port}")
    names["llm.example"] = ["192.0.2.10"]
    assert ask("http://llm.example/v1", "llm.example")[0] == {"ok": 1}
    assert seen[0].startswith(b"POST http://llm.example/v1/chat/completions ") and names["asked"] == []
    assert outbound.through_proxy("https://llm.example/v1", 1) is None


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_proxy_that_answers_slowly_ends_on_time_too(server, monkeypatch, scheme):
    port, _ = server(b"HTTP/1.1 200 OK\r\nX: ", *[b"a", .2] * 40)
    monkeypatch.setenv(f"{scheme}_proxy", f"http://127.0.0.1:{port}")
    seconds, e = took(lambda: ask(f"{scheme}://llm.example/v1", "llm.example", 1), ai.AIError)
    assert .8 < seconds < 2.5 and "Timeout" in str(e)


@pytest.mark.parametrize("no_proxy", ["llm.example", "llm.example:{port}", "*"])
def test_connection_that_skips_the_proxy_is_checked(server, names, monkeypatch, no_proxy):
    """no_proxy에 포트까지 적은 경우. '프록시로 간다'는 판단과 실제로 나가는 길이 다르면 검사하지 않은 주소로 곧장 나간다."""
    port, seen = server(OK, ANSWER)
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("no_proxy", no_proxy.format(port=port))
    names["llm.example"] = [["127.0.0.1"], ["192.0.2.99"], ["127.0.0.1"], ["169.254.169.254"]]
    assert ask(f"http://llm.example:{port}/v1", "llm.example")[0] == {"ok": 1} and names["asked"] == ["llm.example"]
    names["llm.example"] = ["169.254.169.254"]
    with pytest.raises(ai.AIError, match="연결할 수 없는 주소"):
        ask(f"http://llm.example:{port}/v1", "llm.example")


def test_key_for_this_computer_is_not_given_to_the_proxy(server, monkeypatch):
    """프록시가 받는 localhost는 프록시 자신이다. http라 키도 그대로 보인다."""
    monkeypatch.setenv("HNSOC_OPENAI_API_KEY", "k-test")
    (port, seen), (proxy, given) = server(OK, ANSWER), server(OK, ANSWER)
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy}")
    assert ask(f"http://localhost:{port}/v1", "localhost")[0] == {"ok": 1}
    assert b"Bearer k-test" in seen[0] and given == []


def test_no_address_is_not_a_connection():
    with outbound.client([], 1) as c, pytest.raises(httpx.ConnectError):
        c.get("http://h.example/")
    assert issubclass(outbound._Backend, httpcore.NetworkBackend)
