"""관리자가 적은 주소로 나가는 연결: 검사한 주소로만 가는가, 정한 시간 안에 끝나는가. 상대는 모두 이 컴퓨터 안에 띄운다."""
import json
import socket
import threading
import time

import httpcore
import httpx
import pytest

from soc import ai, outbound
from soc.routes import respond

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
def test_connector_test_ends_on_time_however_slowly_the_other_side_answers(server, monkeypatch, steps):
    monkeypatch.setattr(respond, "TEST_SECONDS", 1)
    port, _ = server(*steps)
    seconds, e = took(lambda: respond._reach(f"http://127.0.0.1:{port}/", ["127.0.0.1"]), httpx.TimeoutException)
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
    assert waits[0][1] == outbound.CONNECT_SECONDS and waits[1][1] > 500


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


def test_proxy_of_the_server_is_still_used_for_ai(server, names, monkeypatch):
    """바깥으로 프록시로만 나가는 곳에서는 이 컴퓨터가 이름을 풀지 못할 수도 있다. 프록시에 이름을 그대로 넘긴다."""
    port, seen = server(OK, ANSWER)
    monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{port}")
    names["llm.example"] = ["192.0.2.10"]
    assert ask("http://llm.example/v1", "llm.example")[0] == {"ok": 1}
    assert seen[0].startswith(b"POST http://llm.example/v1/chat/completions ") and names["asked"] == []
    assert not outbound.proxied("https://llm.example/v1")
    monkeypatch.setenv("no_proxy", "llm.example")
    assert not outbound.proxied("http://llm.example/v1")


def test_no_address_is_not_a_connection():
    with outbound.client([], 1) as c, pytest.raises(httpx.ConnectError):
        c.get("http://h.example/")
    assert issubclass(outbound._Backend, httpcore.NetworkBackend)
