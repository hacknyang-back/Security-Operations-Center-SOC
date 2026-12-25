"""느린 요청이 연결 자리를 차지하지 못한다. 진짜 uvicorn 서버에 소켓으로 붙어 확인한다(시간 제한만 짧게 줄인다)."""
import socket
import threading
import time

import pytest
import uvicorn

from soc import slowguard


async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    n, more = 0, True
    while more:
        m = await receive()
        n, more = n + len(m.get("body", b"")), m.get("more_body", False)
    if scope["path"] == "/slow-answer":
        import asyncio
        await asyncio.sleep(1.2)
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"%d" % len(str(n)))]})
    await send({"type": "http.response.body", "body": str(n).encode()})


@pytest.fixture()
def listener(monkeypatch):
    monkeypatch.setattr(slowguard, "HEAD_SECONDS", .5)
    monkeypatch.setattr(slowguard, "BODY_SECONDS", .8)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, lifespan="off", log_level="error",
                                           http="soc.slowguard:GuardedProtocol", loop="soc.slowguard:GuardedLoop"))
    listeners = slowguard.listen("127.0.0.1", 0)
    t = threading.Thread(target=server.run, kwargs={"sockets": listeners}, daemon=True)
    t.start()
    while not server.started:
        time.sleep(.02)
    yield listeners[0]
    server.should_exit = True
    t.join(5)


@pytest.fixture()
def port(listener):
    return listener.getsockname()[1]


def answer(s):
    """대답 하나를 끝까지 읽는다(머리글과 본문이 나뉘어 오기도 한다)."""
    d = b""
    while b"\r\n\r\n" not in d or not d.split(b"\r\n\r\n", 1)[1]:
        d += s.recv(4096)
    time.sleep(.02)
    return d.split(b"\r\n\r\n", 1)[1]


def closed_after(port, pieces, gap, limit=3):
    """조각을 gap초마다 보내며 서버가 끊을 때까지 걸린 시간과 받은 것."""
    s = socket.create_connection(("127.0.0.1", port))
    s.settimeout(gap)
    t0, got = time.monotonic(), b""
    pieces = iter(pieces)
    while time.monotonic() - t0 < limit:
        try:
            s.sendall(next(pieces, b""))
            d = s.recv(4096)
            if not d:
                break
            got += d
        except socket.timeout:
            continue
        except OSError:
            break
    s.close()
    return time.monotonic() - t0, got


def test_a_request_must_arrive_in_time(port):
    drip = (b"GET / HTTP/1.1\r\nHost: x\r\nX-A: " + b"a" * 200)
    for pieces in ([], [bytes([b]) for b in drip]):                    # 아무것도 안 보내기, 한 글자씩 보내기
        took, got = closed_after(port, pieces, .05)
        assert .4 < took < 1.5 and got == b"", (took, got)
    head = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n"
    took, got = closed_after(port, [head] + [b"a"] * 200, .05)          # 머리글은 다 보내고 본문을 한 글자씩
    assert .7 < took < 2 and got == b"", (took, got)


def test_ordinary_requests_are_untouched(port):
    s = socket.create_connection(("127.0.0.1", port)); s.settimeout(3)
    for _ in range(3):                                                   # 한 연결을 이어 쓰기. 사이에 쉬어도 앞 요청의 시계가 남지 않는다
        s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhel"); time.sleep(.1); s.sendall(b"lo")
        assert answer(s) == b"5"
        time.sleep(.3)
    s.sendall(b"GET /slow-answer HTTP/1.1\r\nHost: x\r\n\r\n")           # 대답이 늦는 것은 끊지 않는다(보고서 만들기 등)
    assert answer(s) == b"0"
    big = b"x" * 1_500_000
    s.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(big) + big)
    assert answer(s) == b"1500000"
    s.close()


def test_one_address_cannot_take_every_place(listener, port, monkeypatch):
    monkeypatch.setattr(slowguard, "PER_ADDRESS", 3)
    monkeypatch.setattr(slowguard, "_loopback", lambda a: False)
    held = [socket.create_connection(("127.0.0.1", port)) for _ in range(3)]
    time.sleep(.1)
    assert closed_after(port, [b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"], .1)[1] == b""        # 네 번째는 바로 끊긴다
    for s in held:
        s.close()
    time.sleep(.1)
    s = socket.create_connection(("127.0.0.1", port)); s.settimeout(2)
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert b"200" in s.recv(4096)                                                           # 자리가 나면 다시 받는다
    s.close(); time.sleep(.1)
    assert not listener.by_address


def test_all_addresses_together_have_a_limit(listener, port, monkeypatch):
    """자기 서버의 프록시(루프백)에는 주소마다의 상한이 없지만, 전체 상한은 걸린다."""
    monkeypatch.setattr(slowguard, "TOTAL", 4)
    monkeypatch.setattr(slowguard, "PER_ADDRESS", 1)
    held = [socket.create_connection(("127.0.0.1", port)) for _ in range(4)]
    time.sleep(.1)
    assert sum(listener.by_address.values()) == 4
    assert closed_after(port, [b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"], .1)[1] == b""
    for s in held:
        s.close()


def test_body_glued_behind_another_request_is_timed_too(port):
    """GET 하나와 본문이 오지 않는 POST의 머리글을 한 번에 보내면, 뒤의 요청은 앞의 대답이 끝날 때 시작되어 시계가 없었다."""
    took, got = closed_after(port, [b"GET / HTTP/1.1\r\nHost: x\r\n\r\nPOST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n"], .05)
    assert got.count(b"200 OK") == 1 and .7 < took < 2, (took, got)


def test_connections_are_counted_before_tls(tmp_path, monkeypatch):
    """TLS를 맺지 않고 자리만 잡은 연결도 센다."""
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl이 없다")
    monkeypatch.setattr(slowguard, "PER_ADDRESS", 3)
    monkeypatch.setattr(slowguard, "_loopback", lambda a: False)
    monkeypatch.setattr(slowguard, "HANDSHAKE_SECONDS", .6)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=x", "-keyout", tmp_path / "k.pem", "-out", tmp_path / "c.pem"], check=True, capture_output=True)
    server = uvicorn.Server(uvicorn.Config(app, lifespan="off", log_level="critical", ssl_certfile=str(tmp_path / "c.pem"), ssl_keyfile=str(tmp_path / "k.pem"),
                                           http="soc.slowguard:GuardedProtocol", loop="soc.slowguard:GuardedLoop"))
    listeners = slowguard.listen("127.0.0.1", 0)
    number = listeners[0].getsockname()[1]
    t = threading.Thread(target=server.run, kwargs={"sockets": listeners}, daemon=True)
    t.start()
    while not server.started:
        time.sleep(.02)
    held = [socket.create_connection(("127.0.0.1", number)) for _ in range(6)]
    time.sleep(.3)
    assert listeners[0].by_address["127.0.0.1"] == 3
    time.sleep(1)                                                 # TLS를 제때 맺지 않은 연결은 끊기고 자리가 돌아온다
    assert not listeners[0].by_address
    for s in held:
        s.close()
    server.should_exit = True
    t.join(5)


def test_listens_like_asyncio_does(monkeypatch):
    import errno
    real = slowguard.Listener
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, **kw: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)), (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
                                                                         (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.2", port))])

    def no_ipv6(family, *a):
        if family == socket.AF_INET6:
            raise OSError(errno.EAFNOSUPPORT, "x")
        return real(family, *a)
    with monkeypatch.context() as m:                             # IPv6가 꺼진 컴퓨터에서 이름이 두 주소로 풀려도 켜진다
        m.setattr(slowguard, "Listener", no_ipv6)
        a, b = slowguard.listen("console", 0)
        assert a.by_address is b.by_address                      # 전체 상한은 소켓마다가 아니라 함께 센다
        a.close(); b.close()

    class NoAddress(real):
        def bind(self, addr):
            if self.family == socket.AF_INET6:
                raise OSError(errno.EADDRNOTAVAIL, "x")
            super().bind(addr)
    with monkeypatch.context() as m:                             # 소켓은 만들어지는데 ::1이 없는 컴퓨터(sysctl disable_ipv6=1)
        m.setattr(slowguard, "Listener", NoAddress)
        two = slowguard.listen("console", 0)
        assert [s.family for s in two] == [socket.AF_INET] * 2
        for s in two:
            s.close()
    monkeypatch.undo()
    a, = slowguard.listen("127.0.0.1", 0)
    with pytest.raises(OSError) as e:
        a.listen()
        slowguard.listen("127.0.0.1", a.getsockname()[1])        # 이미 쓰는 자리면 조용히 넘어가지 않는다
    assert e.value.errno == errno.EADDRINUSE
    a.close()


def test_the_console_uses_the_guard():
    from pathlib import Path
    src = (Path(slowguard.__file__).with_name("web.py")).read_text(encoding="utf-8")      # 불러오면 설정까지 읽으므로 글자로 본다
    assert 'http="soc.slowguard:GuardedProtocol"' in src and 'loop="soc.slowguard:GuardedLoop"' in src and "raise_open_files()" in src and "slowguard.listen(" in src
