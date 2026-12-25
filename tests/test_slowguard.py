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
def port(monkeypatch):
    monkeypatch.setattr(slowguard, "HEAD_SECONDS", .5)
    monkeypatch.setattr(slowguard, "BODY_SECONDS", .8)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, lifespan="off", log_level="error",
                                           http="soc.slowguard:GuardedProtocol", loop="soc.slowguard:GuardedLoop"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    while not server.started:
        time.sleep(.02)
    yield server.servers[0].sockets[0].getsockname()[1]
    server.should_exit = True
    t.join(5)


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


def test_one_address_cannot_take_every_place(port, monkeypatch):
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
    assert not slowguard.GuardedProtocol.by_address


def test_the_console_uses_the_guard():
    from pathlib import Path
    src = (Path(slowguard.__file__).with_name("web.py")).read_text(encoding="utf-8")      # 불러오면 설정까지 읽으므로 글자로 본다
    assert 'http="soc.slowguard:GuardedProtocol"' in src and 'loop="soc.slowguard:GuardedLoop"' in src and "raise_open_files()" in src
