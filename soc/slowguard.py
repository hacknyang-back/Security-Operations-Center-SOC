"""느린 요청 막기: 연결만 열어 두거나 요청을 아주 천천히 보내는 상대가 콘솔의 연결 자리를 다 차지하지 못하게 한다.

uvicorn에는 '요청을 다 받을 때까지'의 시간 제한이 없다. 머리글을 한 글자씩 보내는 연결이 프로세스가 열 수 있는 파일 수(보통 1,024)만큼 쌓이면
로그인하지 않은 사람 하나가 콘솔 전체를 멈출 수 있었다.
- 연결 수는 받아들이는 자리(Listener)에서 센다. TLS를 맺기 전의 빈 연결도 자리와 메모리를 쓴다.
- 시간은 요청의 단계마다 잰다(GuardedProtocol).
"""
import asyncio
import collections
import errno
import ipaddress
import socket

import h11
from uvicorn.protocols.http.h11_impl import H11Protocol

HANDSHAKE_SECONDS = 10    # TLS 연결 맺기(asyncio 기본 60초)
HEAD_SECONDS = 10         # 연결하거나 다음 요청을 보내기 시작한 뒤 머리글을 다 보낼 때까지
BODY_SECONDS = 60         # 머리글 뒤 본문을 다 보낼 때까지(가장 큰 요청은 2 MiB)
PER_ADDRESS = 300         # 한 주소의 동시 연결. 강의실 전체가 공유기 주소 하나로 들어와도(브라우저마다 최대 6개) 걸리지 않는 값
TOTAL = 1000              # 모든 주소를 더한 동시 연결. TLS 연결 하나가 메모리 50~300 KB를 쓴다(Python 판마다 다름). 서비스의 상한은 640 MB다
MAX_OPEN = 2048           # 열 수 있는 파일 수. 연결이 가득 차도 DB와 백업 파일을 열 자리가 남는다


class Connection(socket.socket):
    """받아들인 연결 하나. 닫힐 때 세어 둔 수를 돌려준다."""
    counted = None

    def close(self):
        super().close()
        if self.counted:
            by, addr, self.counted = *self.counted, None
            by[addr] -= 1
            if by[addr] <= 0:
                del by[addr]

    __del__ = close


class Listener(socket.socket):
    """연결을 받아들이는 소켓. 한 주소나 전체의 수가 넘으면 TLS를 맺기 전에 끊는다."""
    def __init__(self, family, kind, proto, by_address):
        super().__init__(family, kind, proto)
        self.by_address = by_address      # 소켓이 둘(IPv4와 IPv6)이어도 함께 센다

    def accept(self):
        sock, peer = super().accept()
        conn = Connection(sock.family, sock.type, sock.proto, fileno=sock.detach())
        addr = peer[0]
        # 같은 서버의 리버스 프록시는 모든 사용자를 한 주소로 보내므로 주소마다의 상한은 걸지 않는다
        if sum(self.by_address.values()) >= TOTAL or self.by_address[addr] >= PER_ADDRESS and not _loopback(addr):
            conn.close()
            raise ConnectionAbortedError("too many connections")      # asyncio는 이 예외를 '이번 연결은 없던 일'로 본다
        self.by_address[addr] += 1
        conn.counted = (self.by_address, addr)
        return conn, peer


def listen(host, port):
    """uvicorn에 넘길 소켓들. asyncio가 host와 port로 스스로 여는 것과 같은 모양으로 연다."""
    out, by_address, skipped = [], collections.Counter(), None
    try:
        for family, kind, proto, _, addr in dict.fromkeys(socket.getaddrinfo(host or None, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)):
            try:
                s = Listener(family, kind, proto, by_address)
            except OSError as e:      # IPv6가 꺼진 컴퓨터: 쓸 수 있는 것만 연다
                skipped = e
                continue
            out.append(s)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                s.bind(addr)
            except OSError as e:
                if family != socket.AF_INET6 or e.errno != errno.EADDRNOTAVAIL:
                    raise
                skipped = e           # 소켓은 만들어지는데 IPv6 주소가 없는 컴퓨터(sysctl disable_ipv6=1)
                out.pop().close()
                continue
            s.setblocking(False)
    except OSError:
        for s in out:
            s.close()
        raise
    if not out:
        raise skipped or OSError(f"{host}:{port}을 열 수 없습니다")
    return out


class GuardedLoop(asyncio.SelectorEventLoop):
    async def create_server(self, *a, **kw):
        if kw.get("ssl"):
            kw.setdefault("ssl_handshake_timeout", HANDSHAKE_SECONDS)
        return await super().create_server(*a, **kw)


class GuardedProtocol(H11Protocol):
    _timer = _stage = None

    def connection_made(self, transport):
        super().connection_made(transport)
        self._wait("head", HEAD_SECONDS)

    def connection_lost(self, exc):
        self._wait(None)
        super().connection_lost(exc)

    def data_received(self, data):
        super().data_received(data)
        state = self.conn.their_state
        if state is h11.IDLE:             # 머리글이 아직 다 오지 않았다
            self._wait("head", HEAD_SECONDS)
        elif state is h11.SEND_BODY:
            self._wait("body", BODY_SECONDS)
        else:                             # 요청을 다 받았다: 대답이 오래 걸리는 것은 상대 탓이 아니다
            self._wait(None)

    def on_response_complete(self):
        """요청 둘을 붙여 보내면 뒤의 것은 앞의 대답이 끝날 때 여기서 시작된다. 뒤의 본문이 아직이면 그 시계도 맞춘다."""
        super().on_response_complete()
        if self.conn.their_state is h11.SEND_BODY:
            self._wait("body", BODY_SECONDS)

    def _wait(self, stage, seconds=0):
        """단계가 바뀔 때만 시계를 새로 맞춘다. 데이터가 올 때마다 늘려 주면 한 글자씩 보내며 끝없이 버틸 수 있다."""
        if stage == self._stage:
            return
        self._stage = stage
        if self._timer:
            self._timer.cancel()
        self._timer = self.loop.call_later(seconds, self._late) if stage else None

    def _late(self):
        if not self.transport.is_closing():
            self.logger.info("slow request closed (%s)", self._stage)
            self.transport.abort()


def _loopback(addr):
    try:
        return ipaddress.ip_address(addr.split("%")[0]).is_loopback
    except ValueError:
        return False


def raise_open_files():
    """파일 수의 '지금 한도'를 '올릴 수 있는 한도' 안에서 올린다(systemd 기본: 1,024 / 524,288)."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = MAX_OPEN if hard == resource.RLIM_INFINITY else min(MAX_OPEN, hard)
        if soft != resource.RLIM_INFINITY and soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except (ImportError, OSError, ValueError):
        pass
