"""느린 요청 막기: 연결만 열어 두거나 요청을 아주 천천히 보내는 상대가 콘솔의 연결 자리를 다 차지하지 못하게 한다.

uvicorn에는 '요청을 다 받을 때까지'의 시간 제한이 없다. 머리글을 한 글자씩 보내는 연결이 프로세스가 열 수 있는 파일 수(보통 1,024)만큼 쌓이면
로그인하지 않은 사람 하나가 콘솔 전체를 멈출 수 있었다.
"""
import asyncio
import collections
import ipaddress

import h11
from uvicorn.protocols.http.h11_impl import H11Protocol

HANDSHAKE_SECONDS = 10    # TLS 연결 맺기(asyncio 기본 60초)
HEAD_SECONDS = 10         # 연결하거나 다음 요청을 보내기 시작한 뒤 머리글을 다 보낼 때까지
BODY_SECONDS = 60         # 머리글 뒤 본문을 다 보낼 때까지(가장 큰 요청은 2 MiB)
PER_ADDRESS = 300         # 한 주소의 동시 연결. 강의실 전체가 공유기 주소 하나로 들어와도(브라우저마다 최대 6개) 걸리지 않는 값
MAX_OPEN = 8192           # 열 수 있는 파일 수


class GuardedLoop(asyncio.SelectorEventLoop):
    async def create_server(self, *a, **kw):
        if kw.get("ssl"):
            kw.setdefault("ssl_handshake_timeout", HANDSHAKE_SECONDS)
        return await super().create_server(*a, **kw)


class GuardedProtocol(H11Protocol):
    by_address = collections.Counter()
    _timer = _stage = _address = None

    def connection_made(self, transport):
        super().connection_made(transport)
        addr = self.client[0] if self.client else None
        if addr and not _loopback(addr):      # 같은 서버의 리버스 프록시는 모든 사용자를 한 주소로 보낸다
            self._address = addr
            self.by_address[addr] += 1
            if self.by_address[addr] > PER_ADDRESS:
                transport.abort()
                return
        self._wait("head", HEAD_SECONDS)

    def connection_lost(self, exc):
        self._wait(None)
        if self._address:
            self.by_address[self._address] -= 1
            if self.by_address[self._address] <= 0:
                del self.by_address[self._address]
            self._address = None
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
