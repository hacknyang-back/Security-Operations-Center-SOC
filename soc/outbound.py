"""관리자가 화면에서 적은 주소로 나가는 연결: 검사한 주소로만, 정한 시간 안에 끝낸다.

- 이름으로 연결하면 그때 이름을 한 번 더 푼다. 검사할 때와 다른 답이 오면 검사하지 않은 곳에 닿는다(DNS rebinding).
  그래서 이름은 resolve()에서 한 번만 풀고, 연결은 거기서 나온 주소로 한다. 인증서와 Host는 원래 이름 그대로다.
- httpx의 timeout은 '한 번 읽을 때까지'다. 상대가 몇 초마다 한 글자씩 보내면 끝나지 않는다. 여기서는 연결부터 마지막 글자까지를 함께 잰다.
"""
import ipaddress
import socket
import time
from urllib.request import getproxies, proxy_bypass

import httpcore
import httpx

CONNECT_SECONDS = 10      # 주소가 여럿일 때(IPv6와 IPv4) 답이 없는 주소 하나에 쓰는 시간
CHUNK = 16384             # 한 번에 보내는 크기. 상대가 천천히 받아도 조각마다 남은 시간을 다시 본다


def resolve(host, port):
    """이름을 한 번 풀어 [(연결할 주소, 판단할 주소)]를 돌려준다. 이름 한 칸이 63자를 넘으면 OSError가 아니라 UnicodeError가 난다."""
    out = {}
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        a = ipaddress.ip_address(info[4][0])
        out[info[4][0]] = getattr(a, "ipv4_mapped", None) or a      # ::ffff:127.0.0.1도 자기 자신이다
    return list(out.items())


def proxied(url):
    """서버의 환경변수(HTTPS_PROXY 등)가 이 주소를 프록시로 보내라고 하는가. 그때 이름을 푸는 것은 프록시다."""
    u = httpx.URL(url)
    p = getproxies()
    return bool(p.get(u.scheme) or p.get("all")) and not proxy_bypass(u.host)


def client(ips, seconds):
    """ips로만 연결하고, 만든 때부터 seconds초 안에 끝나는 httpx 클라이언트. 넘으면 httpx.TimeoutException."""
    return httpx.Client(transport=_Transport(ips, time.monotonic() + seconds), timeout=seconds, follow_redirects=False, trust_env=False)


class _Transport(httpx.HTTPTransport):
    def __init__(self, ips, until):
        tls = httpx.create_ssl_context()
        super().__init__(verify=tls)
        self._pool = httpcore.ConnectionPool(ssl_context=tls, network_backend=_Backend(ips, until))      # httpx에는 연결하는 방법을 넘기는 자리가 없다


class _Backend(httpcore.SyncBackend):
    def __init__(self, ips, until):
        self.ips, self.until = ips, until

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        for left in range(len(self.ips) - 1, -1, -1):      # 닿는 곳까지 차례로. 뒤에 남은 주소의 몫은 남겨 둔다
            wait = _left(self.until, httpcore.ConnectTimeout)
            try:
                s = super().connect_tcp(self.ips[-1 - left], port, min(CONNECT_SECONDS, wait / (left + 1)) if left else wait, local_address, socket_options)
                return _Stream(s, self.until)
            except (httpcore.ConnectError, httpcore.ConnectTimeout):
                if not left:
                    raise
        raise httpcore.ConnectError(f"{host}: 연결할 주소가 없습니다")


class _Stream(httpcore.NetworkStream):
    """읽고 쓸 때마다 '처음 정한 시간에서 남은 만큼'만 기다린다."""
    def __init__(self, stream, until):
        self.stream, self.until = stream, until

    def read(self, max_bytes, timeout=None):
        return self.stream.read(max_bytes, _left(self.until, httpcore.ReadTimeout))

    def write(self, buffer, timeout=None):
        for i in range(0, len(buffer), CHUNK):
            self.stream.write(buffer[i:i + CHUNK], _left(self.until, httpcore.WriteTimeout))

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        return _Stream(self.stream.start_tls(ssl_context, server_hostname, _left(self.until, httpcore.ConnectTimeout)), self.until)

    def close(self):
        self.stream.close()

    def get_extra_info(self, info):
        return self.stream.get_extra_info(info)


def _left(until, error):
    left = until - time.monotonic()
    if left <= 0:
        raise error("정한 시간 안에 끝나지 않았습니다")
    return left
