"""관리자가 화면에서 적은 주소로 나가는 연결: 검사한 주소로만, 정한 시간 안에 끝낸다.

- 이름으로 연결하면 그때 이름을 한 번 더 푼다. 검사할 때와 다른 답이 오면 검사하지 않은 곳에 닿는다(DNS rebinding).
  그래서 이름은 resolve()에서 한 번만 풀고, 연결은 거기서 나온 주소로 한다. 인증서와 Host는 원래 이름 그대로다.
- httpx의 timeout은 '한 번 읽을 때까지'다. 상대가 몇 초마다 한 글자씩 보내면 끝나지 않는다. 여기서는 연결부터 마지막 글자까지를 함께 잰다.
"""
import ipaddress
import socket
import time

import httpcore
import httpx

CONNECT_SECONDS = 10      # 주소가 여럿일 때(IPv6와 IPv4) 답이 없는 주소 하나를 기다리는 시간(TLS까지)
CHUNK = 16384             # 한 번에 보내는 크기. 상대가 천천히 받아도 조각마다 남은 시간을 다시 본다


def resolve(host, port):
    """이름을 한 번 풀어 [(연결할 주소, 판단할 주소)]를 돌려준다. 이름 한 칸이 63자를 넘으면 OSError가 아니라 UnicodeError가 난다."""
    out = {}
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        a = ipaddress.ip_address(info[4][0])
        out[info[4][0]] = getattr(a, "ipv4_mapped", None) or a      # ::ffff:127.0.0.1도 자기 자신이다
    return list(out.items())


def client(ips, seconds):
    """ips로만 연결하고, 만든 때부터 seconds초 안에 끝나는 httpx 클라이언트. 넘으면 httpx.TimeoutException."""
    return httpx.Client(transport=_Transport(ips, time.monotonic() + seconds), timeout=seconds, follow_redirects=False, trust_env=False)


def through_proxy(url, seconds):
    """서버의 환경변수(HTTPS_PROXY 등)가 이 주소를 프록시로 보내라고 하면 그 프록시로 나가는 클라이언트, 아니면 None. 이름을 푸는 것은 프록시다.
    프록시로 갈지는 httpx가 정한다. 따로 셈하면 no_proxy를 다르게 읽어(host:포트 등) 프록시로 간다고 믿은 연결이 검사 없이 곧장 나간다."""
    c = httpx.Client(timeout=seconds, follow_redirects=False)
    t = c._transport_for_url(httpx.URL(url))
    if t is c._transport:
        c.close()
        return None
    until = time.monotonic() + seconds
    t._pool._network_backend = _Backend(None, until, until)      # 시간은 여기서도 한 번만 준다
    return c


class _Transport(httpx.BaseTransport):
    """주소를 하나씩 차례로. TLS까지 맺어지는 곳을 쓴다: 받기만 하고 말이 없는 주소(길이 막힌 IPv6 등)에서 멈추지 않는다."""
    def __init__(self, ips, until):
        self.ips, self.until, self.tls, self.used = ips, until, httpx.create_ssl_context(), []

    def handle_request(self, request):
        for left in range(len(self.ips) - 1, -1, -1):
            now = time.monotonic()
            wait = (self.until - now) / (left + 1)               # 뒤에 남은 주소의 몫은 남겨 둔다
            t = httpx.HTTPTransport(verify=self.tls)
            t._pool = httpcore.ConnectionPool(ssl_context=self.tls, network_backend=_Backend(      # httpx에는 연결하는 방법을 넘기는 자리가 없다
                self.ips[-1 - left], self.until, now + min(CONNECT_SECONDS, wait) if left else self.until))
            self.used.append(t)
            try:
                return t.handle_request(request)
            except (httpx.ConnectError, httpx.ConnectTimeout):      # 아직 아무것도 보내지 않았으므로 다시 해도 된다
                if not left:
                    raise
        raise httpx.ConnectError(f"{request.url.host}: 연결할 주소가 없습니다")

    def close(self):
        for t in self.used:
            t.close()


class _Backend(httpcore.SyncBackend):
    """ip로만 연결한다(None이면 받은 이름으로: 프록시). 연결과 TLS는 ready까지, 전부는 until까지."""
    def __init__(self, ip, until, ready):
        self.ip, self.until, self.ready = ip, until, ready

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        return _Stream(super().connect_tcp(self.ip or host, port, _left(self.ready, httpcore.ConnectTimeout), local_address, socket_options), self.until, self.ready)


class _Stream(httpcore.NetworkStream):
    """읽고 쓸 때마다 '처음 정한 시간에서 남은 만큼'만 기다린다."""
    def __init__(self, stream, until, ready):
        self.stream, self.until, self.ready = stream, until, ready

    def read(self, max_bytes, timeout=None):
        return self.stream.read(max_bytes, _left(self.until, httpcore.ReadTimeout))

    def write(self, buffer, timeout=None):
        for i in range(0, len(buffer), CHUNK):
            self.stream.write(buffer[i:i + CHUNK], _left(self.until, httpcore.WriteTimeout))

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        return _Stream(self.stream.start_tls(ssl_context, server_hostname, _left(self.ready, httpcore.ConnectTimeout)), self.until, self.ready)

    def close(self):
        self.stream.close()

    def get_extra_info(self, info):
        return self.stream.get_extra_info(info)


def _left(until, error):
    left = until - time.monotonic()
    if left <= 0:
        raise error("정한 시간 안에 끝나지 않았습니다")
    return left
