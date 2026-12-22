"""Wazuh Server API 클라이언트. 관측(RO)과 대응(AR) 계정을 분리하고, 자체 서명 인증서는 고정(pin)해 검증한다.
토큰은 이 프로세스 메모리에만 두고 만료 전에 갱신한다. 프론트엔드로 전달하지 않는다."""
import logging
import os
import ssl
import threading
import time

import httpx

from . import config

log = logging.getLogger("hnsoc.wazuh")
TOKEN_TTL = 600  # Wazuh 기본 만료 900초보다 먼저 갱신


class WazuhError(Exception):
    unknown = False  # 요청을 보낸 뒤 응답을 못 받았다: 서버에서 실행됐는지 알 수 없다
    partial = None  # 일부만 성공한 응답(error 2)의 data: 받은 항목(affected_items)과 못 받은 항목(failed_items)


class Wazuh:
    def __init__(self, cfg):
        w = cfg["wazuh"]
        self.url = w["api_url"].rstrip("/")
        self.cert = w["api_cert"]
        self.creds = {"ro": (config.secret("HNSOC_WAZUH_RO_USER"), config.secret("HNSOC_WAZUH_RO_PASS")),
                      "ar": (config.secret("HNSOC_WAZUH_AR_USER"), config.secret("HNSOC_WAZUH_AR_PASS"))}
        self._tok = {}
        self._lock = threading.Lock()
        self.status, self.error, self.updated = "down", "아직 조회하지 않음", 0
        self.agents, self.daemons, self.info = [], {}, {}
        self._http = None
        self._tactics = {}

    def configured(self, kind="ro"):
        return bool(self.creds[kind][0] and self.creds[kind][1])

    def _client(self):
        if self._http is None:
            if not os.path.exists(self.cert):
                raise WazuhError(f"고정할 API 인증서가 없습니다: {self.cert}")
            ctx = ssl.create_default_context(cafile=self.cert)
            ctx.check_hostname = False  # 자체 서명 인증서 자체를 신뢰 앵커로 고정하므로 이름 대신 인증서로 검증
            self._http = httpx.Client(base_url=self.url, verify=ctx, timeout=15)
        return self._http

    def _token(self, kind):
        with self._lock:
            tok, exp = self._tok.get(kind, (None, 0))
            if tok and time.time() < exp:
                return tok
            if not self.configured(kind):
                raise WazuhError(f"Wazuh API 계정({kind})이 설정되지 않았습니다 (secrets.env)")
            r = self._client().post("/security/user/authenticate", auth=self.creds[kind])
            if r.status_code != 200:
                raise WazuhError(f"API 인증 실패({kind}): HTTP {r.status_code}")
            tok = r.json()["data"]["token"]
            self._tok[kind] = (tok, time.time() + TOKEN_TTL)
            return tok

    def request(self, method, path, kind="ro", **kw):
        sent = False
        try:
            for attempt in (0, 1):
                sent = False
                token = self._token(kind)
                sent = True
                r = self._client().request(method, path, headers={"Authorization": f"Bearer {token}"}, **kw)
                if r.status_code == 401 and attempt == 0:  # 만료·폐기된 토큰 → 한 번만 재인증
                    self._tok.pop(kind, None)
                    continue
                break
        except (httpx.HTTPError, ssl.SSLError, OSError) as e:
            err = WazuhError(f"Wazuh API 연결 실패: {type(e).__name__}: {e}")
            err.unknown = sent and not isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout))
            raise err
        try:
            body = r.json()
        except ValueError:
            e = WazuhError(f"Wazuh API 응답 오류: HTTP {r.status_code}")
            e.unknown = not 400 <= r.status_code < 500
            raise e
        if r.status_code >= 400 or body.get("error"):
            e = WazuhError(f"HTTP {r.status_code}: {body.get('detail') or body.get('title') or body.get('message')}")
            e.unknown = r.status_code >= 500     # 요청은 도착했다. Manager가 처리하다 난 오류면 실행됐는지 알 수 없다(4xx는 받아들이지 않은 것)
            if body.get("error") == 2 and isinstance(body.get("data"), dict):
                e.partial = body["data"]  # 여전히 오류다. 받은 만큼 써도 되는 화면(읽기 목록)만 꺼내 쓴다
            raise e
        return body.get("data", body)

    def get(self, path, **params):
        return self.request("GET", path, params={k: v for k, v in params.items() if v is not None})

    def items(self, path, **params):
        return self.get(path, **params).get("affected_items", [])

    def active_response(self, agent_id, command, arguments=None, alert=None):
        """등록된 Active Response 명령을 한 에이전트에서 실행(대응 전용 계정)."""
        body = {"command": command, "arguments": arguments or [], "alert": alert or {}}
        return self.request("PUT", "/active-response", kind="ar", params={"agents_list": agent_id}, json=body)

    def refresh(self):
        try:
            self.daemons = self.items("/manager/status")[0]
            if not self.info or self.status == "down":  # 버전은 Manager가 다시 떠야 바뀐다. 끊겼다 돌아왔을 때만 다시 묻는다
                self.info = self.items("/manager/info")[0]
            self.agents = self.items("/agents", limit=500, select="id,name,ip,status,os.name,os.version,os.platform,"
                                     "version,lastKeepAlive,dateAdd,group,node_name,status_code,disconnection_time")
            need = ("wazuh-analysisd", "wazuh-remoted", "wazuh-db", "wazuh-execd")
            bad = [d for d in need if self.daemons.get(d) != "running"]
            self.status, self.error = ("warn", f"중지된 데몬: {', '.join(bad)}") if bad else ("ok", None)
        except WazuhError as e:
            self._lost(str(e))
        self.updated = time.time()

    def _lost(self, error):
        """물어볼 수 없게 됐다. 이름은 남기고 연결 상태는 모름으로 바꾼다(마지막 값을 '연결됨'으로 계속 보여 주지 않는다)."""
        self.status, self.error = "down", error
        self.agents = [dict(a, status="unknown") for a in self.agents]

    def technique_tactics(self):
        """ATT&CK 기법 번호 → 그 기법이 속한 전술 이름들. Manager가 가진 ATT&CK DB에서 한 번만 읽는다. 못 읽으면 빈 dict."""
        if not self._tactics and self.status != "down":
            try:
                names = {t["id"]: t["name"] for t in self.items("/mitre/tactics", limit=500, select="name")}
                got, page = {}, None
                while page is None or len(page) == 500:
                    page = self.items("/mitre/techniques", limit=500, offset=len(got), select="external_id,tactics")
                    got.update({t["external_id"]: {names[i] for i in t.get("tactics", []) if i in names} for t in page})
                self._tactics = got
            except (WazuhError, KeyError, TypeError) as e:
                log.warning("mitre lookup failed: %s", e)
        return self._tactics

    def agent(self, agent_id):
        return next((a for a in self.agents if a["id"] == agent_id), None)


def start(state):
    from .webcore import cfg
    w = state["wazuh"] = Wazuh(cfg)

    def loop():
        while True:
            try:
                w.refresh()
            except Exception as e:  # 예상 밖 응답 형태여도 스레드가 죽어 상태가 굳으면 안 된다
                log.exception("wazuh poll failed")
                w._lost(f"{type(e).__name__}: {e}")
                w.updated = time.time()
            time.sleep(15)
    threading.Thread(target=loop, daemon=True, name="wazuh-poll").start()
