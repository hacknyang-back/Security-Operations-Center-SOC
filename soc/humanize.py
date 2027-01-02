"""로그를 사람 말로 번역한다: 규칙 기반 한 줄 문장, 위험 점수 구성 요소, 권장 대응. AI를 쓰지 않는다.

문장 틀에 넣는 값은 조사가 바뀌지 않는 자리(…에서, …에, 계정(…)으로)에만 둔다.
틀이 없는 규칙은 Wazuh 규칙 설명 원문을 그대로 보여 준다(지어내지 않는다).
"""
import re
from urllib.parse import urlencode

from .masking import mask

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

# rule.id → 문장 틀. Linux 규칙은 실데이터에서, Windows 규칙(601xx·602xx)은 설치된 ruleset의 ID만 확인했다.
RULES = {
    "5710": "{src}{host}에 없는 {acct}으로 SSH 로그인을 시도했습니다",
    "5712": "{src}{host}에 없는 계정으로 SSH 로그인을 반복 시도했습니다 (무차별 대입 의심)",
    "5716": "{src}{host}에 {acct}으로 SSH 로그인하려다 실패했습니다",
    "5760": "{src}{host}에 {acct}으로 SSH 로그인하려다 실패했습니다",
    "5720": "{src}{host}에 SSH 로그인 실패가 반복됐습니다 (무차별 대입 의심)",
    "5763": "{src}{host}에 SSH 로그인 실패가 반복됐습니다 (무차별 대입 의심)",
    "5715": "{src}{host}에 {acct}으로 SSH 로그인에 성공했습니다",
    "5301": "{host}에서 {acct}으로 전환(su)하려다 실패했습니다",
    "5302": "{host}에서 {acct}으로 전환(su)하려다 실패했습니다",
    "5501": "{host}에서 {acct}의 로그인 세션이 열렸습니다",
    "5502": "{host}에서 로그인 세션이 닫혔습니다",
    "5402": "{host}에서 sudo로 root 권한 명령이 실행됐습니다",
    "5407": "{host}에서 sudo로 {acct} 권한 명령이 실행됐습니다",
    "5403": "{host}에서 처음 보는 사용자가 sudo를 실행했습니다",
    "5901": "{host}에 새 그룹이 만들어졌습니다",
    "5902": "{host}에 새 사용자 {acct}이 만들어졌습니다",
    "550": "{host}에서 파일의 내용이나 속성이 바뀌었습니다{path}",
    "553": "{host}에서 파일이 삭제됐습니다{path}",
    "554": "{host}에 새 파일이 생겼습니다{path}",
    "651": "{host}의 에이전트가 출발지 {ip}차단 명령을 받았습니다 (Active Response)",
    "652": "{host}의 에이전트가 출발지 {ip}차단 해제 명령을 받았습니다 (Active Response)",
    "501": "새 에이전트가 Manager에 연결됐습니다: {host}",
    "502": "Wazuh Manager가 시작됐습니다",
    "503": "에이전트가 시작됐습니다: {host}",
    "504": "에이전트 연결이 끊겼습니다: {host}",
    "506": "에이전트가 중지됐습니다: {host}",
    "19004": "{host}의 보안 설정 점검 점수가 기준에 못 미칩니다{score}",
    "19005": "{host}의 보안 설정 점검 점수가 기준에 못 미칩니다{score}",
    "19007": "{host}의 보안 설정 점검 실패: {check}",
    "19008": "{host}의 보안 설정 점검 통과: {check}",
    "19009": "{host}의 보안 설정 점검 해당 없음: {check}",
    "52002": "{host}에서 AppArmor가 프로그램 동작을 막았습니다",
    "60103": "{host}에 Windows 성공 감사 이벤트가 기록됐습니다",
    "23503": "{host}의 취약점 관련 경보입니다: {check}",
    "23504": "{host}의 취약점 관련 경보입니다: {check}",
    "60122": "{src}{host}에 {acct}으로 Windows 로그온하려다 실패했습니다",
    "60204": "{host}에서 Windows 로그온 실패가 반복됐습니다",
    "60109": "{host}에 Windows 사용자 {acct}이 만들어지거나 활성화됐습니다",
    "60110": "{host}에서 Windows 사용자 {acct}의 정보가 변경됐습니다",
    "60111": "{host}에서 Windows 사용자 {acct}이 비활성화되거나 삭제됐습니다",
    "60154": "{host}의 Administrators 그룹{member}",
    "60160": "{host}의 기본 사용자 그룹{member}",
    "100200": "{src}{host}에 들어오려던 접속을 방화벽이 차단했습니다",
    "100201": "{src}{host}에 들어오려던 접속이 방화벽에서 반복 차단됐습니다 (포트 스캔 의심)",
    "86601": "{host}의 네트워크 센서(Suricata)가 {ip}통신에서 시그니처 경보를 냈습니다: {check}",
}
# Windows 그룹 변경 규칙(60154 등)은 추가(4732)·제거(4733)에 같은 번호를 쓴다. Windows가 적은 설명의 첫 줄로 구분한다.
# shortcut: 한국어·영어 Windows의 문구만 안다(그 밖에는 "바뀌었습니다"), 다른 언어가 필요해지면 이벤트 ID를 컬럼으로 반입할 것.
MEMBER = [(("추가", "added"), "에 구성원이 추가됐습니다"), (("제거", "removed"), "에서 구성원이 제거됐습니다")]
# 틀이 없는 규칙은 rule.groups로 한 번 더 시도한다(앞에서부터)
GROUPS = [
    ("authentication_failures", "{src}{host}에 로그인 실패가 반복됐습니다"),
    ("authentication_failed", "{src}{host}에 {acct}으로 로그인하려다 실패했습니다"),
    ("authentication_success", "{src}{host}에 {acct}으로 로그인했습니다"),
    ("syscheck", "{host}에서 파일 변화가 감지됐습니다{path}"),
    ("dpkg", "{host}의 Debian 패키지 상태가 바뀌었습니다: {check}"),
    ("sca", "{host}의 보안 설정 점검 결과: {check}"),
]


def _g(r, k):
    try:
        return r[k] or ""
    except (KeyError, IndexError):
        return ""


def say(r, group=False):
    """경보 한 건(또는 규칙·자산 묶음)을 한 줄 문장으로. group이면 건마다 다른 값(출발지·계정)은 뺀다."""
    desc, groups, rid = _g(r, "rule_desc"), _g(r, "rule_groups"), str(_g(r, "rule_id"))
    if rid == "657":  # 전용 규칙이 없는 Active Response(Windows netsh 등): 설명 끝의 add·delete로 적용·해제를 가른다
        rid = {"add": "651", "delete": "652"}.get(desc.rsplit(" - ", 1)[-1], rid)
    tpl = RULES.get(rid) or next((t for g, t in GROUPS if f",{g}," in groups), None)
    if not tpl:
        # 설명이 없는 규칙(Wazuh 내부 경보: 로그 통계 등)은 원문 첫 줄로 읽힌다. 묶음은 건마다 원문이 달라 규칙 번호로 적는다.
        return desc or (f"rule {rid}" if group else _g(r, "message").split("\n", 1)[0])
    src, user = ("", "") if group else (_g(r, "src_ip"), _g(r, "user"))
    path = re.match(r"File '([^']+)'", _g(r, "message"))
    score = re.search(r"Score less than (\d+)% \((\d+)\)", desc)
    first = "" if group else _g(r, "message").split("\n", 1)[0].lower()
    member = next((text for words, text in MEMBER if any(w in first for w in words)), "의 구성원이 바뀌었습니다")
    return tpl.format(host=_g(r, "agent_name") or "자산", src=f"{src}에서 " if src else "", ip=f"{src} " if src else "",
                      acct=f"계정({user})" if user else "계정", path=f": {path[1]}" if path and not group else "",
                      check=desc.split(": ", 1)[-1], member=member, score=f" ({score[1]}% 미만, {score[2]}점)" if score else "")


def incident_say(inc, host=None):
    """사건 제목을 상관 규칙과 묶음 키로 문장화한다. 사람이 직접 만든 사건은 적어 둔 제목 그대로."""
    rule, key = _g(inc, "corr_rule"), _g(inc, "corr_key")
    kind, _, who = key.partition(":")
    host = host or _g(inc, "host")
    at, on = (f"{host}에 ", host) if host else ("", "한 자산")
    if rule == "auth_bruteforce":
        return f"{who}에서 {at}로그인 실패가 반복됐습니다" if kind == "ip" else f"{on} 안에서 로그인 실패가 반복됐습니다" if kind == "local" else \
            f"{on}에서 계정({who.split('/', 1)[-1]}) 로그인 실패가 반복됐습니다"
    if rule == "auth_slow":
        return f"{who if kind == 'ip' else on}에서 {at if kind == 'ip' else ''}로그인 실패가 하루 동안 천천히 이어졌습니다"
    if rule == "auth_many_sources":
        return f"{on}의 계정({who.split('/', 1)[-1]})에 여러 주소에서 로그인 실패가 이어졌습니다"
    if rule == "auth_fail_then_success":
        return (f"{who}에서 {at}" if kind == "ip" else f"{on}에서 ") + "로그인 실패를 반복한 뒤 로그인에 성공했습니다 (계정 탈취 의심)"
    if rule == "high_severity":
        return f"{on}에서 고위험 경보가 발생했습니다 (규칙 {who.split('rule:', 1)[-1]})"
    if rule == "host_multi_signal":
        return f"{on}에서 서로 다른 탐지 규칙 여러 개가 짧은 시간에 함께 울렸습니다"
    return _g(inc, "title")


# 위험 점수 구성 요소: (이름, 여기에 속하는 점수 항목, 0점일 때 보여 줄 사실)
RISK_PARTS = [
    ("룰 심각도", ("최고 규칙 레벨", "반복"), "연결된 경보가 없습니다"),
    ("공격 단계", ("MITRE 전술",), "경보에 MITRE 전술 정보가 없습니다"),
    ("위협 정보", ("워치리스트 IP", "위협 지표"), "워치리스트에 등록된 IP와 일치하지 않습니다"),
    ("자산 중요도", ("자산 중요도", "주요 사용자"), "워치리스트에 등록된 자산·사용자가 아닙니다"),
    ("취약점", ("취약점",), "해당 자산에서 확인된 취약점 가점이 없습니다"),
]


def risk_cards(items):
    """저장된 점수 항목 [(요인, 점수, 이유)]를 구성 요소 카드로 묶는다. 카드 점수의 합 = 위험 점수."""
    cards = [{"label": label, "pts": sum(i[1] for i in items if i[0] in names),
              "why": [i[2] for i in items if i[0] in names] or [zero]} for label, names, zero in RISK_PARTS]
    known = {n for _, names, _ in RISK_PARTS for n in names}
    return cards + [{"label": i[0], "pts": i[1], "why": [i[2]]} for i in items if i[0] not in known]


def recommend(inc, host, agent_id, playbooks, hide=False):
    """사건 유형별 권장 대응(번호 순서). 플레이북은 실제로 등록된 것만 연결하고, 실행은 대응 탭에서 사람이 요청한다."""
    iid, rule = inc["id"], _g(inc, "corr_rule")
    kind, _, who = _g(inc, "corr_key").partition(":")
    ip = who if kind == "ip" else ""
    where = host or "대상 자산"
    shown = lambda d: {k: mask(str(v))[0] if hide else v for k, v in d.items()}      # 주소로 바꾼 뒤에는 가릴 수 없다('@'가 %40이 된다)

    def pb(pid, **target):
        if pid not in playbooks:
            return None
        return {"id": pid, "name": playbooks[pid], "href": f"/incidents/{iid}?" + urlencode(shown({"tab": "response", "playbook": pid, **target}))}

    def look(label, **q):
        return {"label": label, "href": "/explorer?" + urlencode(shown(q))}

    steps = []
    if rule in ("auth_bruteforce", "auth_fail_then_success", "auth_slow", "auth_many_sources"):
        if rule == "auth_fail_then_success":
            steps.append({"text": "로그인에 성공한 계정의 비밀번호를 바꾸고 열린 세션을 끊습니다.", "manual": True})
        if ip and agent_id == "000":
            steps.append({"text": f"출발지 {ip}에서 오는 접속을 막습니다. 이 로그는 Manager가 직접 받은 것(Manager 자신이거나 에이전트가 없는 Syslog 장비)이라 차단 플레이북 대상이 아닙니다. 그 장비의 방화벽에서 직접 막습니다.", "manual": True})
        elif ip:
            steps.append({"text": f"출발지 {ip}에서 오는 접속을 {where}에서 일정 시간 차단합니다. 승인이 필요하고 시간이 지나면 자동으로 풀립니다.",
                          "playbook": pb("pb-block-ip", agent_id=agent_id or "", src_ip=ip)})
        steps.append({"text": "같은 출발지에서 로그인에 성공한 적이 있는지 확인합니다." if ip else "같은 계정으로 로그인에 성공한 적이 있는지 확인합니다.",
                      "link": look("이 출발지의 24시간 로그", ip=ip, range="24h") if ip else None})
    elif rule == "host_multi_signal":
        steps.append({"text": f"{where}에서 어떤 규칙들이 함께 울렸는지 순서대로 확인합니다.",
                      "link": look("이 자산의 24시간 경보", agent_name=host or "", kind="alert", range="24h")})
        steps.append({"text": "계정 추가, 파일 변경처럼 되돌려야 할 변화가 있었는지 확인합니다.", "manual": True})
    elif rule == "high_severity":
        steps.append({"text": "경보 원본과 앞뒤 로그를 읽고 실제 침해인지 판단합니다.",
                      "link": look("이 자산의 24시간 로그", agent_name=host or "", range="24h")})
    else:
        steps.append({"text": "관련 경보와 이벤트를 증거로 연결해 무슨 일이 있었는지 정리합니다.", "manual": True})
    steps.append({"text": "관련 이벤트를 모아 사건 기록에 남깁니다.", "playbook": pb("pb-enrich-notify")})
    steps.append({"text": "판단이 서면 분류와 사유를 적고 사건을 종료합니다.", "manual": True})
    return [s for s in steps if "playbook" not in s or s["playbook"]]


OBSERVED_EN = {
    "5710": "SSH login attempted with an unknown account",
    "5716": "SSH login failed",
    "5715": "SSH login succeeded",
    "550": "File integrity changed",
    "60122": "Windows logon failed",
    "19008": "Security check passed",
    "100200": "Connection blocked by the firewall",
    "86601": "Suricata signature alert",
    "23503": "Vulnerability alert",
    "23504": "Vulnerability alert",
    "60103": "Windows success audit recorded",
}


def observation(row, lang):
    if lang != 'en':
        return say({k:str(v) if v is not None else "" for k,v in dict(row).items() if k in ("rule_id","rule_groups","rule_desc","agent_name","src_ip","user","message")})
    key = str(_g(row, 'rule_id'))
    action = OBSERVED_EN.get(key) or _g(row, 'rule_desc') or 'rule ' + (key or '?')
    return ' · '.join(str(s) for s in (action, _g(row, 'agent_name'), _g(row, 'src_ip'), _g(row, 'user')) if s)
