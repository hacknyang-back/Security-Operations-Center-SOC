"""한국어가 원문(키)이고 영어는 사전(i18n_en.json)으로 번역한다. 사전에 없으면 한국어 그대로 보인다."""
import json
import re
from pathlib import Path

_path = Path(__file__).with_name("i18n_en.json")
try:
    EN = json.loads(_path.read_text(encoding="utf-8")) if _path.exists() else {}
except ValueError:  # 사전 파일이 깨져 있어도 화면은 한국어로 뜬다
    EN = {}


# 숫자·이름이 들어가는 생성 문장: 사전 키에 {}를 쓰면 그 자리가 무엇이든 맞는다. 값은 {0} {1}…로 순서를 바꿀 수 있다.
#   "경보 {}건을 사건에 연결했습니다": "Linked {0} alerts to the incident"
PATTERNS = [(re.compile("^" + re.escape(k).replace(r"\{\}", "(.+?)") + "$", re.S), v)
            for k, v in sorted(EN.items(), key=lambda kv: -len(kv[0])) if "{}" in k]  # 긴(구체적인) 틀부터 맞춰 본다


def to_en(s, depth=2):
    """사전에 그대로 있으면 그 값, 없으면 {} 틀에 맞춰 본다.
    번역 대상에는 로그·주소창에서 온 글자(사건 제목, ?m= 알림)가 섞이므로 길이와 재귀 깊이를 제한한다."""
    if not isinstance(s, str):
        return s
    if s in EN:
        return EN[s]
    if depth and len(s) <= 500:
        for rx, v in PATTERNS:
            m = rx.match(s)
            if m:
                return v.format(*[to_en(g, depth - 1) for g in m.groups()])
    return s


def translator(lang):
    return to_en if lang == "en" else (lambda s: s)


def js_keys():
    """app.js의 T('…') 문자열. 영어 화면에서는 base.html이 이 키들의 번역을 #i18n 블록으로 내려 준다."""
    src = (Path(__file__).resolve().parent.parent / "web" / "static" / "app.js").read_text(encoding="utf-8")
    return sorted(set(re.findall(r"\bT\('((?:[^'\\]|\\.)*)'\)", src)))


def js_dict(lang):
    return {k: EN[k] for k in js_keys() if k in EN} if lang == "en" else {}


def keys():
    """번역 대상 문자열: 템플릿의 _('…')와 코드에서 화면으로 나가는 이름들."""
    root = Path(__file__).resolve().parent.parent
    out = set()
    for p in (root / "web" / "templates").glob("*.html"):
        # Jinja 태그 안의 한글 문자열 리터럴 전부: _('…')와 m.label('…')처럼 매크로가 번역하는 것
        for tag in re.findall(r"\{[{%].*?[%}]\}", p.read_text(encoding="utf-8"), re.S):
            out.update(re.sub(r"\\(.)", r"\1", m) for m in re.findall(r"'((?:[^'\\]|\\.)*)'", tag))
    out.update(js_keys())
    rules = root / "deploy" / "wazuh" / "hacknyang_rules.xml"   # 자체 탐지 규칙의 설명은 경보 화면에 그대로 나온다
    out.update(re.findall(r"<description>(.*?)</description>", rules.read_text(encoding="utf-8")))
    from . import correlate, humanize, soar, webcore
    for group, items in webcore.NAV:
        out.add(group)
        out.update(name for _path, name, _perm in items)
    for _layout, _skin, name, note in webcore.LOOKS.values():
        out.update((name, note))
    for a in soar.ACTIONS.values():
        out.update(str(a[k]) for k in ("title", "effect", "reversible", "method", "verify_desc", "rollback_desc") if a.get(k))
    out.update(soar.FORBIDDEN)
    out.update(webcore.NAMES.values())
    for label, _names, zero in humanize.RISK_PARTS:
        out.update((label, zero))
    for r in correlate.RULES:
        out.update((r["name"], r["desc"]))
    return sorted(k for k in out if re.search("[가-힣]", k))


if __name__ == "__main__":
    print(json.dumps(keys(), ensure_ascii=False, indent=0))
