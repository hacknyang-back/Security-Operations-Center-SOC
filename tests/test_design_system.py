"""공통 디자인 체계(HADS, web/static/hn)는 패키지 원본 그대로여야 하고, 화면은 정해진 순서로 불러야 한다."""
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HN = ROOT / "web" / "static" / "hn"


def test_vendored_design_system_is_unmodified():
    """패키지가 함께 준 SHA256SUMS와 한 글자도 다르지 않다(examples/는 싣지 않았다). 고칠 것은 brand/sentinel.css와 app.css에서 고친다."""
    rows = [line.split(None, 1) for line in (HN / "SHA256SUMS").read_text().splitlines() if line.strip()]
    rows = [(h, name.strip().lstrip("*")) for h, name in rows if not name.strip().lstrip("*").startswith("examples/")]
    assert len(rows) >= 8, rows
    bad = [name for h, name in rows if hashlib.sha256((HN / name).read_bytes()).hexdigest() != h]
    assert not bad, bad
    # 글꼴과 라이선스 전문이 함께 있다(NOTICE에 적은 것)
    for f in ("PretendardVariable.woff2", "JetBrainsMono-Regular.woff2", "JetBrainsMono-SemiBold.woff2", "LICENSE.Pretendard.txt", "LICENSE.JetBrainsMono.txt"):
        assert (HN / "fonts" / f).stat().st_size > 1000, f
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Pretendard" in notice and "SIL Open Font License" in notice and "HackNyang Admin Design System" in notice


def test_pages_load_tokens_brand_components_then_product_css():
    order = ["hn-fonts.css", "hn-tokens.css", "brand/sentinel.css", "hn-components.css", "app.css"]
    for page in ("base.html", "login.html"):
        html = (ROOT / "web" / "templates" / page).read_text(encoding="utf-8")
        at = [html.index(x) for x in order]
        assert at == sorted(at), (page, at)
    # 제품 CSS는 색 값을 직접 쓰지 않는다: 색은 공통 토큰과 브랜드 파일에서만 온다
    css = re.sub(r"/\*.*?\*/", "", (ROOT / "web" / "static" / "app.css").read_text(encoding="utf-8"), flags=re.S)
    assert not re.findall(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", css)


def test_chart_axis_helpers():
    # soc.webcore는 불러올 때 설정(HNSOC_CONFIG)을 읽는다. 여기서 불러오면 뒤따르는 test_web이 개발용 var/ DB에 대고 돌게 되므로
    # 필터 함수만 소스에서 꺼내 확인한다
    src = (ROOT / "soc" / "webcore.py").read_text(encoding="utf-8")
    ns = {}
    exec(src[src.index("def _nice(n):"):src.index("templates.env.filters.update(nice=")], ns)   # 순수 함수 하나
    nice = ns["_nice"]
    comma = lambda n: f"{n:,}" if isinstance(n, (int, float)) else n
    assert [nice(n) for n in (0, 1, 9, 37, 100, 101, 1234, 9999)] == [2, 2, 10, 40, 100, 200, 2000, 10000]
    assert comma(1234567) == "1,234,567" and comma("-") == "-"


# ---- 선택형 디자인 Ember --------------------------------------------------------
def _tokens(text, selector):
    """선택자 블록에서 --이름:#색 을 읽는다."""
    out = {}
    for body in re.findall(re.escape(selector) + r"\s*\{(.*?)\}", re.sub(r"/\*.*?\*/", "", text, flags=re.S), re.S):
        out.update(re.findall(r"(--[\w-]+)\s*:\s*(#[0-9a-fA-F]{6})\b", body))
    return out


def _contrast(a, b):
    def lum(h):
        v = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b_ = (x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in v)
        return .2126 * r + .7152 * g + .0722 * b_
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + .05) / (lo + .05)


def test_ember_only_adds_and_keeps_text_readable():
    static = ROOT / "web" / "static"
    ember = (static / "brand" / "ember.css").read_text(encoding="utf-8")
    code = re.sub(r"/\*.*?\*/", "", ember, flags=re.S)
    # Classic에 영향을 주지 않는다: 모든 선택자가 [data-design="ember"] 안에 있다
    for sel in re.findall(r"([^{}]+)\{[^{}]*\}", code):
        flat = sel
        while re.search(r"\([^()]*\)", flat):                 # 괄호 안의 쉼표(:is(a,b))는 선택자를 나누지 않는다
            flat = re.sub(r"\([^()]*\)", "", flat)
        for one in flat.split(","):
            assert one.strip().startswith('[data-design="ember"]'), one
    # 상태·위험도·브랜드 색의 뜻은 디자인이 바꾸지 않는다
    assert not re.findall(r"--(?:hn-(?:ok|warn|err|info|perm|brand)|sev)[\w-]*\s*:", code)
    base, brand = ((static / p).read_text(encoding="utf-8") for p in ("hn/css/hn-tokens.css", "brand/sentinel.css"))
    for theme, sel in (("light", ':root, [data-theme="light"]'), ("dark", '[data-theme="dark"]')):
        t = {**_tokens(base, sel), **_tokens(brand, sel), **_tokens(ember, f'[data-design="ember"][data-theme="{theme}"]')}
        low = []
        for ground in ("page", "bar", "panel", "head", "surface", "hover", "select"):
            for text in ("text", "text-2", "text-3", "brand-text", "ok", "warn", "err", "info"):
                r = _contrast(t[f"--hn-{text}"], t[f"--hn-bg-{ground}"])
                # 상태 낱말은 패널·표 면(panel, surface)과 자기 색 바탕 위에 놓인다
                if r < 4.5 and not (text in ("ok", "warn", "err", "info", "brand-text") and ground not in ("panel", "surface")):
                    low.append((theme, text, ground, round(r, 2)))
        for fg, bg in (("--rail-text", "--rail"), ("--rail-on", "--rail-2"), ("--rail-pink", "--rail"), ("--rail-pink", "--rail-2")):
            if _contrast(t[fg], t[bg]) < 4.5:
                low.append((theme, fg, bg))
        assert not low, low


def test_ember_recolours_every_text_in_the_dark_rail():
    """레일은 라이트 테마에서도 어둡다. 자식 규칙이 제 색을 따로 정한 글자(제품 이름, 역할)가 남으면 어두운 바탕에 어두운 글자가 된다."""
    static = ROOT / "web" / "static"
    ember = re.sub(r"/\*.*?\*/", "", (static / "brand" / "ember.css").read_text(encoding="utf-8"), flags=re.S)
    light = [sel for body in re.findall(r"([^{}]+)\{[^{}]*color:var\(--rail-(?:text|on|pink)\)[^{}]*\}", ember) for sel in body.split(",")]
    for part in (".hn-wordmark span", ".hn-wordmark small", ".hn-wordmark b", ".who .role", ".who-id a", ".hn-nav summary", ".hn-nav-label"):
        assert any(s.strip().endswith(part) for s in light), part
