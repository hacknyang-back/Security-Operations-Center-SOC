"""공통 디자인 체계(HSF, web/static/hn)는 릴리스 원본 그대로여야 하고, 화면은 정해진 순서로 불러야 한다."""
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HN = ROOT / "web" / "static" / "hn"


def test_vendored_design_system_is_unmodified():
    """HSF 릴리스의 파일과 한 글자도 다르지 않다. 해시는 HSF의 tools/vendor.py가 적은 잠금 파일에 있다. 고칠 것은 brand/와 app.css에서 고친다."""
    lock = json.loads((HN / "hn-foundation.lock.json").read_text())
    assert (lock["package"], lock["version"]) == ("hacknyang-shared-foundation", "1.3.0")
    # 잠금 파일을 파일과 함께 고쳐도 잡히게, 화면이 쓰는 것은 릴리스 묶음의 해시를 여기에도 적어 둔다
    release = {"dist/hn-foundation.css": "895527c1ac0ded73", "dist/skins/arena.css": "b2c1b46d177e9619", "dist/skins/dense.css": "9b6ac9aa998a7d8d"}
    assert all(lock["files"][f].startswith(h) for f, h in release.items())
    here = {str(p.relative_to(HN)) for p in HN.rglob("*") if p.is_file()} - {"hn-foundation.lock.json"}
    assert here == set(lock["files"])                                   # 섞여 들어온 파일도, 빠진 파일도 없다
    assert not [f for f, h in lock["files"].items() if hashlib.sha256((HN / f).read_bytes()).hexdigest() != h]
    # 글꼴과 라이선스 전문이 함께 있다(NOTICE에 적은 것)
    for f in ("PretendardVariable.woff2", "JetBrainsMono-Regular.woff2", "JetBrainsMono-SemiBold.woff2", "LICENSE.Pretendard.txt", "LICENSE.JetBrainsMono.txt"):
        assert (HN / "fonts" / f).stat().st_size > 1000, f
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Pretendard" in notice and "SIL Open Font License" in notice and "HackNyang Shared Foundation" in notice


def test_pages_load_foundation_skin_brand_then_product_css():
    html = (ROOT / "web" / "templates" / "_styles.html").read_text(encoding="utf-8")
    order = ["hn-fonts.css", "hn-foundation.css", "dist/skins/{{ look.skin }}.css", "brand/sentinel.css", "static/app.css", "brand/look-ember.css", "brand/look-{{ look.skin }}.css"]
    at = [html.index(x) for x in order]
    assert at == sorted(at), at
    for page in ("base.html", "login.html"):
        assert '{% include "_styles.html" %}' in (ROOT / "web" / "templates" / page).read_text(encoding="utf-8"), page
    # 제품 CSS는 색 값을 직접 쓰지 않는다: 색은 공통 토큰과 브랜드 파일에서만 온다
    for f in ("app.css", "brand/look-ember.css", "brand/look-arena.css", "brand/look-dense.css"):
        css = _plain((ROOT / "web" / "static" / f).read_text(encoding="utf-8"))
        assert not re.findall(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|oklch\(", css), f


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


# ---- 디자인 네 개(HSF 1.3.0) ----------------------------------------------------
STATIC = ROOT / "web" / "static"
MODES = {"classic": ("classic", None), "ember": ("ember", None), "arena": ("ember", "arena"), "dense": ("classic", "dense")}


def _plain(css):
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def _tokens(text, selector):
    """선택자가 정확히 같은 블록에서 --이름:#색 을 읽는다."""
    out = {}
    for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", _plain(text)):
        if " ".join(sel.split()) == selector:
            out.update(re.findall(r"(--[\w-]+)\s*:\s*(#[0-9a-fA-F]{6})\b", body))
    return out


def _mode(name, theme):
    """그 디자인·밝기에서 쓰이는 색 토큰: 불러오는 순서대로 덮어쓴다."""
    layout, skin = MODES[name]
    base, brand = ((STATIC / p).read_text(encoding="utf-8") for p in ("hn/dist/hn-foundation.css", "brand/sentinel.css"))
    root = ':root, [data-theme="light"]'
    t = {**_tokens(base, root), **_tokens(base, ":root")}
    if theme == "dark":
        t.update(_tokens(base, '[data-theme="dark"]'))
    t.update(_tokens(base, f'[data-design="{layout}"]'))
    t.update(_tokens(base, f'[data-design="{layout}"][data-theme="{theme}"]'))
    if skin:
        t.update(_tokens((STATIC / "hn" / "dist" / "skins" / f"{skin}.css").read_text(encoding="utf-8"), f':root[data-skin="{skin}"][data-theme="{theme}"]'))
    t.update(_tokens(brand, root))
    if theme == "dark":
        t.update(_tokens(brand, '[data-theme="dark"]'))
    t.update(_tokens(brand, f'[data-skin="{skin}"][data-theme="{theme}"]'))
    return t


def _contrast(a, b):
    def lum(h):
        v = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b_ = (x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in v)
        return .2126 * r + .7152 * g + .0722 * b_
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + .05) / (lo + .05)


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("name", list(MODES))
def test_text_is_readable_in_every_look(name, theme):
    """글자 대비 4.5:1(WCAG AA). 상태·위험도 낱말은 자기 색 바탕 위에서도 읽혀야 한다."""
    t = _mode(name, theme)
    low = []
    for ground in ("page", "bar", "panel", "head", "surface", "hover", "select"):
        for text in ("text", "text-2", "text-3"):
            low.append((text, ground, _contrast(t[f"--hn-{text}"], t[f"--hn-bg-{ground}"])))
    low.append(("brand-text", "page", _contrast(t["--hn-brand-text"], t["--hn-bg-page"])))      # 패널 밖의 링크
    assert _contrast(t["--hn-brand"], t["--hn-bg-page"]) >= 3, "포커스 링"
    for ground in ("--hn-bg-panel", "--hn-bg-surface"):
        for text in ("brand-text", "ok", "warn", "err", "info"):
            low.append((text, ground, _contrast(t[f"--hn-{text}"], t[ground])))
    for text in ("ok", "warn", "err", "info"):
        low.append((text, "soft", _contrast(t[f"--hn-{text}"], t[f"--hn-{text}-soft"])))
    for soft in ("--hn-info-soft", "--hn-warn-soft", "--sev-high-soft", "--hn-err-soft", "--hn-brand-soft"):      # 위험도 라벨과 인용 표시: 본문색 글자
        low.append(("text", soft, _contrast(t["--hn-text"], t[soft])))
    low.append(("on-ink", "ink", _contrast(t["--hn-on-ink"], t["--hn-ink"])))
    bad = [(a, b, round(r, 2)) for a, b, r in low if r < 4.5]
    assert not bad, bad


@pytest.mark.parametrize("layout,skin", [("ember", None), (None, "arena"), (None, "dense")])
def test_a_look_changes_only_itself(layout, skin):
    """디자인 하나를 고친 것이 다른 디자인에 번지지 않는다: 모든 규칙이 자기 속성 안에 있다. 상태·위험도·브랜드 색의 뜻도 바꾸지 않는다."""
    css = _plain((STATIC / "brand" / f"look-{layout or skin}.css").read_text(encoding="utf-8"))
    scope = f'[data-design="{layout}"]' if layout else f':root[data-skin="{skin}"]'
    depth, start, tops = 0, 0, []
    for i, c in enumerate(css):
        if c == "{":
            if depth == 0:
                tops.append(css[start:i].strip())
            depth += 1
        elif c == "}":
            depth -= 1
            assert depth >= 0
            if depth == 0:
                start = i + 1
    assert depth == 0 and tops
    inner = [m.strip() for m in re.findall(r"@media[^{]*\{\s*([^{}]+)\{", css)]
    for sel in [x for x in tops if not x.startswith("@media")] + inner:
        flat = sel
        while re.search(r"\([^()]*\)", flat):                 # 괄호 안의 쉼표(:is(a,b))는 선택자를 나누지 않는다
            flat = re.sub(r"\([^()]*\)", "", flat)
        for one in flat.split(","):
            assert one.strip().startswith(scope), one
    assert not re.findall(r"--(?:hn-(?:ok|warn|err|info|perm|brand)|sev)[\w-]*\s*:", css)


def test_frame_script_and_markup_agree():
    """틀의 움직임(app.js)이 찾는 것이 화면에 있고, 스크립트가 없어도 메뉴와 화면 모드를 쓸 수 있다."""
    html = (ROOT / "web" / "templates" / "base.html").read_text(encoding="utf-8")
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    css = _plain((STATIC / "app.css").read_text(encoding="utf-8"))
    for part in ("data-hn-shell", "hn-menu-btn", "hn-nav-label", "hn-rail", "hn-nsec-l", "hn-pills", "data-nav-close", 'class="look"', "data-g="):
        assert part in html, part
    assert "'hnsoc-nav' + sec.dataset.g" in js                 # 예전 판이 브라우저에 기억해 둔 묶음 상태를 그대로 읽는다
    assert "(scripting:none)" in css
    icons = (STATIC / "icons.svg").read_text(encoding="utf-8")
    for name in set(re.findall(r"ic\('([a-z]+)'", html)) | set(re.findall(r"'[^']*': '([a-z]+)'", html)):
        assert f'id="{name}"' in icons, name


def test_a_closed_group_can_always_be_opened():
    """접힌 묶음을 감추는 규칙은 여닫는 버튼이 보이는 자리에만 걸린다. 버튼이 없는 아이콘 레일(Ember·아레나)과 폭을 접은 메뉴에서 감추면 그 묶음에 갈 길이 없다."""
    css = _plain((STATIC / "app.css").read_text(encoding="utf-8"))
    hits = 0
    for media, body in re.findall(r"@media([^{]*)\{((?:[^{}]*\{[^{}]*\})*[^{}]*)\}", css):
        for sel, rule in re.findall(r"([^{}]+)\{([^{}]*)\}", body):
            if "aria-expanded=false]~.hn-nsec-l" in sel and "display:none" in rule:
                hits += 1
                assert "scripting:enabled" in media or ".js" in sel                       # 스크립트가 없으면 전부 펼쳐 둔다
                assert "max-width:860px" in media or ("min-width:861px" in media and ":not([data-design=ember])" in sel and ".hn-shell:not(.folded)" in sel), sel
    assert hits == css.count("aria-expanded=false]~.hn-nsec-l") >= 2                          # 조건 없는 규칙이 따로 있지 않다


def test_every_static_file_is_in_the_repository():
    """.gitignore의 dist/ 한 줄 때문에 디자인 파일이 커밋에서 빠졌고, 만든 사람의 폴더에서만 시험이 통과했다."""
    if not (ROOT / ".git").exists() or not shutil.which("git"):
        pytest.skip("git 저장소가 아니다")
    r = subprocess.run(["git", "ls-files", "--others", "--ignored", "--exclude-standard", "web", "soc", "deploy", "scripts"], cwd=ROOT, capture_output=True, text=True)
    if r.returncode:
        pytest.skip("git을 쓸 수 없다")
    assert not [f for f in r.stdout.split("\n") if f and "__pycache__" not in f and "node_modules" not in f]


def test_narrow_tables_do_not_stand_words_on_end():
    """390px에서 표의 제목이 한 글자씩 세로로 서고 점수 "+48"이 "+4"와 "8"로 갈라졌다. 실제 브라우저의 확인은 scripts/capture의 '끊긴 낱말'이 한다."""
    css = _plain((STATIC / "app.css").read_text(encoding="utf-8"))
    assert re.search(r"\.grid td:is\(\.keep,\s*\.r\),\s*\.parts td\s*\{overflow-wrap:\s*normal", css)
    narrow = css[css.index(".gsearch{order:9"):css.index("(scripting:none)")]
    assert ".hn-main .grid{display:block;overflow-x:auto}" in narrow       # 옆으로 넘길 수 있어야 낱말을 지킬 수 있다
    assert ".hn-main .grid td{overflow-wrap:break-word" in narrow
    assert ".hn-frame>.hn-statusbar>*{flex:none}" in narrow
    assert ".facts dd{white-space:normal}" in narrow                        # 실행 화면의 시각 셋이 한 줄로 서서 화면을 옆으로 밀었다
