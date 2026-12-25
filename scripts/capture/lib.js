// 점검 스크립트 공통: 로그인한 브라우저 세션(공개키 고정), 화면에서 문제를 찾는 함수.
const { chromium } = require('playwright-core');
const base = process.env.HNSOC_BASE || 'https://192.168.111.155:8443';

async function session({ width = 1366, height = 768, theme = 'light', lang = 'ko', user, pw } = {}) {
  const spki = process.env.HNSOC_SPKI || '';
  const loopback = /^https:\/\/(127\.0\.0\.1|localhost)(:|\/|$)/.test(base);
  const browser = await chromium.launch({ args: spki ? ['--ignore-certificate-errors-spki-list=' + spki] : [] });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: !spki && loopback, viewport: { width, height } });
  const page = await ctx.newPage();
  const log = { console: [], failed: [] };
  // 4xx 응답은 failed에 따로 잡히므로 콘솔의 'Failed to load resource'는 중복이다
  page.on('console', m => { if (m.type() === 'error' && !/^Failed to load resource/.test(m.text())) log.console.push(m.text().slice(0, 200)); });
  page.on('pageerror', e => log.console.push('pageerror: ' + e.message.slice(0, 200)));
  page.on('response', r => { if (r.status() >= 400) log.failed.push(r.status() + ' ' + r.request().method() + ' ' + r.url().replace(base, '')); });
  await page.goto(base + '/login');
  await page.fill('[name=username]', user || process.env.HNSOC_USER || 'soc-verify');
  await page.fill('[name=password]', pw || process.env.HNSOC_VERIFY_PW);
  await Promise.all([page.waitForNavigation(), page.click('form button')]);
  if (/\/login/.test(page.url())) throw new Error('로그인 실패');
  await ctx.addCookies([{ name: 'theme', value: theme, url: base }, { name: 'lang', value: lang, url: base }]);
  return { browser, ctx, page, log, base, take: () => { const c = log.console.splice(0), f = log.failed.splice(0); return { console: c, failed: f }; } };
}

// 화면 하나에서 기계적으로 찾을 수 있는 문제들. 브라우저 안에서 실행된다.
function inspect(lang) {
  // 본문은 틀 안쪽 칸(.hn-main)이 스크롤한다. 문서와 그 칸 가운데 더 많이 넘친 쪽을 가로 스크롤로 센다
  const scroller = document.querySelector('.hn-main'), de = document.documentElement;
  const out = { hscroll: Math.max(de.scrollWidth - de.clientWidth, scroller ? scroller.scrollWidth - scroller.clientWidth : 0), issues: [] };
  const vis = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
  const main = document.querySelector('main') || document.body;
  const text = main.innerText;
  const tpl = text.match(/\{\{[^{}\n]{0,60}\}\}|\{%[^%\n]{0,60}%\}/);   // 렌더링되지 않은 템플릿 조각(JSON의 }}는 아니다)
  if (tpl) out.issues.push('템플릿 조각이 그대로 보임: ' + tpl[0]);
  for (const bad of ['undefined', 'NaN', '[object Object]', '&#39;', '&amp;', '&lt;', 'Traceback', 'None']) {
    const re = new RegExp('(^|[^A-Za-z])' + bad.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^A-Za-z])');
    const line = text.split('\n').find(l => re.test(l));
    if (line) out.issues.push('의심 문자열 "' + bad + '": ' + line.trim().slice(0, 90));
  }
  // 줄이 0개인데 빈 상태 안내가 없는 표
  for (const t of main.querySelectorAll('table')) {
    if (!vis(t) || t.querySelectorAll('tbody tr').length) continue;
    const box = t.closest('section, .panel, div') || main;
    if (!box.querySelector('.empty') && !/없|아직|no |empty/i.test(box.innerText.replace(t.innerText, '')))
      out.issues.push('빈 표에 안내 없음: ' + [...t.querySelectorAll('th')].map(x => x.innerText).join('|').slice(0, 80));
  }
  // 화면 밖으로 잘리는 요소(가로)
  for (const e of main.querySelectorAll('.panel, table, form, .kpi, .cols2 > *')) {
    if (!vis(e)) continue; const r = e.getBoundingClientRect();
    let x = e.parentElement; while (x && x !== main && !/auto|scroll/.test(getComputedStyle(x).overflowX)) x = x.parentElement;   // 옆으로 넘기는 칸 안이면 잘린 것이 아니다
    if (r.right > innerWidth + 2 && (!x || x === main)) { out.issues.push('가로로 잘림: ' + e.tagName + '.' + e.className + ' right=' + Math.round(r.right)); break; }
  }
  // 표가 들어 있는 칸보다 넓어 오른쪽이 잘리는 경우(화면 폭 안이라 위 검사에 안 걸린다)
  for (const t of main.querySelectorAll('table')) {
    if (!vis(t)) continue; const p = t.parentElement, o = getComputedStyle(p).overflowX;
    if (o !== 'auto' && o !== 'scroll' && t.getBoundingClientRect().width > p.clientWidth + 2) { out.issues.push('표가 칸보다 넓음: table.' + t.className + ' ' + Math.round(t.getBoundingClientRect().width) + ' > ' + p.clientWidth); break; }
  }
  // 글자 단위로 끊겨 여러 줄에 선 낱말("+48"이 "+4"와 "8"로, 제목이 한 글자씩 세로로), 서로 겹친 글자
  // 넘치는 글자를 자르는 칸(말줄임, 스크롤)이 있으면 그 안에 보이는 부분만 센다
  const shown = (b, e) => { let { left, right, top, bottom } = b; for (let x = e; x && x !== document.body; x = x.parentElement) { const s = getComputedStyle(x), q = x.getBoundingClientRect(); if (s.overflowX !== 'visible') { left = Math.max(left, q.left); right = Math.min(right, q.right); } if (s.overflowY !== 'visible') { top = Math.max(top, q.top); bottom = Math.min(bottom, q.bottom); } } return { left, right, top, bottom, width: right - left, height: bottom - top }; };
  const broken = new Set(), box = [], tw = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let t; (t = tw.nextNode());) {
    const e = t.parentElement;
    if (!t.nodeValue.trim() || !e || e.closest('script, style, template, svg, option, textarea, .hn-sr, .hn-skip, [aria-hidden=true]') || !e.checkVisibility({ visibilityProperty: true, opacityProperty: true })) continue;
    let read = false; for (let x = e; x && !read; x = x.parentElement) { const q = x.getBoundingClientRect(); read = q.width <= 1 && q.height <= 1; } if (read) continue;   // 화면 낭독기만 읽는 글자
    const g = document.createRange();
    if (!e.closest('pre, code, .hash, .kv dd')) for (const m of t.nodeValue.matchAll(/(?:\+(?=\d))?[^\s\-–—\/·,.:;=_@()<>\[\]`→×\\+~]{2,20}/g)) {
      if (/\S*$/.exec(t.nodeValue.slice(0, m.index))[0].length + /^\S*/.exec(t.nodeValue.slice(m.index))[0].length > 24) continue;   // 경로처럼 빈칸 없이 긴 값은 끊어도 된다
      g.setStart(t, m.index); g.setEnd(t, m.index + m[0].length);
      const n = new Set([...g.getClientRects()].filter(b => b.width > 1).map(b => Math.round(b.top))).size;
      if (n > 1) broken.add(m[0] + ' ' + n + '줄 <' + e.tagName.toLowerCase() + '.' + String(e.className).split(' ')[0] + '>');
    }
    g.selectNodeContents(t);
    for (const c of g.getClientRects()) {   // 한 점이라도 보이면 보이는 글자다. 가운데 점만 보면 서로 겹친 한쪽을 '가려졌다'고 놓친다
      const b = shown(c, e), y = (b.top + b.bottom) / 2;
      if (b.width > 2 && b.height > 2 && [.02, .25, .5, .75, .98].some(k => { const h = document.elementFromPoint(b.left + b.width * k, y); return h && (h === e || e.contains(h)); })) box.push([b, e, t.nodeValue.trim().slice(0, 30)]);
    }
  }
  for (const x of [...broken].slice(0, 5)) out.issues.push('끊긴 낱말: ' + x);
  for (let i = 0; i < box.length; i++) for (let j = i + 1; j < box.length; j++) {
    const [a, ea, ta] = box[i], [b, eb, tb] = box[j]; if (ea === eb || ea.contains(eb) || eb.contains(ea)) continue;
    if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 3 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 5) { out.issues.push('겹친 글자: ' + ta + ' ↔ ' + tb); i = box.length; break; }
  }
  // 이름 없는 입력·버튼(접근성), 깨진 이미지
  // pattern 속성은 브라우저가 v 플래그로 해석한다. 틀리면 검증이 조용히 꺼진다
  for (const i of document.querySelectorAll('input[pattern]')) { try { new RegExp(i.pattern, 'v'); } catch (e) { out.issues.push('잘못된 pattern 속성: ' + (i.name || '') + ' ' + i.pattern); } }
  for (const b of document.querySelectorAll('button, a.btn')) if (vis(b) && !b.textContent.trim() && !b.getAttribute('aria-label') && !b.title) out.issues.push('이름 없는 버튼: ' + b.outerHTML.slice(0, 80));
  for (const i of main.querySelectorAll('input:not([type=hidden]):not([type=checkbox]):not([type=radio]), select, textarea'))
    if (vis(i) && !i.getAttribute('aria-label') && !i.placeholder && !i.title && !(i.id && document.querySelector('label[for="' + i.id + '"]')) && !i.closest('label')) out.issues.push('이름 없는 입력: ' + (i.name || i.outerHTML.slice(0, 60)));
  // 글자는 보이는데 정작 누를 칸이 눌려 사라졌거나 줄 전체로 늘어난 입력(일반 입력칸의 폭 규칙이 체크 상자에 걸린 경우)
  for (const i of document.querySelectorAll('input:not([type=hidden]), select, textarea, button')) {
    const r = i.getBoundingClientRect();
    if (i.parentElement && vis(i.parentElement) && getComputedStyle(i).display !== 'none' && (r.width < 8 || r.height < 8 || (/checkbox|radio/.test(i.type) && r.width > 32))) out.issues.push('크기가 잘못된 입력: ' + (i.name || i.outerHTML.slice(0, 60)) + ' ' + Math.round(r.width) + '×' + Math.round(r.height));
  }
  for (const i of document.images) if (i.complete && !i.naturalWidth) out.issues.push('깨진 이미지: ' + i.src);
  if (lang === 'en') {
    // 영어 화면에 남은 한글. 저장된 원문(사건 메모·AI 결과·로그·플레이북 이름 등)은 data-raw로 표시된 영역이라 제외한다.
    const RAW = '[data-raw], pre, code, textarea, form.prefs', ko = new Set(), han = /[가-힣]/;
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n; (n = w.nextNode());) {
      const e = n.parentElement;
      if (!han.test(n.nodeValue) || !e || e.closest(RAW) || e.closest('script, style, template') || !vis(e)) continue;
      ko.add(n.nodeValue.trim().slice(0, 70) + '  <' + e.tagName.toLowerCase() + (e.className ? '.' + String(e.className).split(' ')[0] : '') + '>');
    }
    for (const e of document.querySelectorAll('[placeholder], [title], [aria-label]')) for (const a of ['placeholder', 'title', 'aria-label']) {
      const v = e.getAttribute(a); if (v && han.test(v) && vis(e) && !e.closest(RAW)) ko.add(v.slice(0, 70) + '  @' + a);
    }
    out.korean = [...ko];
  }
  out.forms = [...document.querySelectorAll('form')].filter(vis).map(f => ({
    method: (f.getAttribute('method') || 'get').toLowerCase(), action: f.getAttribute('action') || location.pathname,
    fields: [...new Set([...f.elements].filter(x => x.name && x.name !== '_csrf').map(x => x.name + (x.type === 'hidden' ? '=' + x.value.slice(0, 20) : '')))],
    buttons: [...f.querySelectorAll('button, input[type=submit]')].map(b => (b.innerText || b.value || '').trim() + (b.name ? '[' + b.name + '=' + b.value + ']' : '')),
    confirm: f.dataset.confirm || '' }));
  out.jsTargets = { uid: document.querySelectorAll('[data-uid]').length, evidence: document.querySelectorAll('[data-evidence]').length,
    buttons: [...document.querySelectorAll('button')].filter(b => vis(b) && !b.closest('form') && !b.closest('#drawer')).map(b => b.innerText.trim() || b.id) };
  out.links = [...new Set([...document.querySelectorAll('a[href]')].map(a => a.getAttribute('href')).filter(h => h.startsWith('/') && !h.startsWith('//')))];
  out.headers = [...main.querySelectorAll('h1')].map(h => h.innerText.trim().slice(0, 60));
  return out;
}
module.exports = { session, inspect, base };
