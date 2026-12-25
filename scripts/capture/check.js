// 화면 전수 점검.  scripts/capture/run.sh check.js crawl <출력 폴더> [--shots] [--only=1366-light-en,…]
//   crawl: 모든 메뉴·상세·탭을 1366/1920 × 라이트/다크 × 한국어/영어로 열어 오류·넘침·빈 상태·미번역·죽은 링크·반응 없는 버튼을 찾고,
//          폼과 버튼의 목록(inventory.json)을 만든다. 읽기만 한다(GET, 서랍 열기, 필터 제출).
const fs = require('fs');
const { session, inspect, base } = require('./lib');
const [mode, out, ...flags] = process.argv.slice(2);
const norm = p => p.replace(/\?.*$/, '').replace(/\/\d+(?=\/|$)/g, '/{id}').replace(/\/[0-9a-f]{16,}(?=\/|$)/g, '/{uid}');
// 브라우저 안에서 조회한다(Node 쪽 요청은 공개키 고정 플래그를 쓰지 못한다). 리다이렉트는 따라간 최종 상태.
const status = (page, path) => page.evaluate(u => fetch(u, { credentials: 'same-origin' }).then(r => r.status, () => 0), path);
const fname = p => (p.replace(/[^a-z0-9]+/gi, '_').replace(/^_|_$/g, '') || 'overview');

async function crawl() {
  fs.mkdirSync(out, { recursive: true });
  const findings = [], inventory = { forms: {}, buttons: {}, pages: [] }, linkSeen = new Map();
  const add = (sev, page, profile, what) => findings.push({ sev, page, profile, what });
  // 상세 화면의 대상은 실제 데이터에서 고른다
  const s0 = await session();
  await s0.page.goto(base + '/');
  const nav = await s0.page.evaluate(() => [...document.querySelectorAll('nav.side a[data-id][href]')].map(a => a.getAttribute('href')));
  const pick = async (path, sel) => { await s0.page.goto(base + path); return s0.page.evaluate(s => { const a = document.querySelector(s); return a && a.getAttribute('href'); }, sel); };
  // 대응 실행·AI 분석까지 있는 실제 사건을 먼저 고른다(없으면 가장 최근 사건)
  const inc = await pick('/runs', 'main table a[href^="/incidents/"]') || await pick('/incidents?status=all&test=1', 'main table a[href^="/incidents/"]');
  const run = await pick('/runs', 'main table a[href^="/runs/"]');
  const agent = await pick('/agents', 'main table a[href^="/agents/"]');
  await s0.browser.close();
  const pages = [...nav, '/account/password', '/alerts?status=all&range=7d', '/alerts?status=all&range=7d&view=list', '/explorer?q=sshd&range=7d', '/incidents?status=all&test=1'];
  if (agent) pages.push(agent);
  if (run) pages.push(run);
  if (inc) for (const t of ['overview', 'timeline', 'evidence', 'ai', 'response']) pages.push(inc.replace(/\?.*$/, '') + '?tab=' + t);
  inventory.pages = pages;

  const profiles = [];
  for (const width of [1366, 1920]) for (const theme of ['light', 'dark']) for (const lang of ['ko', 'en']) profiles.push({ width, theme, lang });
  const only = (flags.find(f => f.startsWith('--only=')) || '').slice(7).split(',').filter(Boolean);
  for (const pr of profiles) {
    const name = `${pr.width}-${pr.theme}-${pr.lang}`, first = pr === profiles[0];
    if (only.length && !only.includes(name)) continue;
    const s = await session({ ...pr, height: pr.width === 1920 ? 1080 : 768 });
    for (const p of pages) {
      const t0 = Date.now();
      const r = await s.page.goto(base + p, { waitUntil: 'load' }).catch(e => ({ status: () => 0, err: e.message }));
      const ms = Date.now() - t0;
      if (r.status() !== 200) { add('오류', p, name, 'HTTP ' + r.status()); continue; }
      await s.page.waitForTimeout(p === '/live' ? 3500 : 150);
      const d = await s.page.evaluate(inspect, pr.lang);
      const logs = s.take();
      logs.console.forEach(c => add('오류', p, name, '콘솔: ' + c));
      logs.failed.forEach(c => add('오류', p, name, '요청 실패: ' + c));
      if (d.hscroll > 0) add('화면', p, name, '가로 스크롤 ' + d.hscroll + 'px');
      d.issues.forEach(i => add(i.startsWith('이름 없는') ? '접근성' : '화면', p, name, i));
      if (pr.lang === 'en') (d.korean || []).forEach(k => add('미번역', p, name, k));
      if (ms > 2000) add('성능', p, name, '응답 ' + ms + ' ms');
      if (flags.includes('--shots') && pr.theme === 'light' && pr.lang === 'ko') await s.page.screenshot({ path: `${out}/${fname(p)}_${pr.width}.png` });
      if (!first) continue;
      // 아래는 기준 프로필에서 한 번만: 목록 수집, 링크·필터 확인, 눌러 보기
      for (const f of d.forms) { const k = f.method.toUpperCase() + ' ' + norm(f.action); (inventory.forms[k] = inventory.forms[k] || { pages: [], fields: f.fields, buttons: f.buttons, confirm: f.confirm }).pages.push(norm(p)); }
      if (d.jsTargets.buttons.length || d.jsTargets.uid || d.jsTargets.evidence) inventory.buttons[norm(p)] = d.jsTargets;
      for (const l of d.links) if (!linkSeen.has(l)) linkSeen.set(l, p);
      // GET 폼(필터)을 지금 값 그대로 제출
      const gets = await s.page.evaluate(() => [...document.querySelectorAll('main form')].filter(f => (f.getAttribute('method') || 'get').toLowerCase() === 'get')
        .map(f => (f.getAttribute('action') || location.pathname) + '?' + new URLSearchParams(new FormData(f))));
      for (const g of gets) { const st = await status(s.page, g); if (st !== 200) add('오류', p, name, `필터 제출 ${g.slice(0, 80)} → HTTP ${st}`); }
      // JS로 동작하는 것 눌러 보기: 행(서랍), 근거 버튼, 폼 밖의 버튼
      const tryClick = async (sel, label, expectDrawer) => {
        const el = await s.page.$(sel); if (!el || !(await el.isVisible())) return;
        const snap = () => s.page.evaluate(() => ({ url: location.href, drawer: !document.querySelector('#drawer').hidden, len: document.body.innerText.length, txt: document.body.innerText.slice(0, 4000) }));
        const a = await snap(); let reqs = 0; const on = () => reqs++; s.page.on('request', on);
        await el.click({ position: { x: 8, y: 8 } }).catch(e => add('오류', p, name, `${label} 클릭 불가: ${e.message.slice(0, 80)}`));
        await s.page.waitForTimeout(900); s.page.off('request', on);
        const b = await snap();
        const changed = a.url !== b.url || a.drawer !== b.drawer || a.len !== b.len || a.txt !== b.txt || reqs > 0;
        if (!changed) add('반응 없음', p, name, label);
        else if (expectDrawer && !b.drawer) add('반응 없음', p, name, label + ' — 서랍이 열리지 않음');
        const lg = s.take(); lg.console.forEach(c => add('오류', p, name, `${label} 뒤 콘솔: ${c}`)); lg.failed.forEach(c => add('오류', p, name, `${label} 뒤 요청 실패: ${c}`));
        if (b.drawer) {
          const dr = await s.page.evaluate(() => { const d = document.querySelector('#drawer-body'); return { text: d.innerText.slice(0, 300), raw: !!d.querySelector('details.raw'), over: d.scrollWidth - d.clientWidth }; });
          if (!dr.text.trim()) add('화면', p, name, label + ' — 서랍이 비어 있음');
          await s.page.keyboard.press('Escape'); await s.page.waitForTimeout(100);
          if (await s.page.evaluate(() => !document.querySelector('#drawer').hidden)) add('반응 없음', p, name, 'Esc로 서랍이 닫히지 않음');
        }
        if (a.url !== b.url) await s.page.goto(base + p);
      };
      await tryClick('main tr[data-uid] td', '목록 행 클릭(상세 서랍)', true);
      await tryClick('main [data-evidence]', '증거·근거 클릭(상세 서랍)', true);
      const nb = d.jsTargets.buttons.length;
      for (let i = 0; i < Math.min(nb, 6); i++) await tryClick(`button:not(form button):not(#drawer button) >> nth=${i}`, '버튼 "' + d.jsTargets.buttons[i] + '"');
      const sums = await s.page.$$('main details > summary');
      for (const sm of sums.slice(0, 4)) { const was = await sm.evaluate(e => e.parentElement.open); await sm.click().catch(() => {}); const now = await sm.evaluate(e => e.parentElement.open); if (was === now) add('반응 없음', p, name, '펼침 "' + (await sm.innerText()).slice(0, 30) + '"'); }
    }
    if (first) {
      for (const [l, from] of linkSeen) {
        if (/^\/(logout|static)/.test(l)) continue;
        const st = await status(s.page, l);
        if (st !== 200) add('오류', from, name, `링크 ${l.slice(0, 90)} → HTTP ${st}`);
      }
      inventory.links = linkSeen.size;
    }
    await s.browser.close();
    console.log('profile', name, 'done; findings so far', findings.length);
  }
  fs.writeFileSync(`${out}/inventory.json`, JSON.stringify(inventory, null, 1));
  fs.writeFileSync(`${out}/crawl-findings.json`, JSON.stringify(findings, null, 1));
  // 같은 지적이 여러 프로필에서 나오면 한 줄로 묶는다
  const g = new Map();
  for (const f of findings) { const k = f.sev + '\t' + norm(f.page) + '\t' + f.what; (g.get(k) || g.set(k, []).get(k)).push(f.profile); }
  const lines = [...g].map(([k, v]) => k + '\t[' + (v.length === 8 ? '전 프로필' : [...new Set(v)].join(',')) + ']').sort();
  fs.writeFileSync(`${out}/crawl-findings.tsv`, lines.join('\n') + '\n');
  const by = {}; for (const l of lines) by[l.split('\t')[0]] = (by[l.split('\t')[0]] || 0) + 1;
  console.log(`pages ${pages.length} × profiles ${profiles.length}, links ${linkSeen.size}, forms ${Object.keys(inventory.forms).length}`);
  console.log('지적(묶음 기준):', JSON.stringify(by), '합계', lines.length);
}
// 오류 객체를 통째로 찍으면 요청 헤더(세션 쿠키)가 함께 나온다 → 첫 줄만
({ crawl })[mode]().catch(e => { console.error('실패:', String(e && e.message).split('\n')[0].slice(0, 300)); process.exit(1); });
