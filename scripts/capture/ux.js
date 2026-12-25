// 조작감·디자인 점검.  scripts/capture/run.sh ux.js <출력 폴더> [keys] [design]   (인자를 빼면 둘 다)
//   keys:   키보드 초점, 늦게 온 응답, 실시간 화면의 조건 변경, 끝난 세션, 좁은 화면 메뉴
//   design: 디자인 네 개로 모든 메뉴를 라이트/다크 × 한국어/영어 × 1366/390 폭으로 열어 넘침·미번역·대비를 본다
// 읽기만 한다(GET, 서랍 열기, 필터). 저장된 데이터를 바꾸지 않는다.
const fs = require('fs');
const { session, inspect, base } = require('./lib');
const [out, ...modes] = process.argv.slice(2);
let pass = 0; const fails = [];
const ok = (name, cond, info = '') => { if (cond) { pass++; console.log('✓ ' + name); } else { fails.push(name); console.log('✗ ' + name + (info ? ' — ' + info : '')); } };
const active = p => p.evaluate(() => { const a = document.activeElement; return a.className && a.className.baseVal === undefined ? a.tagName + '.' + a.className : a.tagName; });

async function keys() {
  const s = await session(), p = s.page;
  await p.goto(base + '/explorer?range=7d');
  const row = p.locator('main tr[data-uid]').first(), uid = await row.getAttribute('data-uid');
  // 1. 서랍: 열면 초점이 안으로, 닫으면 연 행으로
  await row.focus(); await p.keyboard.press('Enter');
  await p.waitForSelector('#drawer:not([hidden]) h2');
  ok('서랍을 열면 초점이 닫기 버튼으로 간다', /close/.test(await active(p)), await active(p));
  ok('서랍에 dialog 역할과 이름이 있다', await p.evaluate(() => { const d = document.querySelector('#drawer'); return d.getAttribute('role') === 'dialog' && !!d.getAttribute('aria-label'); }));
  await p.keyboard.press('Escape');
  ok('Esc로 닫으면 초점이 연 행으로 돌아온다', await p.evaluate(u => document.querySelector('#drawer').hidden && document.activeElement.dataset.uid === u, uid));
  await p.route('**/api/events/**', async r => { await new Promise(f => setTimeout(f, 500)); await r.continue(); });
  await p.locator('main tr[data-uid] td').nth(1).click(); await p.keyboard.press('Escape'); await p.waitForTimeout(1100);   // 답이 오기 전에 취소. 현재 행은 남는다
  ok('답이 오기 전에 Esc를 누르면 서랍이 뒤늦게 열리지 않는다', await p.evaluate(() => document.querySelector('#drawer').hidden));
  await p.unroute('**/api/events/**'); await p.keyboard.press('Escape');
  await row.focus(); await p.keyboard.press('Enter'); await p.waitForSelector('#drawer:not([hidden]) h2');
  await p.locator('[data-keys]').first().focus(); await p.keyboard.press('Enter'); await p.waitForTimeout(100); await p.keyboard.press('Escape');
  ok('서랍이 열린 채 도움말로 바꿔도 닫으면 도움말 버튼으로 돌아온다', await p.evaluate(() => document.activeElement.matches('[data-keys]')));
  await p.locator('[data-keys]').first().focus(); await p.keyboard.press('Enter'); await p.waitForSelector('#drawer:not([hidden])'); await p.keyboard.press('Escape');
  ok('도움말을 닫으면 초점이 행이 아니라 연 버튼으로 돌아온다', await p.evaluate(() => document.activeElement.matches('[data-keys]')));
  // 1-1. 사건 타임라인의 근거 번호(E…)로 열고 서랍 안의 버튼으로 내용을 바꿔도, 닫으면 그 번호로 돌아온다
  await p.goto(base + '/incidents'); await p.goto(base + await p.locator('main a[href^="/incidents/"]').first().getAttribute('href') + '?tab=timeline');
  const cite = p.locator('main [data-evidence]').first();
  await cite.focus(); const eid = await cite.getAttribute('data-evidence'); await p.keyboard.press('Enter'); await p.waitForSelector('#drawer:not([hidden]) [data-original]');
  await p.locator('#drawer [data-original]').focus(); await p.keyboard.press('Enter'); await p.waitForSelector('#drawer [data-original]', { state: 'detached' }); await p.keyboard.press('Escape');
  ok('서랍 안에서 원본으로 바꾼 뒤 닫아도 연 근거 번호로 돌아온다', await p.evaluate(e => document.activeElement.dataset.evidence === e, eid));
  await p.goto(base + '/explorer?range=7d');
  // 2. 먼저 연 행의 답이 늦게 와도 나중에 연 행을 덮지 않는다
  const uids = await p.locator('main tr[data-uid]').evaluateAll(rs => rs.slice(0, 2).map(r => r.dataset.uid));
  await p.route('**/api/events/' + encodeURIComponent(uids[0]) + '*', async r => { await new Promise(f => setTimeout(f, 900)); await r.continue(); });
  await p.evaluate(us => { for (const u of us) document.querySelector(`main tr[data-uid="${CSS.escape(u)}"] td`).click(); }, uids);
  await p.waitForTimeout(1500);
  ok('늦게 온 응답이 다른 행의 상세를 덮지 않는다', (await p.locator('#drawer').innerText()).includes(uids[1].replace(/^[ae]:/, '')) && !(await p.locator('#drawer').innerText()).includes('"id": "' + uids[0].replace(/^[ae]:/, '')));
  await p.evaluate(us => document.querySelector(`main tr[data-uid="${CSS.escape(us[0])}"] td`).click(), uids);
  await p.keyboard.press('Escape'); await p.waitForTimeout(1200);
  ok('여는 중에 닫으면 늦은 응답이 서랍을 다시 열지 않는다', await p.evaluate(() => document.querySelector('#drawer').hidden));
  await p.unroute('**/api/events/' + encodeURIComponent(uids[0]) + '*');
  // 3. 막대 그래프는 Tab 한 번, 안에서는 화살표
  await p.goto(base + '/');
  const bars = await p.evaluate(() => { const a = [...document.querySelectorAll('svg.hist a')]; return [a.length, a.filter(x => x.getAttribute('tabindex') === '0').length, document.querySelectorAll('svg.hist').length]; });
  ok(`막대 ${bars[0]}개가 그래프마다 Tab 한 번만 차지한다`, bars[0] > bars[2] && bars[1] === bars[2], bars.join());
  await p.evaluate(() => document.querySelector('svg.hist a[tabindex="0"]').focus()); await p.keyboard.press('ArrowLeft');
  ok('막대 안에서 ← 키로 옮긴다', await p.evaluate(() => { const a = [...document.querySelector('svg.hist').querySelectorAll('a')]; return a.indexOf(document.activeElement) === a.length - 2; }));
  // 4. 표 정렬: Enter와 Space
  await p.goto(base + '/agents');
  const th = p.locator('table.sortable thead th').first();
  if (await th.count()) { await th.focus(); await p.keyboard.press('Space'); ok('Space로 표를 정렬한다', /ending/.test(await th.getAttribute('aria-sort') || '')); }
  // 5. 실시간: 기다리는 동안 조건을 바꾸면 옛 조건의 행이 섞이지 않고, 건너뛴 건수를 적는다
  let n = 0;
  await p.route('**/api/live?*', async r => {
    const kind = new URL(r.request().url()).searchParams.get('kind') || 'any', first = n++ === 0;
    if (first) await new Promise(f => setTimeout(f, 1200));
    const mk = i => ({ uid: 'a:x' + kind + i, ts: Date.now(), kind: 'alert', rule_id: '1', rule_level: 3, rule_desc: 'UXROW-' + kind, agent_name: 'n', message: 'UXROW-' + kind, sev: 'low', say: 'UXROW-' + kind });
    await r.fulfill({ json: { last: 5, skipped: kind === 'alert' && n === 2 ? 1234 : 0, lag_bytes: 0, lag_s: 0, rows: [mk(1)] } });
  });
  await p.goto(base + '/live'); await p.waitForTimeout(300);
  await p.selectOption('#live-form [name=kind]', 'alert'); await p.waitForTimeout(1800);
  const live = await p.locator('#live tbody').innerText();
  ok('실시간: 바꾸기 전 조건의 행이 섞이지 않는다', live.includes('UXROW-alert') && !live.includes('UXROW-any'), live.slice(0, 120));
  ok('실시간: 건너뛴 건수를 표에 적는다', live.includes('1,234'), live.slice(0, 120));
  await p.unroute('**/api/live?*');
  // 6. 세션이 끝나면 오류 글자 대신 로그인으로
  await p.goto(base + '/explorer?range=7d'); await s.ctx.clearCookies();
  await p.locator('main tr[data-uid]').first().focus(); await p.keyboard.press('Enter'); await p.waitForURL(/\/login/, { timeout: 5000 }).catch(() => {});
  ok('세션이 끝난 뒤 행을 열면 로그인 화면으로 간다', /\/login/.test(p.url()), p.url());
  await s.browser.close();
  // 7. 좁은 화면: 메뉴가 접혀 있고 버튼으로 연다
  const m = await session({ width: 390, height: 780 }); await m.page.goto(base + '/alerts');
  const navShown = () => m.page.evaluate(() => getComputedStyle(document.querySelector('.hn-side')).visibility === 'visible');
  ok('390 폭: 메뉴가 접힌 채로 시작한다', !(await navShown()));
  const top = await m.page.evaluate(() => Math.round(document.querySelector('main h1').getBoundingClientRect().top));
  ok(`390 폭: 제목이 첫 화면 안에 있다(${top}px)`, top < 780);
  await m.page.click('.hn-menu-btn'); await m.page.waitForTimeout(400); ok('390 폭: 메뉴 버튼으로 연다', await navShown());
  await m.page.keyboard.press('Escape'); await m.page.waitForTimeout(400); ok('390 폭: Esc로 닫는다', !(await navShown()));
  await m.page.click('.hn-menu-btn'); await m.page.waitForTimeout(400);
  await m.page.screenshot({ path: out + '/narrow-menu.png' });
  await m.browser.close();
}

// 화면에 보이는 글자의 실제 대비를 잰다(배경은 불투명한 조상까지 올라가 합친다)
function contrast() {
  const c = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
  const rgba = v => { c.clearRect(0, 0, 1, 1); c.fillStyle = v; c.fillRect(0, 0, 1, 1); const d = c.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; };
  const over = (f, b) => [0, 1, 2].map(i => f[i] * f[3] + b[i] * (1 - f[3])).concat(1);
  const lum = v => { const [r, g, b] = v.slice(0, 3).map(x => { x /= 255; return x <= .03928 ? x / 12.92 : ((x + .055) / 1.055) ** 2.4; }); return .2126 * r + .7152 * g + .0722 * b; };
  const low = new Map(), w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = w.nextNode());) {
    const e = n.parentElement; if (!n.nodeValue.trim() || !e || e.closest('script,style,template,svg,[hidden],:disabled,.hn-skip,.hn-sr,.soon,[aria-hidden=true]')) continue;
    const r = e.getBoundingClientRect(), st = getComputedStyle(e); if (!r.width || !r.height || st.visibility === 'hidden') continue;
    let read = false; for (let x = e; x && !read; x = x.parentElement) { const q = x.getBoundingClientRect(); read = q.width <= 1 && q.height <= 1; } if (read) continue;   // 화면 낭독기만 읽는 1px 글자(레일로 접힌 제품 이름)
    const stack = []; let op = 1, image = false;
    for (let x = e; x; x = x.parentElement) { const cs = getComputedStyle(x); op *= +cs.opacity; if (cs.backgroundImage !== 'none') image = true; const b = rgba(cs.backgroundColor); if (b[3]) { stack.push(b); if (b[3] === 1) break; } }
    if (op < .5 || image) continue;
    const bg = stack.reverse().reduce((a, b) => over(b, a), [255, 255, 255, 1]), fg = over([...rgba(st.color).slice(0, 3), rgba(st.color)[3] * op], bg);
    const [hi, lo] = [lum(fg), lum(bg)].sort((a, b) => b - a), ratio = (hi + .05) / (lo + .05);
    const big = parseFloat(st.fontSize) >= 24 || (parseFloat(st.fontSize) >= 18.66 && +st.fontWeight >= 700);
    if (ratio < (big ? 3 : 4.5)) low.set(e.tagName + '.' + String(e.className).split(' ').slice(0, 2).join('.'), ratio.toFixed(2) + ' ' + n.nodeValue.trim().slice(0, 30));
  }
  return [...low];
}

const LOOKS = ['classic', 'ember', 'arena', 'dense'];
async function design() {
  const pages0 = ['/account/password', '/alerts?status=all&range=7d&view=list', '/explorer?range=7d'];
  const profiles = []; for (const look of LOOKS) for (const width of [1366, 390]) for (const theme of ['light', 'dark']) profiles.push({ look, width, theme, lang: theme === 'light' ? 'ko' : 'en' });
  // 디자인 하나씩, 그 안의 네 가지(폭 × 밝기)는 함께 돈다
  for (const look of LOOKS) await Promise.all(profiles.filter(x => x.look === look).map(async pr => {
    const name = `${look}-${pr.width}-${pr.theme}-${pr.lang}`, s = await session({ ...pr, height: 768 }), p = s.page;
    await s.ctx.addCookies([{ name: 'design', value: look, url: base }]);
    await p.goto(base + '/');
    const nav = await p.evaluate(() => [...document.querySelectorAll('nav.side a[data-id][href]')].map(a => a.getAttribute('href')));
    const inc = await p.goto(base + '/incidents?status=all&test=1').then(() => p.evaluate(() => { const a = document.querySelector('main table a[href^="/incidents/"]'); return a && a.getAttribute('href'); }));
    s.take(); const bad = [], low = new Map();
    for (const u of [...nav, ...pages0, ...(inc ? [inc] : [])]) {
      await p.goto(base + u, { waitUntil: 'load' });
      if (u === '/live') await p.waitForFunction(() => document.querySelector('#live-stat').textContent, null, { timeout: 8000 });   // 첫 조회가 끝난 뒤에 본다
      const r = await p.evaluate(inspect, pr.lang), t = s.take();
      if (r.hscroll > 1) bad.push(u + ' 가로 넘침 ' + r.hscroll);
      for (const i of r.issues) bad.push(u + ' ' + i);
      for (const k of (r.korean || []).filter(x => !/data-raw/.test(x))) bad.push(u + ' 미번역 ' + k);
      for (const x of [...t.console, ...t.failed]) bad.push(u + ' ' + x);
      for (const [k, v] of await p.evaluate(contrast)) low.set(k, v + ' ' + u);
    }
    fs.writeFileSync(`${out}/${name}.json`, JSON.stringify({ bad, low: [...low] }, null, 1));
    ok(`${name}: ${nav.length + pages0.length + (inc ? 1 : 0)}개 화면에 넘침·오류·미번역 없음`, !bad.length, [...new Set(bad)].slice(0, 6).join(' | '));
    ok(`${name}: 글자 대비 4.5:1(큰 글자 3:1) 이상`, !low.size, [...low].slice(0, 8).map(x => x.join(' ')).join(' | '));
    if (pr.width === 1366) {
      await p.goto(base + '/'); await p.mouse.move(800, 400); await p.waitForTimeout(300); await p.screenshot({ path: `${out}/${name}-overview.png` });
      const box = sel => p.evaluate(q => { const r = document.querySelector(q).getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom].map(Math.round); }, sel);
      if (look === 'ember' || look === 'arena') {
        const shut = [];      // 여섯 묶음 모두: 처음부터 접혀 있던 묶음(2, 4, 5, 6)도 펼쳐져야 한다
        for (const g of [1, 3, 4, 5, 6, 2]) {
          await p.hover(`[data-g="${g}"] .hn-rail`); await p.waitForTimeout(400); const r = await box(`[data-g="${g}"] .hn-nsec-l`);
          if (!await p.evaluate(q => document.querySelector(q).checkVisibility({ visibilityProperty: true }), `[data-g="${g}"] .hn-nsec-l a`) || r[3] - r[1] < 40 || r[1] < 0 || r[3] > 768) shut.push(`${g}: ${r}`);
        }
        const low2 = await p.evaluate(contrast); await p.screenshot({ path: `${out}/${name}-rail-open.png` });
        ok(`${name}: 레일에 올리면 여섯 묶음의 메뉴가 모두 창 안에 펼쳐진다`, !shut.length, shut.join(' | '));
        ok(`${name}: 펼친 메뉴의 글자 대비`, !low2.length, low2.map(x => x.join(' ')).join(' | '));
        await p.focus('[data-g="3"] .hn-rail'); await p.keyboard.press('ArrowRight'); ok(`${name}: 키보드로 펼침 메뉴에 들어간다`, await p.evaluate(() => !!document.activeElement.closest('[data-g="3"] .hn-nsec-l')));
      } else {
        const w0 = (await box('.hn-side'))[2]; await p.click('.hn-menu-btn'); const w1 = (await box('.hn-side'))[2]; await p.reload(); const w2 = (await box('.hn-side'))[2];
        ok(`${name}: 메뉴를 접으면(${w0} → ${w1}px) 새로 열어도 접혀 있다`, w1 < 90 && w2 === w1);
        ok(`${name}: 접은 메뉴에도 모든 화면의 아이콘이 있다`, await p.evaluate(() => [...document.querySelectorAll('.hn-nsec-l a[href]')].every(a => a.checkVisibility() && a.getBoundingClientRect().height > 10))); await p.click('.hn-menu-btn');
      }
      await p.click('.look summary'); await p.waitForTimeout(200); const pop = await box('.look .hn-pop'), low3 = await p.evaluate(contrast); await p.screenshot({ path: `${out}/${name}-looks.png` });
      ok(`${name}: 화면 모드 창이 화면 안에 열리고 글자가 읽힌다`, pop[0] >= 0 && pop[2] <= 1366 && pop[3] <= 768 && !low3.length, pop.join(',') + ' ' + low3.map(x => x.join(' ')).join(' | '));
      await p.goto(base + '/alerts?status=all&range=7d&view=list'); await p.mouse.move(800, 400); await p.waitForTimeout(300); await p.screenshot({ path: `${out}/${name}-alerts.png` });
    } else { await p.goto(base + '/'); await p.screenshot({ path: `${out}/${name}-overview.png` }); }
    await s.browser.close();
  }));
}

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const all = !modes.length;
  if (all || modes.includes('keys')) await keys();
  if (all || modes.includes('design')) await design();
  console.log(`\n확인 ${pass + fails.length}건: 통과 ${pass}, 실패 ${fails.length}`);
  process.exit(fails.length ? 1 : 0);
})().catch(e => { console.error('중단: ' + e.message); process.exit(2); });
