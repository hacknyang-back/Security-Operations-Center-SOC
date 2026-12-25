// 디자인 네 개 × 라이트·다크 × 넓은 창·390px을 실제 Chromium과 Firefox로 찍고, 잘리거나 겹친 글자를 찾는다. 읽기만 한다.
//   node shots.js <chromium|firefox> <출력 폴더>
const fs = require('fs');
const pw = require('playwright-core');
const { inspect } = require('../../../scripts/capture/lib.js');      // 끊긴 낱말과 겹친 글자는 화면 전수 점검과 같은 눈으로 본다
const [name, out] = process.argv.slice(2), base = process.env.HNSOC_BASE, bad = [];
let n = 0;

// 화면에 보이는 글자의 자리를 재어 잘린 것과 창 밖으로 나간 것을 찾는다
function look() {
  const found = [], W = innerWidth, H = innerHeight;
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let t; (t = w.nextNode());) {
    const e = t.parentElement;
    if (!t.nodeValue.trim() || !e || e.closest('script,style,template,svg,[hidden],.hn-skip,[aria-hidden=true],option')) continue;
    const cs = getComputedStyle(e); if (cs.visibility === 'hidden' || +cs.opacity === 0) continue;
    const r = document.createRange(); r.selectNodeContents(t);
    for (const b of r.getClientRects()) {
      if (b.width < 2 || b.height < 2 || b.bottom < 0 || b.top > H || b.right < 0 || b.left > W) continue;
      const x = (Math.max(b.left, 0) + Math.min(b.right, W)) / 2, y = (Math.max(b.top, 0) + Math.min(b.bottom, H)) / 2, hit = document.elementFromPoint(x, y);
      if (!hit || !(e.contains(hit) || hit.contains(e))) continue;      // 다른 칸에 가려졌거나 넘기는 칸 밖이다
      if (b.right > W + 1 && !scrolls(e)) found.push('창 밖으로 나감: ' + t.nodeValue.trim().slice(0, 40));
    }
    if (/hidden|clip/.test(cs.overflowX) && cs.textOverflow !== 'ellipsis' && e.scrollWidth > e.clientWidth + 1 && e.clientWidth > 2) found.push('잘림: ' + t.nodeValue.trim().slice(0, 40) + ' <' + e.className + '>');
  }
  function scrolls(e) { for (; e && e !== document.body; e = e.parentElement) if (/auto|scroll/.test(getComputedStyle(e).overflowX)) return true; return false; }
  const m = document.querySelector('.hn-main'), d = document.documentElement;
  const over = Math.max(d.scrollWidth - d.clientWidth, m ? m.scrollWidth - m.clientWidth : 0); if (over > 1) found.push('가로로 넘침 ' + over + 'px');
  return [...new Set(found)];
}

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const browser = await pw[name].launch();
  console.log(name, browser.version());
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await ctx.newPage(), errors = [];
  page.on('pageerror', e => errors.push(e.message)); page.on('console', m => m.type() === 'error' && errors.push(m.text()));
  const cookie = (k, v) => ctx.addCookies([{ name: k, value: v, url: base }]);
  const shot = async (file, label) => { await page.waitForTimeout(150); await page.screenshot({ path: `${out}/${file}.png` }); n++; for (const x of [...await page.evaluate(look), ...(await page.evaluate(inspect, 'ko')).issues]) bad.push(label + ' ' + x); };
  for (const width of [1366, 390]) for (const theme of ['light', 'dark']) for (const design of ['classic', 'ember', 'arena', 'dense']) {      // 로그인 전 화면
    await page.setViewportSize({ width, height: width === 390 ? 844 : 768 }); await cookie('design', design); await cookie('theme', theme);
    await page.goto(base + '/login'); await shot(`${width}-${theme}-${design}-0login`, `${width} ${theme} ${design} 로그인`);
  }
  await ctx.clearCookies();
  await page.goto(base + '/login');
  if (await page.evaluate(() => document.documentElement.dataset.design) !== 'classic') bad.push('고르지 않았는데 클래식이 아니다');
  await page.fill('[name=username]', 'soc-verify'); await page.fill('[name=password]', process.env.HNSOC_VERIFY_PW);
  await Promise.all([page.waitForNavigation(), page.click('form button')]);
  if (/login/.test(page.url())) throw new Error('로그인 실패');
  await page.goto(base + '/incidents?status=all&test=1');
  const inc = await page.evaluate(() => [...document.querySelectorAll('main table a[href^="/incidents/"]')].map(a => a.getAttribute('href')).pop());
  const pages = [['1overview', '/'], ['2alerts', '/alerts?status=all&range=7d'], ['3incident', inc], ['4explorer', '/explorer?range=7d'], ['5playbooks', '/playbooks?id=pb-block-ip'], ['6settings', '/settings'], ['7evidence', inc + '?tab=evidence'], ['8aiprovider', '/ai/provider']];
  for (const width of [1366, 390]) for (const theme of ['light', 'dark']) for (const design of ['classic', 'ember', 'arena', 'dense']) {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 768 }); await cookie('design', design); await cookie('theme', theme);
    for (const [k, u] of pages) { await page.goto(base + u); await page.mouse.move(width / 2, 300); await shot(`${width}-${theme}-${design}-${k}`, `${width} ${theme} ${design} ${u}`); }
    if (width === 390) { await page.goto(base + '/'); await page.click('.hn-menu-btn'); await page.waitForTimeout(400); await shot(`${width}-${theme}-${design}-9menu`, `${width} ${theme} ${design} 메뉴`); }
  }
  await browser.close();
  const uniq = [...new Set(bad)], errs = [...new Set(errors)];
  fs.writeFileSync(`${out}/found.txt`, [`${name}: 화면 ${n}장, 지적 ${uniq.length}, 스크립트 오류 ${errs.length}`, ...uniq, ...errs].join('\n') + '\n');
  console.log(fs.readFileSync(`${out}/found.txt`, 'utf8'));
  process.exit(errs.length || uniq.length ? 1 : 0);
})().catch(e => { console.error('중단: ' + e.stack); process.exit(2); });
