// 버튼·폼 동작 점검: 화면에서 실제로 누르고 결과(응답, DB 변경, 감사 기록, 화면 갱신)를 확인한다.
//   scripts/capture/run.sh actions.js ui  <출력 폴더>    일반 동작(사건·경보·탐색·설정 등). 시험 자료는 "S2점검" 이름으로 만들고 끝에 정리한다.
//   scripts/capture/run.sh actions.js ops <출력 폴더> [win]  에이전트(기본 db2, win이면 Windows agent 002)를 대상으로 한 실제 대응: 차단 승인 → 검증 → 자동 해제, 억제, AI 분석, 종결, 보고서.
// DB 확인은 dbq.py(읽기 전용)를 sudo로 부른다. 비밀번호·토큰 값은 찍지 않는다.
const fs = require('fs');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { session, base } = require('./lib');
const [mode, out] = process.argv.slice(2);
const TAG = 'S2점검';
const sh = (cmd, args, opt = {}) => { try { return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opt }); } catch (e) { return opt.soft ? '' : (() => { throw new Error(`${cmd} 실패: ${String(e.stderr || e.message).split('\n')[0]}`); })(); } };
const db = (name, sql, ...p) => JSON.parse(sh('sudo', ['-n', 'python3', __dirname + '/dbq.py', name, sql, ...p.map(String)]));
const one = (sql, ...p) => db('soc', sql, ...p)[0] || {};
const norm = p => p.replace(/\?.*$/, '').replace(/\/\d+(?=\/|$)/g, '/{id}');
const sleep = ms => new Promise(r => setTimeout(r, ms));

const results = [], posted = new Set(), dialogs = [];
// 버튼 하나를 누르고 기대한 결과를 확인한다. checks(ctx) → [[기대, 통과 여부, 실제], ...]
async function press(s, area, button, click, checks) {
  const a0 = one('SELECT ifnull(max(id),0) m FROM audit').m, posts = [];
  const onResp = r => { if (r.request().method() === 'POST') { const p = new URL(r.url()).pathname; posts.push({ path: p, status: r.status() }); posted.add(p); } };
  s.page.on('response', onResp);
  let nav = null, err = null;
  try { nav = await click(); } catch (e) { err = String(e.message).split('\n')[0].slice(0, 160); }
  await s.page.waitForTimeout(300);
  s.page.off('response', onResp);
  const audit = db('soc', 'SELECT action, actor, actor_type, target, detail FROM audit WHERE id>? ORDER BY id', a0);
  const page = await s.page.evaluate(() => ({ url: location.pathname + location.search, flash: [...document.querySelectorAll('.flash')].map(e => e.innerText).join(' | '),
    error: (document.querySelector('main .empty h3') || {}).innerText || '', text: (document.querySelector('main') || document.body).innerText })).catch(() => ({ url: '', flash: '', error: '', text: '' }));
  const logs = s.take();
  const ctx = { posts, audit, page, nav, post: posts.length ? posts[posts.length - 1].status : null, has: a => audit.some(x => x.action === a) };
  let rows = [];
  if (err) rows.push(['버튼을 누를 수 있다', false, err]);
  else try { rows = await checks(ctx); } catch (e) { rows.push(['확인 절차', false, String(e.message).split('\n')[0].slice(0, 160)]); }
  if (logs.console.length) rows.push(['콘솔 오류 없음', false, logs.console.join(' / ').slice(0, 200)]);
  for (const [expect, ok, actual] of rows) results.push({ area, button, expect, ok: !!ok, actual: actual == null ? '' : String(actual).slice(0, 220) });
  const bad = rows.filter(r => !r[1]);
  console.log((bad.length ? '✗ ' : '✓ ') + area + ' › ' + button + (bad.length ? '   — ' + bad.map(b => b[0] + ' ⇒ ' + String(b[2]).slice(0, 110)).join(' ; ') : ''));
  return ctx;
}
// 폼에 값을 넣고 그 폼의 버튼을 누른다. 반환: 이동한 화면의 HTTP 상태
async function submit(s, formSel, fields = {}, btn = 'button') {
  const form = s.page.locator(formSel).first();
  await form.waitFor({ state: 'visible', timeout: 5000 });
  for (const [k, v] of Object.entries(fields)) {
    const el = form.locator(`[name="${k}"]`).first();
    const kind = await el.evaluate(e => e.tagName + ':' + (e.type || ''));
    if (/checkbox/.test(kind)) await el.setChecked(!!v); else if (/^SELECT/.test(kind)) await el.selectOption(String(v)); else await el.fill(String(v));
  }
  const [resp] = await Promise.all([s.page.waitForNavigation({ waitUntil: 'load', timeout: 60000 }), form.locator(btn).first().click()]);
  return resp ? resp.status() : null;
}
const go = (s, p) => s.page.goto(base + p, { waitUntil: 'load' });
const pw = () => 'S2c-' + crypto.randomBytes(12).toString('base64url') + '9!';

function finish(name) {
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(`${out}/${name}-results.json`, JSON.stringify(results, null, 1));
  fs.writeFileSync(`${out}/${name}-posted.json`, JSON.stringify([...posted]));   // 실제로 누른 POST 경로(미점검 경로 계산용)
  fs.writeFileSync(`${out}/${name}-results.tsv`, results.map(r => [r.ok ? 'PASS' : 'FAIL', r.area, r.button, r.expect, r.actual].join('\t')).join('\n') + '\n');
  const fail = results.filter(r => !r.ok);
  const buttons = new Set(results.map(r => r.area + '›' + r.button));
  console.log(`\n버튼·동작 ${buttons.size}개, 확인 ${results.length}건: 통과 ${results.length - fail.length}, 실패 ${fail.length}`);
  return fail.length;
}
// 코드에 있는 POST 경로 가운데 이번에 한 번도 누르지 않은 것
function uncovered() {
  const routes = JSON.parse(sh('python3', [__dirname + '/../security/route_inventory.py']))
    .filter(r => r.method === 'POST').map(r => r.path);
  return routes.filter(r => { const re = new RegExp('^' + r.replace(/\{[^}]+\}/g, '[^/]+') + '$'); return ![...posted].some(p => re.test(p)); });
}

async function ui() {
  const s = await session();
  s.page.on('dialog', d => { dialogs.push(d.message()); d.accept(); });
  const me = 'soc-verify', stamp = new Date().toISOString().slice(11, 19);
  let iid, c;

  // ---- 사건 센터 ----
  await go(s, '/incidents');
  c = await press(s, '사건 센터', '사건 만들기', () => submit(s, 'form[action="/incidents"]', { title: `${TAG} 수동 사건 ${stamp}`, is_test: true }), x => {
    iid = Number((x.page.url.match(/\/incidents\/(\d+)/) || [])[1]);
    const r = one('SELECT * FROM incidents WHERE id=?', iid || 0);
    return [['사건 상세로 이동', !!iid, x.page.url], ['DB에 사건(수동·테스트 표시)', r.source === 'manual' && r.is_test === 1 && r.created_by === me, JSON.stringify({ source: r.source, test: r.is_test })],
      ['감사 기록 incident.create', x.has('incident.create'), x.audit.map(a => a.action)], ['화면에 제목', x.page.text.includes(`${TAG} 수동 사건`), '']];
  });
  await press(s, '사건 상세', '담당자 지정', () => submit(s, 'form:has(input[name=op][value=assign])', { assignee: me }), x => [
    ['DB 담당자', one('SELECT assignee a FROM incidents WHERE id=?', iid).a === me, ''], ['감사 기록 incident.assign', x.has('incident.assign'), x.audit.map(a => a.action)], ['화면 갱신(담당 표시)', x.page.text.includes(me), '']]);
  await go(s, `/incidents/${iid}?tab=timeline`);
  await press(s, '사건 상세·타임라인', '메모 추가', () => submit(s, 'form:has(input[name=op][value=note])', { body: `${TAG} 메모` }), x => [
    ['DB 타임라인(note)', one("SELECT count(*) n FROM timeline WHERE incident_id=? AND type='note' AND body=?", iid, `${TAG} 메모`).n === 1, ''],
    ['감사 기록 incident.note', x.has('incident.note'), ''], ['화면에 메모', x.page.text.includes(`${TAG} 메모`), ''], ['타임라인 탭에 머무름', /tab=timeline/.test(x.page.url), x.page.url]]);
  await press(s, '사건 상세·타임라인', '메모 추가(분석 의견으로 기록)', () => submit(s, 'form:has(input[name=op][value=note])', { body: `${TAG} 의견`, review: 'opinion' }), x => [
    ['DB 타임라인(analysis)', one("SELECT count(*) n FROM timeline WHERE incident_id=? AND type='analysis' AND body=?", iid, `${TAG} 의견`).n === 1, ''], ['화면에 "의견" 표시', /의견/.test(x.page.text), '']]);
  await go(s, `/incidents/${iid}?tab=evidence`);
  await press(s, '사건 상세·증거', 'IOC 추가', () => submit(s, 'form:has(input[name=op][value=ioc])', { type: 'ip', value: '203.0.113.77' }), x => [
    ['DB IOC', one("SELECT count(*) n FROM iocs WHERE incident_id=? AND value='203.0.113.77'", iid).n === 1, ''], ['감사 기록 ioc.add', x.has('ioc.add'), ''], ['화면에 IOC', x.page.text.includes('203.0.113.77'), '']]);
  await go(s, `/incidents/${iid}`);
  await press(s, '사건 상세', '상태 변경 → 조사 중', () => submit(s, 'form:has(input[name=op][value=status])', { status: 'investigating' }), x => [
    ['DB 상태', one('SELECT status s FROM incidents WHERE id=?', iid).s === 'investigating', ''], ['감사 기록 incident.status', x.has('incident.status'), '']]);
  await press(s, '사건 상세', '상태 변경 → 종료(분류 없이)', () => submit(s, 'form:has(input[name=op][value=status])', { status: 'closed', classification: '', reason: '' }), x => [
    ['거부(400)', x.post === 400, x.post], ['DB 상태 그대로', one('SELECT status s FROM incidents WHERE id=?', iid).s === 'investigating', ''],
    ['사유를 알려 줌', /분류|사유/.test(x.page.error + x.page.flash), x.page.error || x.page.flash], ['이전 화면으로 돌아갈 길', /이전 화면|돌아가/.test(x.page.text) || /\/incidents\/\d+/.test(x.page.url), x.page.url]]);
  await go(s, `/incidents/${iid}`);
  await press(s, '사건 상세', '상태 변경 → 종료(분류·사유)', () => submit(s, 'form:has(input[name=op][value=status])', { status: 'closed', classification: 'test', reason: `${TAG} 종료 사유` }), x => {
    const r = one('SELECT status, classification, close_reason, closed_at FROM incidents WHERE id=?', iid);
    return [['DB 종료·분류·사유·시각', r.status === 'closed' && r.classification === 'test' && r.close_reason.includes(TAG) && r.closed_at > 0, JSON.stringify(r)], ['감사 기록 incident.status', x.has('incident.status'), ''], ['화면에 종료 표시', /종료/.test(x.page.text) && x.page.text.includes(`${TAG} 종료 사유`), '']];
  });
  await press(s, '사건 상세', '상태 변경 → 재개', () => submit(s, 'form:has(input[name=op][value=status])', { status: 'new' }), x => [
    ['DB 상태 new', one('SELECT status s FROM incidents WHERE id=?', iid).s === 'new', ''], ['타임라인에 재개 기록', one("SELECT count(*) n FROM timeline WHERE incident_id=? AND type='status'", iid).n >= 3, '']]);
  for (const [fmt, type] of [['html', 'text/html'], ['md', 'text/markdown']])
    await press(s, '사건 상세', `사건 보고서 ${fmt}`, async () => { const r = await s.page.evaluate(u => fetch(u).then(async r => ({ st: r.status, ct: r.headers.get('content-type'), body: await r.text() })), `/incidents/${iid}/report.${fmt}`); s.rep = r; return r.st; }, x => [
      ['HTTP 200', s.rep.st === 200, s.rep.st], ['형식', (s.rep.ct || '').includes(type) || (s.rep.ct || '').includes('text/plain'), s.rep.ct], ['제목·메모가 들어 있음', s.rep.body.includes(TAG), ''],
      ['HTML 엔티티가 글자로 새지 않음', !/&#39;|&#34;|&quot;/.test(fmt === 'md' ? s.rep.body : ''), (s.rep.body.match(/.{20}&#39;.{20}/) || [''])[0]], ['감사 기록 report.export', x.has('report.export'), '']]);

  // ---- 경보 센터 ----
  await go(s, '/alerts?status=new&range=7d&view=list');
  const uids = await s.page.evaluate(() => [...document.querySelectorAll('tr[data-uid]')].slice(-2).map(r => r.dataset.uid));
  // 처리한 경보는 '신규' 목록에서 빠지므로, 그 경보의 시각으로 좁힌 목록에서 다시 찾는다
  const at = u => { const t = db('events', 'SELECT ts FROM events WHERE uid=?', u)[0].ts; return `/alerts?status=all&view=list&from=${t - 1000}&to=${t + 1000}`; };
  if (uids.length < 2) results.push({ area: '경보 센터', button: '(준비)', expect: '신규 경보 2건 이상', ok: false, actual: '신규 경보가 부족해 일괄 처리를 점검하지 못함' });
  else {
    const pick = async u => { await s.page.locator(`tr[data-uid="${u}"] input[name=uid]`).check(); };
    const bulk = (label, op, u, col, val, extra = {}) => press(s, '경보 센터', label, async () => { await pick(u); return submit(s, 'form[action="/alerts/bulk"]', extra, `button[name=op][value=${op}]`); }, x => {
      const r = one('SELECT * FROM alert_state WHERE uid=?', u);
      return [[`DB 경보 상태 ${col}=${val}`, String(r[col]) === String(val), JSON.stringify(r)], ['감사 기록 alert.*', x.audit.some(a => /^alert\./.test(a.action)), x.audit.map(a => a.action).join(',') || '없음'], ['경보 화면으로 복귀', /^\/alerts/.test(x.page.url), x.page.url]];
    });
    await bulk('확인', 'ack', uids[0], 'status', 'ack'); await go(s, at(uids[0]));
    await bulk('내가 담당', 'assign', uids[0], 'assignee', me); await go(s, at(uids[0]));
    await bulk('종료', 'closed', uids[0], 'status', 'closed'); await go(s, at(uids[1]));
    await bulk('오탐', 'false_positive', uids[1], 'status', 'false_positive'); await go(s, at(uids[1]));
    await press(s, '경보 센터', '사건에 연결(기존 사건)', async () => { await pick(uids[1]); return submit(s, 'form[action="/alerts/bulk"]', { incident_id: String(iid) }, 'button[name=op][value=incident]'); }, x => [
      ['사건으로 이동', x.page.url.startsWith(`/incidents/${iid}`), x.page.url], ['DB 증거 연결', one('SELECT count(*) n FROM evidence WHERE incident_id=? AND event_uid=?', iid, uids[1]).n === 1, ''],
      ['경보에 사건 번호', one('SELECT incident_id i FROM alert_state WHERE uid=?', uids[1]).i === iid, ''], ['감사 기록 evidence.add', x.has('evidence.add'), ''], ['위험 점수 계산됨', one('SELECT risk_score r FROM incidents WHERE id=?', iid).r > 0, '']]);
    await go(s, at(uids[1]));
    await press(s, '경보 센터', '선택 없이 확인', () => submit(s, 'form[action="/alerts/bulk"]', {}, 'button[name=op][value=ack]'), x => [['거부(400)와 안내', x.post === 400 && /선택/.test(x.page.error), x.page.error]]);
    // 상세 서랍
    await go(s, at(uids[1]));
    await press(s, '경보 센터·상세', '행 클릭', async () => { await s.page.locator(`tr[data-uid="${uids[1]}"] td.msg`).click(); await s.page.waitForSelector('#drawer:not([hidden]) h2'); }, async x => {
      const d = await s.page.evaluate(() => { const b = document.querySelector('#drawer-body'); return { h2: b.querySelector('h2').innerText, rawOpen: b.querySelector('details.raw').open, text: b.innerText }; });
      return [['서랍 제목이 사람 말 문장', /[가-힣]/.test(d.h2), d.h2], ['원본은 접혀 있음', d.rawOpen === false, ''], ['규칙 번호 표시', /rule \d+/.test(d.text), '']];
    });
    await press(s, '경보 센터·상세', '원본 로그 보기', async () => { await s.page.locator('#drawer details.raw summary').click(); }, async () => [['원본 JSON이 펼쳐짐', await s.page.evaluate(() => document.querySelector('#drawer details.raw').open && /"rule"/.test(document.querySelector('#drawer details.raw').innerText)), '']]);
    await press(s, '경보 센터·상세', '마스킹 없이 보기', async () => { await s.page.locator('#drawer [data-original]').click(); await s.page.waitForTimeout(700); }, async x => [
      ['감사 기록 event.view_original', x.has('event.view_original'), x.audit.map(a => a.action)], ['서랍에 "보호된 원본" 안내', /보호된 원본|protected/i.test(await s.page.locator('#drawer-body').innerText()), '']]);
    await press(s, '경보 센터·상세', 'Esc', async () => { await s.page.keyboard.press('Escape'); }, async () => [['서랍 닫힘', await s.page.evaluate(() => document.querySelector('#drawer').hidden), '']]);
    await press(s, '경보 센터·상세', '행에서 Enter', async () => { await s.page.locator(`tr[data-uid="${uids[1]}"]`).focus(); await s.page.keyboard.press('Enter'); await s.page.waitForSelector('#drawer:not([hidden]) h2', { timeout: 3000 }); }, async () => [['서랍 열림', true, '']]);
    await press(s, '경보 센터·상세', 'Pivot "자산"', async () => { const [r] = await Promise.all([s.page.waitForNavigation(), s.page.locator('#drawer .pivots a').first().click()]); return r.status(); }, x => [['로그 탐색으로 이동(조건 포함)', /^\/explorer\?.*agent=/.test(x.page.url), x.page.url], ['HTTP 200', x.nav === 200, x.nav]]);
  }
  await go(s, '/alerts?status=all&range=7d');
  await press(s, '경보 센터(묶음)', '억제…', async () => { const [r] = await Promise.all([s.page.waitForNavigation(), s.page.locator('main table a[href^="/suppressions?"]').first().click()]); return r.status(); }, async x => [
    ['억제 화면으로 이동', x.page.url.startsWith('/suppressions?'), x.page.url], ['규칙·자산이 채워짐', await s.page.evaluate(() => !!document.querySelector('form[action="/suppressions"] [name=rule_id]').value && !!document.querySelector('form[action="/suppressions"] [name=agent_id]').value), '']]);
  await go(s, '/alerts?status=all&range=7d');
  await press(s, '경보 센터(묶음)', '묶음 문장 클릭', async () => { const [r] = await Promise.all([s.page.waitForNavigation(), s.page.locator('main table a.what').first().click()]); return r.status(); }, x => [['그 규칙·자산의 목록 보기', /view=list/.test(x.page.url) && /rule=/.test(x.page.url), x.page.url]]);

  // ---- 로그 탐색·헌팅 ----
  await go(s, '/explorer');
  await press(s, '로그 탐색', '검색', () => submit(s, 'form.filters[action="/explorer"]', { q: 'sshd', range: '7d' }, 'button.primary'), async x => [
    ['결과 화면', /q=sshd/.test(x.page.url) && x.nav === 200, x.page.url], ['결과 행이 있음', await s.page.locator('tr[data-uid]').count() > 0, ''], ['검색어 유지', await s.page.locator('form.filters [name=q]').inputValue() === 'sshd', '']]);
  await press(s, '로그 탐색', '히스토그램 막대', async () => { const [r] = await Promise.all([s.page.waitForNavigation(), s.page.locator('svg.hist a').last().click()]); return r.status(); }, x => [['그 구간으로 좁혀짐(from·to)', /from=\d+/.test(x.page.url) && /to=\d+/.test(x.page.url), x.page.url]]);
  await go(s, '/explorer?q=sshd&range=7d');
  await press(s, '로그 탐색', '상위 값 링크', async () => { const a = s.page.locator('main a[href*="agent_name="], main .facets a, main .tops a').first(); const [r] = await Promise.all([s.page.waitForNavigation(), a.click()]); return r.status(); }, x => [['조건이 추가됨', /agent|rule|ip|user/.test(x.page.url.replace('q=sshd', '')), x.page.url]]);
  await go(s, '/explorer?q=sshd&range=7d');
  const euid = await s.page.evaluate(() => (document.querySelector('tr[data-uid] input[name=uid]') || {}).value);
  await press(s, '로그 탐색', '사건의 증거로 승격', async () => { await s.page.locator('tr[data-uid] input[name=uid]').first().check(); return submit(s, 'form[action="/explorer/promote"]', { incident_id: String(iid) }, 'button.primary'); }, x => [
    ['사건으로 이동', x.page.url.startsWith(`/incidents/${iid}`), x.page.url], ['DB 증거 연결', one('SELECT count(*) n FROM evidence WHERE incident_id=? AND event_uid=?', iid, euid).n === 1, ''], ['감사 기록 evidence.add', x.has('evidence.add'), '']]);
  await go(s, `/incidents/${iid}?tab=evidence`);
  await press(s, '사건 상세·증거', '증거 행 클릭', async () => { await s.page.locator('tr[data-evidence] td.msg').first().click(); await s.page.waitForSelector('#drawer:not([hidden]) h2'); }, async () => [['해시 일치 표시', /해시 일치|Hash/.test(await s.page.locator('#drawer-body').innerText()), '']]);
  await s.page.keyboard.press('Escape');
  await press(s, '사건 상세·증거', '증거 원본 내보내기 (JSON)', async () => (s.rep = await s.page.evaluate(u => fetch(u).then(async r => ({ st: r.status, body: await r.text() })), `/incidents/${iid}/evidence.json`)).st, x => [
    ['HTTP 200·JSON', s.rep.st === 200 && s.rep.body.trim().startsWith('{') || s.rep.body.trim().startsWith('['), s.rep.st], ['감사 기록 evidence.export', x.has('evidence.export'), '']]);
  await go(s, '/explorer?q=sshd&range=7d');
  let sid;
  await press(s, '로그 탐색', '이 검색 저장', () => submit(s, 'form[action="/hunting/save"]', { name: `${TAG} 검색 ${stamp}` }), x => {
    sid = one('SELECT id FROM saved_searches WHERE name=?', `${TAG} 검색 ${stamp}`).id;
    return [['DB 저장', !!sid, ''], ['헌팅 화면에 표시', x.page.url.startsWith('/hunting') && x.page.text.includes(`${TAG} 검색`), x.page.url], ['감사 기록 hunt.save', x.has('hunt.save'), '']];
  });
  await press(s, '위협 헌팅', '저장된 검색 열기', async () => { const [r] = await Promise.all([s.page.waitForNavigation(), s.page.locator(`main tr:has-text("${TAG} 검색 ${stamp}") a[href^="/explorer"]`).first().click()]); return r.status(); }, x => [['저장한 조건으로 탐색', /q=sshd/.test(x.page.url), x.page.url]]);
  await go(s, '/hunting');
  await press(s, '위협 헌팅', '삭제', () => submit(s, `form[action="/hunting/${sid}/delete"]`), x => [['확인 창이 뜸', dialogs.some(d => /삭제/.test(d)), dialogs.slice(-1)[0]], ['DB에서 삭제', one('SELECT count(*) n FROM saved_searches WHERE id=?', sid).n === 0, ''], ['감사 기록 hunt.delete', x.has('hunt.delete'), '']]);

  // ---- 워치리스트 ----
  await go(s, '/watchlist');
  let wid;
  await press(s, '워치리스트', '추가', () => submit(s, 'form[action="/watchlist"]:not([enctype])', { type: 'ip', value: '203.0.113.99', label: TAG, weight: '5' }), x => {
    wid = one("SELECT id FROM watchlist WHERE value='203.0.113.99'").id;
    return [['DB 추가', !!wid, ''], ['화면에 표시', x.page.text.includes('203.0.113.99'), ''], ['감사 기록 watchlist.add', x.has('watchlist.add'), '']];
  });
  await press(s, '워치리스트', '가져오기(CSV 붙여넣기)', () => submit(s, 'form[action="/watchlist"][enctype]', { csv: `user,s2check-user,${TAG},5\nasset,s2check-host,${TAG},5` }), x => [
    ['DB 2건', one("SELECT count(*) n FROM watchlist WHERE value IN ('s2check-user','s2check-host')").n === 2, ''], ['결과 안내', /2건/.test(x.page.flash), x.page.flash]]);
  for (const r of db('soc', 'SELECT id, value FROM watchlist WHERE label=?', TAG)) {
    await press(s, '워치리스트', `삭제(${r.value})`, () => submit(s, `form[action="/watchlist/${r.id}/delete"]`), x => [['DB에서 삭제', one('SELECT count(*) n FROM watchlist WHERE id=?', r.id).n === 0, ''], ['감사 기록 watchlist.delete', x.has('watchlist.delete'), '']]);
  }

  // ---- 탐지 규칙: 로그 테스트 ----
  await go(s, '/rules?view=logtest');
  await press(s, '탐지 규칙', '실제 엔진으로 테스트', () => submit(s, 'form[action="/rules/logtest"]', { event: 'Dec 11 15:00:00 host sshd[123]: Failed password for invalid user test from 203.0.113.5 port 4242 ssh2' }), x => [
    ['규칙 판정 결과가 보임(5710)', /5710/.test(x.page.text), x.page.error || x.page.flash], ['감사 기록 rules.logtest', x.has('rules.logtest'), '']]);
  for (const v of ['fired', 'all', 'custom']) await press(s, '탐지 규칙', `탭 ${v}`, async () => (await go(s, '/rules?view=' + v)).status(), async x => [['HTTP 200', x.nav === 200, x.nav], ['표 또는 빈 상태 안내', await s.page.locator('main table tbody tr, main table tr, main .empty').count() > 0, '']]);

  // ---- 플레이북 ----
  await go(s, '/playbooks?id=pb-enrich-notify');
  const src = await s.page.locator('form[action="/playbooks/save"] textarea').inputValue();
  await press(s, '플레이북', '저장(기본 제공과 같은 id)', () => submit(s, 'form[action="/playbooks/save"]', { source: src }), x => [['거부(400)와 이유', x.post === 400 && /기본 제공/.test(x.page.error), x.page.error]]);
  await go(s, '/playbooks?id=pb-enrich-notify');
  await press(s, '플레이북', '저장(형식 오류)', () => submit(s, 'form[action="/playbooks/save"]', { source: 'id: [broken' }), x => [['거부(400)와 이유', x.post === 400 && /YAML|검증/.test(x.page.error), x.page.error]]);
  await go(s, '/playbooks?id=pb-enrich-notify');
  await press(s, '플레이북', '검증 후 사용자 플레이북으로 저장', () => submit(s, 'form[action="/playbooks/save"]', { source: src.replace(/^id:\s*\S+/m, 'id: s2-check-pb').replace(/^name:.*$/m, `name: ${TAG} 플레이북`) }), x => [
    ['저장되어 탭에 나타남', x.page.url.includes('s2-check-pb') && x.page.text.includes(`${TAG} 플레이북`), x.page.error || x.page.url], ['파일 생성', sh('sudo', ['-n', 'test', '-f', '/var/lib/hacknyang-soc/playbooks/s2-check-pb.yaml'], { soft: true }) !== null && !!sh('sudo', ['-n', 'ls', '/var/lib/hacknyang-soc/playbooks'], { soft: true }).includes('s2-check-pb.yaml'), ''], ['감사 기록 playbook.save', x.has('playbook.save'), '']]);

  // ---- 대응(시험 사건, 실제 차단 없음) ----
  // Manager(000)는 선택 목록에 없다 → 폼을 조작해 보낸 경우에도 서버가 막는지 본다
  const reqRun = fields => async () => { await go(s, `/incidents/${iid}?tab=response`);
    if (fields.agent_id === '000') await s.page.evaluate(() => { const o = document.createElement('option'); o.value = '000'; o.textContent = '000 (조작)'; document.querySelector('form[action="/runs"] [name=agent_id]').append(o); });
    return submit(s, 'form[action="/runs"]', fields); };
  let rid;
  await press(s, '사건 상세·대응', '플레이북 실행 요청(증거 보강)', reqRun({ playbook: 'pb-enrich-notify' }), async x => {
    rid = Number((x.page.url.match(/\/runs\/(\d+)/) || [])[1]);
    for (let i = 0; i < 20 && !['succeeded', 'failed'].includes(one('SELECT status s FROM playbook_runs WHERE id=?', rid || 0).s); i++) await sleep(1000);
    const r = one('SELECT status, requested_by FROM playbook_runs WHERE id=?', rid || 0);
    return [['실행 화면으로 이동', !!rid, x.page.url], ['실행 성공(succeeded)', r.status === 'succeeded', r.status], ['단계 이력', one('SELECT count(*) n FROM run_steps WHERE run_id=?', rid || 0).n > 0, ''], ['감사 기록 soar.request', x.has('soar.request'), x.audit.map(a => a.action)]];
  });
  await press(s, '사건 상세·대응', '차단 요청(Manager 000 대상)', reqRun({ playbook: 'pb-block-ip', agent_id: '000', src_ip: '203.0.113.50' }), x => [['거부(400)', x.post === 400, x.post], ['이유 안내', /보호|Manager/.test(x.page.error), x.page.error], ['감사 기록 soar.blocked', x.has('soar.blocked'), x.audit.map(a => a.action)], ['실행이 만들어지지 않음', one("SELECT count(*) n FROM playbook_runs WHERE incident_id=? AND playbook='pb-block-ip'", iid).n === 0, '']]);
  await press(s, '사건 상세·대응', '차단 요청(관리 주소 192.168.111.155)', reqRun({ playbook: 'pb-block-ip', agent_id: '001', src_ip: '192.168.111.155' }), x => [['거부(400)', x.post === 400, x.post], ['이유 안내', /보호|관리/.test(x.page.error), x.page.error], ['감사 기록 soar.blocked', x.has('soar.blocked'), '']]);
  await press(s, '사건 상세·대응', '차단 요청(IP 없이)', reqRun({ playbook: 'pb-block-ip', agent_id: '001', src_ip: '' }), x => [['거부(400)와 안내', x.post === 400 && !!x.page.error, x.page.error]]);
  for (const [label, op, formSel, fields, want] of [['승인 거부', 'reject', 'form[action$="/reject"]', { reason: `${TAG} 거부` }, 'cancelled'], ['플레이북 중지', 'cancel', 'form[action$="/cancel"]', {}, 'cancelled']]) {
    let r2;
    await press(s, '대응 실행', `차단 요청 → 승인 대기 (${label}용)`, reqRun({ playbook: 'pb-block-ip', agent_id: '001', src_ip: '203.0.113.50' }), async x => {
      r2 = Number((x.page.url.match(/\/runs\/(\d+)/) || [])[1]);
      for (let i = 0; i < 15 && one('SELECT status s FROM playbook_runs WHERE id=?', r2 || 0).s !== 'waiting_approval'; i++) await sleep(1000);
      await go(s, `/runs/${r2}`);
      return [['승인 대기 상태', one('SELECT status s FROM playbook_runs WHERE id=?', r2 || 0).s === 'waiting_approval', one('SELECT status s FROM playbook_runs WHERE id=?', r2 || 0).s], ['승인·거부·중지 버튼이 보임', await s.page.locator('form[action$="/approve"], form[action$="/reject"], form[action$="/cancel"]').count() === 3, '']];
    });
    await press(s, '대응 실행', label, () => submit(s, formSel, fields), async x => {
      for (let i = 0; i < 15 && ['waiting_approval', 'running', 'pending'].includes(one('SELECT status s FROM playbook_runs WHERE id=?', r2).s); i++) await sleep(1000);
      const r = one('SELECT status, approved_by, error FROM playbook_runs WHERE id=?', r2);
      await go(s, `/runs/${r2}`);
      return [['실행되지 않고 끝남', ['cancelled', 'failed', 'rejected'].includes(r.status) && !r.approved_by, JSON.stringify(r)], [`감사 기록 soar.${op}`, x.audit.some(a => a.action.startsWith('soar.')), x.audit.map(a => a.action)],
        ['차단 단계가 실행되지 않음', one("SELECT count(*) n FROM run_steps WHERE run_id=? AND action LIKE '%firewall%' AND status='succeeded'", r2).n === 0, ''], ['화면에 상태·사유', await s.page.locator('main').innerText().then(t => /취소|중지|거부|cancel/i.test(t)), '']];
    });
  }

  // ---- AI Provider ----
  await go(s, '/ai/provider');
  await press(s, 'AI Provider', '연결 테스트 (실제 요청 1회)', () => submit(s, 'form[action="/ai/provider/test"]'), x => [['연결 성공 안내', /연결 성공/.test(x.page.flash), x.page.flash.slice(0, 80)], ['감사 기록 ai.test', x.has('ai.test'), '']]);
  const activeProvider = () => JSON.parse(one("SELECT value v FROM settings WHERE key='ai'").v).provider;
  const providerBefore = activeProvider();
  await press(s, 'AI Provider', 'AI 설정 저장(값 그대로)', () => submit(s, 'form[action="/ai/provider"]', {}, 'button.primary'), x => [['저장 안내', !!x.page.flash, x.page.flash.slice(0, 80)], ['감사 기록 settings.ai', x.has('settings.ai'), ''], ['Provider 유지', !!providerBefore && providerBefore !== 'none' && providerBefore === activeProvider(), '']]);

  // ---- 제품 연동 ----
  await go(s, '/integrations');
  await press(s, '제품 연동', '대응 계정 연결 테스트', () => submit(s, 'form[action="/integrations/wazuh-test"]'), x => [['인증 성공 안내', /인증 성공/.test(x.page.flash), x.page.flash.slice(0, 80)], ['감사 기록 integration.test', x.has('integration.test'), '']]);
  await press(s, '제품 연동', 'Connector 등록(허용 목록 밖 주소)', () => submit(s, 'form[action="/integrations/connectors"]', { name: 's2-check', type: 'test', base_url: 'https://example.com' }), x => [['거부(400)와 이유', x.post === 400 && /허용 목록/.test(x.page.error), x.page.error]]);
  await go(s, '/integrations');
  let cid;
  await press(s, '제품 연동', 'Connector 등록(주소 없이)', () => submit(s, 'form[action="/integrations/connectors"]', { name: 's2-check', type: 'test', base_url: '' }), x => { cid = one("SELECT id FROM connectors WHERE name='s2-check'").id; return [['DB 등록(NOT CONNECTED)', !!cid && one('SELECT status s FROM connectors WHERE id=?', cid).s === 'NOT CONNECTED', ''], ['화면에 정직한 상태 표시', /NOT CONNECTED|미연결/.test(x.page.text), ''], ['감사 기록 connector.save', x.has('connector.save'), '']]; });
  await press(s, '제품 연동', '연결 테스트(Connector)', () => submit(s, `form[action="/integrations/connectors/${cid}/test"]`), x => [['연결됐다고 표시하지 않음', one('SELECT status s FROM connectors WHERE id=?', cid).s === 'NOT CONNECTED', ''], ['이유가 화면에 보임', /https|URL/.test(x.page.text), ''], ['감사 기록 connector.test', x.has('connector.test'), '']]);
  await press(s, '제품 연동', '삭제(Connector)', () => submit(s, `form[action="/integrations/connectors/${cid}/delete"]`), x => [['DB에서 삭제', one('SELECT count(*) n FROM connectors WHERE id=?', cid).n === 0, ''], ['감사 기록 connector.delete', x.has('connector.delete'), '']]);

  // ---- 실습 랩 ----
  await go(s, '/lab');
  const step = s.page.locator('input[name=step]').first(), was = await step.isChecked();
  await press(s, '실습 랩', '진행 상태 저장', async () => { await step.setChecked(!was); return submit(s, 'form[action="/lab/progress"]'); }, async x => [['저장 안내', /저장/.test(x.page.flash), x.page.flash], ['다시 열어도 유지', (await s.page.locator('input[name=step]').first().isChecked()) === !was, '']]);
  await s.page.locator('input[name=step]').first().setChecked(was); await submit(s, 'form[action="/lab/progress"]');

  // ---- 시스템 설정 ----
  await go(s, '/settings');
  const ret = await s.page.evaluate(() => [document.querySelector('[name=event_days]').value, document.querySelector('[name=alert_days]').value]);
  await press(s, '시스템 설정', '보존 정책 저장(값 그대로)', () => submit(s, 'form[action="/settings/retention"]'), async x => [['저장 안내', /보존 정책/.test(x.page.flash), x.page.flash.slice(0, 60)], ['값 유지', JSON.stringify(await s.page.evaluate(() => [document.querySelector('[name=event_days]').value, document.querySelector('[name=alert_days]').value])) === JSON.stringify(ret), ''], ['감사 기록 settings.retention', x.has('settings.retention'), '']]);
  await press(s, '시스템 설정', '보존 정책 저장(숫자 아님)', () => submit(s, 'form[action="/settings/retention"]', { event_days: 'abc' }), x => [['거부(400)와 안내', x.post === 400 && /숫자/.test(x.page.error), x.page.error]]);
  await go(s, '/settings');
  const before = sh('sudo', ['-n', 'ls', '/var/lib/hacknyang-soc/backups']).split('\n').filter(Boolean);
  await press(s, '시스템 설정', '지금 백업', () => submit(s, 'form[action="/settings/backup"]'), x => {
    const made = sh('sudo', ['-n', 'ls', '/var/lib/hacknyang-soc/backups']).split('\n').filter(f => f && !before.includes(f));
    for (const f of made) if (/^[\w.-]+$/.test(f)) sh('sudo', ['-n', 'rm', '-rf', '--', '/var/lib/hacknyang-soc/backups/' + f]);   // 점검이 만든 백업만 지운다
    return [['백업 완료 안내', /백업 완료/.test(x.page.flash), x.page.flash.slice(0, 90)], ['파일이 만들어짐', made.length > 0, made.join(',')], ['감사 기록 backup.create', x.has('backup.create'), '']];
  });
  // 계정: 임시 사용자(viewer)로 권한과 비밀번호 변경 흐름 확인. 비밀번호는 메모리에서만 다룬다.
  const tmp = 's2-check'; let temp;
  const urow = () => one('SELECT * FROM users WHERE username=?', tmp);
  const rowForm = op => `main tr:has(td b:text-is("${tmp}")) form:has(button[name=op][value=${op}])`;
  const tempPw = async () => s.page.evaluate(() => { const c = document.querySelector('.flash.warn code'); return c ? c.innerText : ''; });
  if (!urow().id) await press(s, '시스템 설정', '사용자 만들기', () => submit(s, 'form:has(input[name=op][value=create])', { username: tmp, role: 'viewer' }), async x => { temp = await tempPw(); return [['DB 사용자(viewer, 변경 필요)', urow().role === 'viewer' && urow().must_change === 1, ''], ['임시 비밀번호가 한 번 표시됨', temp.length >= 10, temp ? '(표시됨)' : '없음'], ['감사 기록 user.create', x.has('user.create'), '']]; });
  else { if (urow().disabled) await submit(s, rowForm('disable'), {}, 'button[name=op][value=disable]'); }
  await go(s, '/settings');
  await press(s, '시스템 설정', '비밀번호 초기화', () => submit(s, rowForm('reset'), {}, 'button[name=op][value=reset]'), async x => { temp = await tempPw(); return [['임시 비밀번호가 한 번 표시됨', temp.length >= 10, temp ? '(표시됨)' : '없음'], ['DB 변경 필요 표시', urow().must_change === 1, ''], ['감사 기록 user.reset', x.has('user.reset'), '']]; });
  await go(s, '/settings');
  await press(s, '시스템 설정', '저장(역할 viewer)', () => submit(s, rowForm('update'), { role: 'viewer' }, 'button[name=op][value=update]'), x => [['DB 역할', urow().role === 'viewer', urow().role], ['감사 기록 user.update', x.has('user.update'), '']]);
  // 임시 사용자 세션
  const newPw = pw();
  const v = await session({ user: tmp, pw: temp }).catch(e => ({ err: e.message }));
  if (v.err) results.push({ area: '계정', button: '임시 사용자 로그인', expect: '로그인', ok: false, actual: v.err });
  else {
    v.page.on('dialog', d => d.accept());
    await press(v, '계정', '첫 로그인 → 비밀번호 변경 강제', async () => (await v.page.goto(base + '/incidents')).status(), x => [['비밀번호 변경 화면으로 보냄', x.page.url.startsWith('/account/password'), x.page.url]]);
    await press(v, '계정', '비밀번호 변경(서로 다름)', () => submit(v, 'main form.stack.narrow', { current: temp, new: newPw, again: newPw + 'x' }), x => [['거부와 안내', /서로 다릅니다|do not match/.test(x.page.text), '']]);
    await press(v, '계정', '비밀번호 변경', () => submit(v, 'main form.stack.narrow', { current: temp, new: newPw, again: newPw }), x => [['다시 로그인하도록 보냄', x.page.url.startsWith('/login'), x.page.url], ['DB 변경 필요 해제', urow().must_change === 0, '']]);
    await v.browser.close();
    const w = await session({ user: tmp, pw: newPw });
    await press(w, '권한(viewer)', '변경 버튼이 보이지 않음', async () => {
      w.found = [];
      for (const p of ['/incidents', `/incidents/${iid}`, `/incidents/${iid}?tab=response`, '/alerts?status=all&range=7d&view=list', '/explorer', '/suppressions', '/watchlist', '/playbooks', '/integrations', '/ai/provider', '/rules?view=logtest', rid ? `/runs/${rid}` : '/runs']) {
        await w.page.goto(base + p);
        const f = await w.page.evaluate(() => [...document.querySelectorAll('main form')].filter(f => (f.getAttribute('method') || 'get').toLowerCase() === 'post' && !f.querySelector('button[disabled]') && f.querySelector('button')).map(f => f.getAttribute('action')));
        f.filter(a => !/^\/lab\/progress/.test(a)).forEach(a => w.found.push(p + ' → ' + a));
      }
    }, x => [['viewer 화면에 변경용 폼 없음', w.found.length === 0, w.found.join(' ; ')]]);
    await press(w, '권한(viewer)', '직접 요청(사건 만들기)', async () => (w.st = await w.page.evaluate(async () => { const b = new URLSearchParams({ title: 'x', _csrf: document.querySelector('meta[name=csrf]').content }); return (await fetch('/incidents', { method: 'POST', body: b })).status; })), x => [['403', w.st === 403, w.st], ['감사 기록 denied', x.has('denied'), x.audit.map(a => a.action)]]);
    await press(w, '권한(viewer)', '설정·감사 메뉴', async () => (w.st = (await w.page.goto(base + '/settings')).status()), async x => [['/settings 403', w.st === 403, w.st], ['메뉴에 관리자 항목 없음', await w.page.locator('nav.side a[href="/settings"]').count() === 0, '']]);
    await press(w, '머리글', '로그아웃', () => submit(w, 'form[action="/logout"]'), async x => [['로그인 화면', x.page.url.startsWith('/login'), x.page.url], ['세션 무효', (await w.page.goto(base + '/incidents')).url().includes('/login'), ''], ['감사 기록 logout', x.has('logout'), '']]);
    await w.browser.close();
  }
  await go(s, '/settings');
  await press(s, '시스템 설정', '비활성화', () => submit(s, rowForm('disable'), {}, 'button[name=op][value=disable]'), x => [['DB 비활성', urow().disabled === 1, ''], ['감사 기록 user.disable', x.has('user.disable'), '']]);
  const d = await session({ user: tmp, pw: newPw }).catch(e => ({ err: e.message }));
  results.push({ area: '계정', button: '비활성 계정 로그인', expect: '거부', ok: !!d.err, actual: d.err ? '' : '로그인됨' }); if (!d.err) await d.browser.close();

  // ---- 머리글: 테마·언어, 전체 검색 ----
  await go(s, '/alerts');
  await press(s, '머리글', '다크', () => submit(s, 'form.prefs', {}, 'button[name=theme]'), async x => [['data-theme=dark', await s.page.evaluate(() => document.documentElement.dataset.theme) === 'dark', ''], ['같은 화면 유지', x.page.url.startsWith('/alerts'), x.page.url]]);
  await press(s, '머리글', '라이트', () => submit(s, 'form.prefs', {}, 'button[name=theme]'), async () => [['data-theme=light', await s.page.evaluate(() => document.documentElement.dataset.theme) === 'light', '']]);
  await press(s, '머리글', 'EN', () => submit(s, 'form.prefs', {}, 'button[name=lang]'), async () => [['영어 화면', await s.page.evaluate(() => document.documentElement.lang) === 'en' && /Alert/.test(await s.page.locator('h1').first().innerText()), '']]);
  await press(s, '머리글', '한국어', () => submit(s, 'form.prefs', {}, 'button[name=lang]'), async () => [['한국어 화면', await s.page.evaluate(() => document.documentElement.lang) === 'ko', '']]);
  await press(s, '머리글', '전체 로그 검색(Enter)', async () => { await s.page.fill('form.gsearch input', 'sshd'); const [r] = await Promise.all([s.page.waitForNavigation(), s.page.keyboard.press('Enter')]); return r.status(); }, x => [['로그 탐색 결과', /^\/explorer\?q=sshd/.test(x.page.url), x.page.url]]);
  for (const [label, sel, want] of [['상태 표시 Manager', 'nav.hstat a >> nth=0', '/health'], ['상태 표시 AI', 'nav.hstat a >> nth=2', '/ai/provider'], ['로고', 'a.brand', '/'], ['계정 이름', '.who a', '/account/password']])
    await press(s, '머리글', label, async () => { const [r] = await Promise.all([s.page.waitForNavigation(), s.page.locator(sel).click()]); return r.status(); }, x => [[want + ' 로 이동', x.page.url === want, x.page.url]]);

  // ---- 개요의 큰 숫자를 DB·Manager에서 따로 센 값과 대조한다(가짜·낡은 숫자 확인) ----
  await go(s, '/');
  {
    const kpi = await s.page.evaluate(() => [...document.querySelectorAll('a.kpi')].map(a => parseInt(a.querySelector('b').innerText.replace(/,/g, ''), 10)));
    const now = Date.now();
    const want = [(sh('sudo', ['-n', '/var/ossec/bin/agent_control', '-l']).match(/, Active/g) || []).length,
      db('events', "SELECT count(*) n FROM events WHERE kind='alert' AND test=0 AND ts>=?", now - 86400000)[0].n,
      one("SELECT count(*) n FROM incidents WHERE status!='closed' AND is_test=0").n,
      one('SELECT count(*) n FROM playbook_runs WHERE created>=? AND ifnull(incident_id,0) NOT IN (SELECT id FROM incidents WHERE is_test=1)', now - 7 * 86400000).n];
    ['연결된 에이전트', '경보 (24시간)', '열린 사건', '대응 실행 (7일)'].forEach((name, i) => {
      const ok = i === 1 ? Math.abs(kpi[i] - want[i]) <= Math.max(30, want[i] * 0.01) : kpi[i] === want[i];   // 경보는 세는 사이에도 들어온다
      results.push({ area: '보안 개요', button: '(숫자 대조) ' + name, expect: '화면 값 = 따로 센 값', ok, actual: `화면 ${kpi[i]}, 대조 ${want[i]}` });
      console.log((ok ? '✓ ' : '✗ ') + '보안 개요 › (숫자 대조) ' + name + ` — 화면 ${kpi[i]}, 대조 ${want[i]}`);
    });
  }

  // ---- 키보드 단축키, 표 정렬·찾기 ----
  const key = async k => { await s.page.keyboard.press(k); await s.page.waitForTimeout(150); };
  await go(s, '/alerts?status=all&range=7d&view=list');
  await press(s, '키보드', 'j j k (행 이동)', async () => { await s.page.locator('h1').click(); await key('j'); await key('j'); await key('k'); }, async () => [
    ['첫 행이 현재 행으로 표시', await s.page.evaluate(() => { const r = [...document.querySelectorAll('main table.grid tbody tr')]; return r.indexOf(document.querySelector('tr.cur')); }) === 0, '']]);
  await press(s, '키보드', 'Enter (현재 행 열기)', async () => { await key('Enter'); await s.page.waitForSelector('#drawer:not([hidden]) h2', { timeout: 4000 }); }, async () => [['상세 서랍이 열림', true, '']]);
  await press(s, '키보드', 'j (서랍이 열린 채 다음 행)', async () => { s.h0 = await s.page.locator('#drawer-body .kv').innerText(); await key('j'); await s.page.waitForTimeout(700); }, async () => [
    ['서랍 내용이 다음 경보로 바뀜', (await s.page.locator('#drawer-body .kv').innerText()) !== s.h0, '']]);
  await press(s, '키보드', 'x (선택)', async () => { await key('Escape'); await key('x'); }, async () => [['현재 행의 체크박스가 선택됨', await s.page.evaluate(() => document.querySelector('tr.cur input[name=uid]').checked), '']]);
  await press(s, '키보드', '/ (검색으로)', () => key('/'), async () => [['전체 검색 입력에 초점', await s.page.evaluate(() => document.activeElement === document.querySelector('.gsearch input')), '']]);
  await press(s, '키보드', 'Esc (입력에서 나가기) → ?', async () => { await key('Escape'); await key('?'); }, async () => [['단축키 도움말이 열림', /j\s+k/.test(await s.page.locator('#drawer-body').innerText()), '']]);
  await press(s, '키보드', 'g i (사건 센터로)', async () => { await key('Escape'); await Promise.all([s.page.waitForNavigation(), (async () => { await key('g'); await key('i'); })()]); }, x => [['사건 센터', x.page.url.startsWith('/incidents'), x.page.url]]);
  await press(s, '키보드', '] (다음 탭)', async () => { await Promise.all([s.page.waitForNavigation(), key(']')]); }, x => [['다음 상태 탭으로 이동', /status=new/.test(x.page.url), x.page.url]]);
  await go(s, '/incidents?status=all&test=1');
  await press(s, '키보드', 'j Enter (사건 열기)', async () => { await s.page.locator('h1').click(); await key('j'); await Promise.all([s.page.waitForNavigation(), key('Enter')]); }, x => [['사건 상세로 이동', /^\/incidents\/\d+/.test(x.page.url), x.page.url]]);
  await go(s, '/agents');
  await go(s, '/rules');
  const col = () => s.page.evaluate(() => [...document.querySelectorAll('main table.sortable tbody tr')].map(r => r.cells[0].innerText.trim()));
  await press(s, '표', '머리글 클릭(정렬)', async () => { s.c0 = await col(); await s.page.locator('main table.sortable thead th').first().click(); s.c1 = await col(); await s.page.locator('main table.sortable thead th').first().click(); s.c2 = await col(); }, async () => [
    ['오름차순으로 정렬됨', s.c1.length > 1 && s.c1.every((v, i) => i === 0 || Number(s.c1[i - 1]) <= Number(v)), s.c1.slice(0, 5).join(',')], ['다시 누르면 내림차순', s.c2.every((v, i) => i === 0 || Number(s.c2[i - 1]) >= Number(v)), s.c2.slice(0, 5).join(',')],
    ['정렬 방향 표시(aria-sort)', await s.page.locator('main table.sortable thead th[aria-sort=descending]').count() === 1, '']]);
  await press(s, '표', '이 표에서 찾기', async () => { await key('f'); await s.page.keyboard.type('sshd'); await s.page.waitForTimeout(200); }, async () => { const v = await s.page.evaluate(() => { const r = [...document.querySelectorAll('main table.sortable tbody tr')]; return { all: r.length, shown: r.filter(x => !x.hidden).length, ok: r.filter(x => !x.hidden).every(x => /sshd/i.test(x.innerText)) }; }); return [['맞는 행만 남음', v.shown > 0 && v.shown < v.all && v.ok, JSON.stringify(v)], ['건수 표시', /\d+ \/ \d+/.test(await s.page.locator('.tfind .hint').first().innerText()), '']]; });
  await key('Escape');

  // ---- 정리: 시험 사건 종료(이전에 중단된 실행이 남긴 것 포함), 사용자 플레이북 파일 삭제 ----
  for (const r of db('soc', "SELECT id FROM incidents WHERE title LIKE ? AND status!='closed'", TAG + '%')) { await go(s, `/incidents/${r.id}`); await submit(s, 'form:has(input[name=op][value=status])', { status: 'closed', classification: 'test', reason: `${TAG} 화면 동작 점검용 사건` }); }
  sh('sudo', ['-n', 'rm', '-f', '/var/lib/hacknyang-soc/playbooks/s2-check-pb.yaml'], { soft: true });
  await s.browser.close();
  const un = uncovered();
  fs.mkdirSync(out, { recursive: true }); fs.writeFileSync(`${out}/ui-uncovered.json`, JSON.stringify({ posted: [...posted].map(norm).filter((v, i, a) => a.indexOf(v) === i), uncovered: un }, null, 1));
  console.log('누르지 않은 POST 경로:', un.join(', ') || '없음');
  return finish('ui');
}

({ ui, ops: () => require('./ops')({ press, submit, go, db, one, sh, sleep, finish, results, dialogs, TAG }) })[mode]()
  .then(n => process.exit(n ? 1 : 0), e => { console.error('실패:', String(e && e.message).split('\n')[0].slice(0, 300)); finish(mode + '-partial'); process.exit(2); });
