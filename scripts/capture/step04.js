// STEP 04 실검증: 기능 목록에서 "자동 테스트만"이던 항목을 실제 엔진·실제 로그로 화면에서 확인한다.
//   scripts/capture/run.sh step04.js <출력 폴더> [a,b,c…]     (기본은 전부. 결과: step04-results.tsv, 화면 PNG)
//   wl 워치리스트 가점 / int 재시작 시 중단 표시(db-02에 실제 차단) / mask 마스킹 / met 지표 검산 / live 실시간 화면 / mgr Manager 정지
//   mitre MITRE 집계 대조 / ent 엔터티 관계 대조 / mon AI Monitoring(실제 AI 요청, 끝나면 설정 복원) / learn 학습 센터·실습 랩
// 바꾸는 것: 임시 보조 주소 192.168.111.156(끝에 제거), 워치리스트 한 건(끝에 삭제), 시험 사건(test로 종료), hnsoc-web 재시작 1회,
//   wazuh-manager 정지·시작 1회. 관리 주소와 Manager(000)는 대응 대상이 아니다. 비밀번호·토큰 값은 찍지 않는다.
const fs = require('fs');
const net = require('net');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { session, base } = require('./lib');
const out = process.argv[2];
const only = (process.argv[3] || 'wl,int,mask,met,live,mgr,mitre,ent,mon,learn').split(',');
const WIN = '192.168.111.130', SRC = '192.168.111.156', IFACE = 'ens32', TAG = 'S4점검';
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sh = (cmd, args, soft) => { try { return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { if (soft) return ''; throw e; } };
const db = (name, sql, ...p) => JSON.parse(sh('sudo', ['-n', 'python3', __dirname + '/dbq.py', name, sql, ...p.map(String)]));
const one = (sql, ...p) => db('soc', sql, ...p)[0] || {};
const until = async (fn, sec) => { for (let i = 0; i < sec; i++) { const v = await fn(); if (v) return v; await sleep(1000); } return null; };
const canConnect = (host, port, from) => new Promise(res => {
  const s = net.connect({ host, port, localAddress: from, timeout: 4000 });
  s.on('connect', () => { s.destroy(); res(true); }); s.on('timeout', () => { s.destroy(); res(false); }); s.on('error', () => res(false));
});
const results = [];
const note = (area, what, ok, actual = '') => { results.push([ok ? 'PASS' : 'FAIL', area, what, String(actual).slice(0, 260)]); console.log(`${ok ? '✓' : '✗'} ${area} › ${what}${actual === '' ? '' : ' ⇒ ' + String(actual).slice(0, 200)}`); return !!ok; };
const submit = async (page, sel, vals = {}) => {
  const f = page.locator(sel).first();
  for (const [k, v] of Object.entries(vals)) {
    const el = f.locator(`[name="${k}"]`).first();
    if ((await el.evaluate(e => e.tagName)) === 'SELECT') await el.selectOption(String(v)); else await el.fill(String(v));
  }
  await Promise.all([page.waitForNavigation(), f.locator('button').last().click()]);
};
const closeAsTest = async (s, iid, why) => {
  await s.page.goto(`${base}/incidents/${iid}`);
  await submit(s.page, 'form:has(input[name=op][value=status])', { status: 'closed', classification: 'test', reason: `${TAG} ${why}` });
};
const text = async (s, sel = 'main') => (await s.page.locator(sel).first().innerText()).replace(/\s+/g, ' ');

const steps = {
  // 워치리스트에 올린 출발지에서 실제 로그온 실패 → 사건의 위험 점수에 가점이 붙는가
  async wl(s) {
    const addrs = () => sh('ip', ['-4', '-o', 'addr', 'show', 'dev', IFACE]);
    if (!addrs().includes(SRC + '/') && sh('ping', ['-c', '1', '-W', '1', SRC], true).includes('1 received')) return note('워치리스트', '보조 주소가 비어 있음', false, '다른 장비가 응답');
    if (!addrs().includes(SRC + '/')) sh('sudo', ['-n', 'ip', 'addr', 'add', SRC + '/24', 'dev', IFACE]);
    try {
      if (!note('워치리스트', `${SRC} → winuser:445 연결(시험용 허용 규칙이 남아 있음)`, await canConnect(WIN, 445, SRC))) return;
      await s.page.goto(base + '/watchlist');
      await submit(s.page, 'form[action="/watchlist"]:not([enctype])', { type: 'ip', value: SRC, label: `${TAG} 시험 출발지`, weight: '20' });
      const w = one('SELECT id, weight FROM watchlist WHERE type=? AND value=?', 'ip', SRC);
      note('워치리스트', '화면에서 한 건 추가 → DB', w.weight === 20, JSON.stringify(w));
      const t0 = Date.now() - 3000;
      sh(__dirname + '/.venv/bin/python', [__dirname + '/smb_fail.py', WIN, SRC, '6'], true);
      const inc = await until(() => { const r = one("SELECT id, risk_score, risk_detail FROM incidents WHERE corr_key=? AND created>=?", 'ip:' + SRC, t0); return r.id ? r : null; }, 120);
      if (!note('워치리스트', '실제 SMB 로그온 실패 6회 → 사건 자동 생성', !!inc, inc ? `#${inc.id} 위험 ${inc.risk_score}` : '120초 안에 없음')) return;
      const item = JSON.parse(inc.risk_detail || '[]').find(x => JSON.stringify(x).includes('워치리스트'));
      note('워치리스트', '위험 점수 구성에 워치리스트 가점 20', !!item && JSON.stringify(item).includes('20'), JSON.stringify(item));
      await s.page.goto(`${base}/incidents/${inc.id}`);
      note('워치리스트', '사건 화면의 위험 점수 카드(위협 정보 +20, 출발지와 표식)에 표시', /위협 정보\s*\+20/.test(await text(s)) && (await text(s)).includes(`${SRC} — ${TAG}`), '');
      await s.page.screenshot({ path: `${out}/watchlist-risk.png` });
      await closeAsTest(s, inc.id, '워치리스트 가점 확인');
      await s.page.goto(base + '/watchlist');
      await submit(s.page, `form[action="/watchlist/${w.id}/delete"]`);
      note('워치리스트', '정리: 항목 삭제', !one('SELECT id FROM watchlist WHERE id=?', w.id).id);
    } finally {
      sh('sudo', ['-n', 'ip', 'addr', 'del', SRC + '/24', 'dev', IFACE], true);
      note('워치리스트', '정리: 보조 주소 제거', !addrs().includes(SRC + '/'));
    }
  },

  // db-02에 실제 차단이 걸린 채 콘솔을 재시작 → 실행이 "중단됨"으로 남고 다시 실행되지 않는가. 차단은 에이전트가 180초 뒤 스스로 푼다
  async int(s) {
    const ip = '203.0.113.77', inc = one("SELECT id FROM incidents WHERE corr_key=? ORDER BY id DESC LIMIT 1", 'ip:' + ip).id;
    if (!note('재시작 중단', `시험 사건(출발지 ${ip})이 있음`, !!inc, inc)) return;
    await s.page.goto(`${base}/incidents/${inc}?tab=response`);
    const t0 = Date.now() - 3000;
    await submit(s.page, 'form[action="/runs"]', { playbook: 'pb-block-ip', agent_id: '001', src_ip: ip });
    const rid = Number((s.page.url().match(/\/runs\/(\d+)/) || [])[1]);
    await until(() => one('SELECT status v FROM playbook_runs WHERE id=?', rid).v === 'waiting_approval', 20);
    // 이 점검은 한 계정이 요청과 승인을 모두 한다: 승인 정책을 잠깐 풀고 바로 되돌린다(둘 다 감사 기록에 남는다)
    const policy = on => s.page.evaluate(v => fetch('/settings/approval', { method: 'POST', headers: { 'x-csrf-token': document.querySelector('meta[name=csrf]').content }, body: new URLSearchParams(v ? { self_approval: '1' } : {}) }).then(r => r.status), on);
    const had = (one("SELECT value v FROM settings WHERE key='self_approval'") || {}).v === 'true';
    try {
      if (!had) await policy(true);
      await s.page.reload();
      await submit(s.page, 'form[action$="/approve"]', { reason: `${TAG} 재시작 시 중단 표시 확인` });
    } finally { if (!had) await policy(false); }      // 중간에 실패해도 풀어 둔 채로 두지 않는다
    const ar = q => db('events', "SELECT count(*) n FROM events WHERE kind='alert' AND agent_id='001' AND rule_id=? AND raw LIKE ? AND ts>=?", q, `%"${ip}"%`, t0)[0].n;
    if (!note('재시작 중단', 'db-02가 차단 적용을 보고(규칙 651)', await until(() => ar('651') > 0, 60), `실행 #${rid}`)) return;
    const before = one('SELECT status v FROM playbook_runs WHERE id=?', rid).v;
    sh('sudo', ['-n', 'systemctl', 'restart', 'hnsoc-web']);
    await until(() => sh('curl', ['-sk', '-o', '/dev/null', '-w', '%{http_code}', base + '/login'], true) === '200', 60);
    const r = one('SELECT status, error FROM playbook_runs WHERE id=?', rid);
    note('재시작 중단', `재시작 전 ${before} → 재시작 뒤 interrupted`, ['running', 'verifying'].includes(before) && r.status === 'interrupted', JSON.stringify(r));
    const st = db('soc', 'SELECT step_id, status FROM run_steps WHERE run_id=? ORDER BY idx', rid);
    note('재시작 중단', '진행 중이던 단계는 실패로, 남은 단계는 실행되지 않음', st.some(x => x.status === 'failed') && !st.some(x => ['running', 'verifying'].includes(x.status)), JSON.stringify(st));
    const s2 = await session();
    await s2.page.goto(`${base}/runs/${rid}`);
    const t = await text(s2);
    note('재시작 중단', '실행 화면에 "중단됨"과 대상 상태를 다시 확인하라는 안내', /중단됨/.test(t) && /다시 확인/.test(t), '');
    await s2.page.screenshot({ path: `${out}/run-interrupted.png` });
    await s2.browser.close();
    note('재시작 중단', '차단은 db-02 에이전트가 180초 뒤 스스로 해제(규칙 652)', await until(() => ar('652') > 0, 230), '');
    await sleep(8000);
    note('재시작 중단', '해제 뒤에도 실행은 중단됨 그대로(자동 재실행 없음)', one('SELECT status v FROM playbook_runs WHERE id=?', rid).v === 'interrupted'
      && one('SELECT count(*) n FROM playbook_runs WHERE id>?', rid).n === 0, '');
    return true;   // 세션 쿠키는 재시작 뒤에도 유효한지 모르므로 호출한 쪽이 새 세션을 연다
  },

  // 실제 로그 한 줄에 든 가짜 비밀값이 화면·보고서·내보내기·AI 전송에서 가려지고, 원본 보기는 감사에 남는가
  async mask(s) {
    const secret = 'S4x' + crypto.randomBytes(9).toString('hex'), mark = 'HNSOC-S4-MASK-' + crypto.randomBytes(3).toString('hex');
    sh('logger', ['-t', 'hnsoc-s4', `${mark} backup job failed db_password=${secret} host=db-02`]);
    const ev = await until(() => db('events', "SELECT uid FROM events WHERE kind='event' AND program='hnsoc-s4' AND message LIKE ? ORDER BY id DESC LIMIT 1", `%${mark} backup%`)[0], 40);
    if (!note('마스킹', '가짜 비밀값이 든 실제 로그 한 줄이 반입됨', !!ev, ev ? ev.uid : '40초 안에 없음')) return;
    const clean = t => !t.includes(secret) && t.includes('[MASKED:secret]');
    await s.page.goto(`${base}/explorer?range=1h&q=${mark}`);
    note('마스킹', '로그 탐색 목록에서 가려짐', clean(await text(s)));
    await s.page.locator(`tr[data-uid="${ev.uid}"] td.msg`).click();
    await s.page.waitForSelector('#drawer:not([hidden]) h2');
    note('마스킹', '상세 서랍(원본 로그 펼침 포함)에서 가려짐', clean(await s.page.locator('#drawer-body').evaluate(e => e.textContent)));
    await s.page.screenshot({ path: `${out}/mask-drawer.png` });
    const a0 = one("SELECT count(*) n FROM audit WHERE action='event.view_original'").n;
    await s.page.locator('#drawer-body button[data-original]').click();
    await until(async () => (await s.page.locator('#drawer-body').evaluate(e => e.textContent)).includes(secret), 10);
    note('마스킹', '"마스킹 없이 보기" → 원본이 보이고 감사 기록이 한 건 늘어남',
      (await s.page.locator('#drawer-body').evaluate(e => e.textContent)).includes(secret) && one("SELECT count(*) n FROM audit WHERE action='event.view_original'").n === a0 + 1);
    await s.page.keyboard.press('Escape');
    await s.page.locator(`tr[data-uid="${ev.uid}"] input[name=uid]`).check();
    await submit(s.page, 'form[action="/explorer/promote"]', { title: `${TAG} 마스킹 확인` });
    const iid = one('SELECT max(id) v FROM incidents WHERE created_by=? AND source=?', 'soc-verify', 'hunt').v;
    note('마스킹', '그 로그를 증거로 사건 생성', !!iid && one('SELECT count(*) n FROM evidence WHERE incident_id=?', iid).n === 1, `#${iid}`);
    for (const fmt of ['md', 'html']) {
      const body = await s.page.evaluate(u => fetch(u).then(r => r.text()), `/incidents/${iid}/report.${fmt}`);
      note('마스킹', `사건 보고서(${fmt})에 값이 없음`, body.length > 500 && !body.includes(secret), body.length + '자');
    }
    // "증거 원본 내보내기"는 이름 그대로 보호된 원본이다: 분석가 이상만, 내보낼 때마다 감사 기록
    const e0 = one("SELECT count(*) n FROM audit WHERE action='evidence.export'").n;
    const ej = await s.page.evaluate(u => fetch(u).then(r => r.text()), `/incidents/${iid}/evidence.json`);
    note('마스킹', '증거 원본 내보내기(JSON)는 원본 그대로이고 감사 기록이 한 건 늘어남', ej.includes(secret) && one("SELECT count(*) n FROM audit WHERE action='evidence.export'").n === e0 + 1);
    note('마스킹', '보호된 원본(증거 스냅샷)은 그대로 보관', (one('SELECT snapshot v FROM evidence WHERE incident_id=?', iid).v || '').includes(secret));
    await s.page.goto(`${base}/incidents/${iid}?tab=ai`);
    await submit(s.page, `form[action="/incidents/${iid}/analyze"]`);
    const an = await until(() => { const r = one('SELECT status, masked_count, error, sent_evidence, result FROM ai_analyses WHERE incident_id=? ORDER BY id DESC LIMIT 1', iid); return r.status && !['queued', 'running', 'pending'].includes(r.status) ? r : null; }, 180);
    note('마스킹', 'AI 분석 실제 요청: 보낸 내용에서 가려짐(가린 건수 기록), 응답에도 값 없음', !!an && an.masked_count >= 1 && !String(an.sent_evidence).includes(secret) && !String(an.result).includes(secret),
      an ? `${an.status} 가린 항목 ${an.masked_count}건 ${an.error || ''}` : '180초 안에 끝나지 않음');
    await closeAsTest(s, iid, '마스킹 확인');
  },

  // 지표 화면의 숫자를 사건 행에서 따로 계산해 맞춰 본다
  async met(s) {
    const dur = ms => { if (ms === null) return '-'; const x = Math.trunc(ms / 1000); return x >= 3600 ? `${Math.floor(x / 3600)}시간 ${Math.floor(x % 3600 / 60)}분` : x >= 60 ? `${Math.floor(x / 60)}분 ${x % 60}초` : `${x}초`; };
    const mean = a => a.length ? a.reduce((p, c) => p + c, 0) / a.length : null;
    const calc = () => {
      const rows = db('soc', 'SELECT id, status, created, first_event_ts, acked_at, closed_at FROM incidents WHERE created>=? AND is_test=0 AND ifnull(classification,\'\')!=\'test\'', Date.now() - 30 * 86400000);
      return { rows, exp: [dur(mean(rows.filter(r => r.first_event_ts !== null).map(r => r.created - r.first_event_ts))),
        dur(mean(rows.filter(r => r.acked_at !== null).map(r => r.acked_at - r.created))), dur(mean(rows.filter(r => r.closed_at !== null).map(r => r.closed_at - r.created)))] };
    };
    let c = calc();
    await s.page.goto(base + '/metrics?days=30');
    const kpi = await s.page.locator('.kpi').evaluateAll(els => els.map(e => e.innerText.replace(/\s+/g, ' ')));
    if (calc().rows.length !== c.rows.length) c = calc();
    for (const [i, k] of ['MTTD', 'MTTA', 'MTTR'].entries()) {
      const shown = (kpi.find(x => x.includes(k)) || '').split(k)[0].trim();
      note('SOC 지표', `${k}: 화면 = 사건 행에서 따로 계산한 평균`, shown === c.exp[i], `화면 "${shown}", 계산 "${c.exp[i]}" (사건 ${c.rows.length}건)`);
    }
    // 종료 시각이 감사 기록의 상태 변경 시각과 맞는지(지표의 원천이 사람의 실제 조작인지)
    const closed = c.rows.filter(r => r.closed_at !== null).slice(-5);
    const off = closed.filter(r => { const a = db('soc', "SELECT ts FROM audit WHERE action='incident.status' AND target=? ORDER BY ts", String(r.id)); return !a.some(x => Math.abs(x.ts - r.closed_at) < 2000); });
    note('SOC 지표', `최근 종료 사건 ${closed.length}건의 종료 시각 = 감사 기록의 상태 변경 시각(±2초)`, closed.length > 0 && off.length === 0, off.map(r => '#' + r.id).join(' '));
    await s.page.screenshot({ path: `${out}/metrics.png` });
  },

  // 실시간 화면: 새 로그가 새로 고침 없이 올라오고, 일시정지 중에는 멈췄다가 다시 시작하면 이어지는가
  async live(s) {
    const tag = () => 'HNSOC-S4-LIVE-' + crypto.randomBytes(3).toString('hex');
    const seen = m => s.page.locator('#live tbody').innerText().then(t => t.includes(m));
    await s.page.goto(base + '/live');
    await sleep(4000);
    const m1 = tag(); sh('logger', ['-t', 'hnsoc-s4', m1 + ' live check 1']);
    const t1 = Date.now();
    note('실시간 이벤트', '새 로그가 새로 고침 없이 화면에 올라옴', await until(() => seen(m1), 30), `${Math.round((Date.now() - t1) / 1000)}초`);
    await s.page.locator('#live-pause').click();
    const m2 = tag(); sh('logger', ['-t', 'hnsoc-s4', m2 + ' live check 2']);
    await until(() => db('events', "SELECT 1 x FROM events WHERE message LIKE ? LIMIT 1", `%${m2}%`)[0], 30);
    await sleep(8000);
    note('실시간 이벤트', '일시정지 중에는 반입된 로그가 화면에 올라오지 않음', !(await seen(m2)), await text(s, '#live-stat'));
    await s.page.locator('#live-pause').click();
    note('실시간 이벤트', '다시 시작하면 밀린 로그가 올라옴', await until(() => seen(m2), 20));
    note('실시간 이벤트', '지연 표시가 있음', /\d|지연|lag/i.test(await text(s, '#live-stat')), await text(s, '#live-stat'));
    await s.page.screenshot({ path: `${out}/live.png` });
  },

  // Manager를 실제로 멈췄을 때 엔진 상태와 개요가 그대로 알리고, 다시 켜면 돌아오는가
  async mgr(s) {
    const api = () => s.page.evaluate(() => fetch('/api/health').then(r => r.json()).then(j => j.manager.status + (j.manager.error ? ' / ' + String(j.manager.error).slice(0, 80) : '')).catch(e => 'fetch 실패'));
    const ok0 = await api();
    if (!note('엔진 상태', 'Manager가 켜진 상태에서 시작', /^(ok|up|active|connected)/i.test(ok0), ok0)) return;
    const t0 = Date.now();
    sh('sudo', ['-n', 'systemctl', 'stop', 'wazuh-manager']);
    try {
      const down = await until(async () => { const v = await api(); return v.split(' ')[0] !== ok0.split(' ')[0] ? v : null; }, 90);
      note('엔진 상태', 'Manager 정지가 상태 API에 나타남', !!down, `${down} (${Math.round((Date.now() - t0) / 1000)}초 뒤)`);
      await s.page.goto(base + '/health');
      const t = await text(s);
      note('엔진 상태', '엔진 상태 화면이 정지를 알림', /중지|정지|응답 없음|down|연결 실패|오류|장애/i.test(t), (t.match(/.{0,40}(중지|정지|응답 없음|down|연결 실패|오류|장애).{0,60}/i) || [''])[0]);
      await s.page.screenshot({ path: `${out}/health-manager-down.png` });
      await s.page.goto(base + '/');
      const o = await text(s);
      note('엔진 상태', '보안 개요의 수집 이상 목록과 상단 표시에도 나타남', /수집 이상[^]*Wazuh Manager API 응답 없음/.test(o), (o.match(/수집 이상.{0,90}/) || ['문구 없음'])[0]);
      await s.page.screenshot({ path: `${out}/overview-manager-down.png` });
    } finally {
      sh('sudo', ['-n', 'systemctl', 'start', 'wazuh-manager']);
    }
    await s.page.goto(base + '/health');
    const back = await until(async () => { const v = await api(); return v.split(' ')[0] === ok0.split(' ')[0] ? v : null; }, 120);
    note('엔진 상태', '다시 켜면 정상으로 돌아옴', !!back, `${back} (정지 ${Math.round((Date.now() - t0) / 1000)}초)`);
    const ag = await until(() => { const l = sh('sudo', ['-n', '/var/ossec/bin/agent_control', '-l'], true); return /ID: 001.*Active/.test(l) && /ID: 002.*Active/.test(l) ? l : null; }, 180);
    note('엔진 상태', '에이전트 2대가 다시 Active', !!ag, '');
  },

  // MITRE 화면의 전술·기법과 경보 수를 경보 원문에서 따로 집계해 맞춰 본다(관측된 것만 나오는가)
  async mitre(s) {
    // 기법이 속한 전술은 Manager의 ATT&CK DB에서 직접 읽는다(콘솔은 API로 읽는다). 모르는 기법은 경보에 적힌 전술 모두에 둔다
    const own = {};
    for (const r of JSON.parse(sh('sudo', ['-n', 'python3', '-c', "import sqlite3,json; c=sqlite3.connect('file:/var/ossec/var/db/mitre.db?mode=ro',uri=True); print(json.dumps(c.execute(\"SELECT r.external_id, t.name FROM phase p JOIN tactic t ON t.id=p.tactic_id JOIN reference r ON r.id=p.tech_id WHERE r.source='mitre-attack'\").fetchall()))"]))) (own[r[0]] = own[r[0]] || []).push(r[1]);
    const calc = () => {
      const exp = {};
      for (const r of db('events', "SELECT mitre, count(*) n FROM events WHERE kind='alert' AND test=0 AND mitre IS NOT NULL AND ts>=? GROUP BY mitre", Date.now() - 7 * 86400000)) {
        const m = JSON.parse(r.mitre);
        const tacs = m.tactic && m.tactic.length ? m.tactic : ['(전술 미지정)'], mine = id => tacs.filter(t => (own[id] || []).includes(t));
        for (const id of m.id || []) for (const tac of (mine(id).length ? mine(id) : tacs)) exp[`${tac}|${id}`] = (exp[`${tac}|${id}`] || 0) + r.n;
      }
      return exp;
    };
    const exp = calc();
    await s.page.goto(base + '/mitre?days=7');
    const shown = Object.fromEntries(await s.page.locator('.matrix section').evaluateAll(secs => secs.flatMap(sec => [...sec.querySelectorAll('.tech')].map(e =>
      [`${sec.querySelector('h3').innerText.trim()}|${e.querySelector('b').innerText.trim()}`, Number((e.querySelector('.hint').innerText.match(/\d+/) || [0])[0])]))));
    const ek = Object.keys(exp).sort(), sk = Object.keys(shown).sort();
    note('MITRE', `화면의 전술·기법 ${sk.length}쌍 = 경보 원문에서 따로 집계한 ${ek.length}쌍(관측된 것만)`, sk.length > 0 && JSON.stringify(ek) === JSON.stringify(sk), ek.filter(k => !sk.includes(k)).concat(sk.filter(k => !ek.includes(k))).join(', '));
    // 이 점검의 sudo 호출도 경보(T1548.003)를 만들기 때문에 화면을 연 뒤의 값까지를 허용 범위로 둔다
    const after = calc(), off = sk.filter(k => shown[k] < exp[k] || shown[k] > (after[k] || 0));
    note('MITRE', '기법별 경보 수가 집계와 같음', off.length === 0, off.map(k => `${k} 화면 ${shown[k]} 집계 ${exp[k]}~${after[k]}`).join(', ') || `예: ${sk[0]} ${shown[sk[0]]}건`);
    await s.page.screenshot({ path: `${out}/mitre.png` });
  },

  // 엔터티 관계: 열린 사건의 증거 원문에서 따로 뽑은 호스트·IP·사용자가 화면에 다 있고, 없는 것은 그리지 않는가
  async ent(s) {
    const exp = new Set();
    const incs = db('soc', "SELECT id FROM incidents WHERE status!='closed' AND is_test=0 ORDER BY risk_score DESC LIMIT 12").map(r => r.id);
    for (const iid of incs) for (const e of db('soc', 'SELECT snapshot FROM evidence WHERE incident_id=?', iid)) {
      const j = JSON.parse(e.snapshot), d = j.data || {}, w = (d.win || {}).eventdata || {}, ag = j.agent || {};
      const dev = ag.id === '000' && /^\d+\.\d+\.\d+\.\d+$/.test(j.location || '') ? j.location : null;   // Syslog 장비는 보낸 주소가 자산
      for (const [t, v] of [['host', dev || ag.name], ['ip', d.srcip || d.src_ip || w.ipAddress], ['ip', d.dstip || d.dest_ip], ['user', d.dstuser], ['user', d.srcuser], ['user', w.targetUserName]])
        if (v && v !== '-') exp.add(`${t}:${v}`);
    }
    await s.page.goto(base + '/entities');
    const shown = new Set(await s.page.locator('svg.graph a:not(.incident)').evaluateAll(a => a.map(x => x.getAttribute('class') + ':' + x.querySelector('title').textContent)));
    // 유형마다 24개까지 그리고 뺀 수를 화면에 적는다: 그린 수 + 적은 수 = 따로 뽑은 수
    const left = (await s.page.locator('#left-out').allTextContents()).join('');
    const missing = ['host', 'user', 'ip'].filter((t, i) => { const of = set => [...set].filter(k => k.startsWith(t + ':')).length, said = +((left.match([/호스트 (\d+)/, /사용자 (\d+)/, /IP (\d+)/][i]) || [0, 0])[1]); return of(shown) + said !== of(exp) || of(shown) < Math.min(24, of(exp)); }), extra = [...shown].filter(k => !exp.has(k));
    note('엔터티 관계', `열린 사건 ${incs.length}건의 증거에서 따로 뽑은 엔터티 ${exp.size}개가 화면에 있거나 뺀 수로 적혀 있음`, exp.size > 0 && missing.length === 0, missing.join(', '));
    note('엔터티 관계', '증거에 없는 엔터티는 그리지 않음', extra.length === 0, extra.join(', '));
    note('엔터티 관계', '"동시 발생이지 인과가 아님" 안내', /인과/.test(await text(s)));
    await s.page.screenshot({ path: `${out}/entities.png`, fullPage: true });
  },

  // AI Monitoring: 켜 두면 조건에 맞는 새 사건을 스스로 분석하고(실제 AI 요청), 대응은 하지 않는가. 끝나면 설정을 원래대로
  async mon(s) {
    const before = JSON.parse(one("SELECT value v FROM settings WHERE key='ai'").v);
    const setMon = async (on, lvl) => {
      await s.page.goto(base + '/ai/provider');
      const f = s.page.locator('form[action="/ai/provider"]');
      await f.locator('[name=monitoring]').setChecked(!!on);
      await f.locator('[name=monitoring_min_level]').fill(String(lvl));
      await Promise.all([s.page.waitForNavigation(), f.locator('button').last().click()]);
      return JSON.parse(one("SELECT value v FROM settings WHERE key='ai'").v);
    };
    const key = 'user:000/root';
    for (const r of db('soc', "SELECT id FROM incidents WHERE corr_key=? AND status!='closed'", key)) await closeAsTest(s, r.id, '같은 계정의 새 사건을 만들기 위해 종료');
    try {
      const on = await setMon(true, 5);
      note('AI Monitoring', '화면에서 켜기(기준 level 5) → 설정 저장', on.monitoring === true && on.monitoring_min_level === 5 && on.provider === before.provider, JSON.stringify({ m: on.monitoring, l: on.monitoring_min_level }));
      const t0 = Date.now() - 3000, runs0 = one('SELECT count(*) n FROM playbook_runs').n;
      sh('bash', ['-c', "for i in 1 2 3 4; do printf 'hnsoc-s4-wrong\\n' | script -qec 'su root -c true' /dev/null >/dev/null 2>&1; done; sudo -n true"], true);
      const inc = await until(() => { const r = one('SELECT id, status FROM incidents WHERE corr_key=? AND created>=?', key, t0); return r.id ? r : null; }, 90);
      if (!note('AI Monitoring', '실제 su 실패 4회 뒤 root 세션 → 새 사건', !!inc, inc ? '#' + inc.id : '90초 안에 없음')) return;
      const an = await until(() => { const r = one("SELECT id, mode, requested_by, status, error, invalid_refs FROM ai_analyses WHERE incident_id=? ORDER BY id DESC LIMIT 1", inc.id); return r.id && !['queued', 'running', 'pending'].includes(r.status) ? r : null; }, 200);
      note('AI Monitoring', '사람이 누르지 않아도 분석이 예약되고 끝남(mode=monitoring, 요청자 automation)', !!an && an.mode === 'monitoring' && an.requested_by === 'automation' && an.status === 'done' && !an.error, JSON.stringify(an));
      const au = one("SELECT actor_type, actor FROM audit WHERE action='ai.request' AND ts>=? ORDER BY id DESC LIMIT 1", t0);
      note('AI Monitoring', '감사 기록에 자동화의 요청으로 남음', au.actor_type === 'automation', JSON.stringify(au));
      const ar = db('soc', "SELECT playbook, requested_by FROM playbook_runs WHERE incident_id=?", inc.id);
      // 사건이 생기면 증거 보강 플레이북(pb-enrich-notify)은 원래 자동으로 돈다. 그것 말고 상태를 바꾸는 대응이 없어야 한다
      const blocks = one("SELECT count(*) n FROM playbook_runs WHERE created>=? AND playbook NOT IN ('pb-enrich-notify')", t0).n;
      note('AI Monitoring', '분석 결과로 차단 같은 대응이 실행되지 않음(사건 상태도 그대로)', blocks === 0 && !ar.some(r => /block/.test(r.playbook)) && one('SELECT status v FROM incidents WHERE id=?', inc.id).v === inc.status, JSON.stringify(ar));
      await s.page.goto(`${base}/incidents/${inc.id}?tab=ai`);
      const at = await text(s);
      note('AI Monitoring', '사건 화면에 자동 분석(monitoring · automation)과 근거 버튼이 보임', /monitoring/.test(at) && /automation/.test(at) && await s.page.locator('main button.cite[data-evidence]').count() > 0, '');
      await s.page.screenshot({ path: `${out}/ai-monitoring.png` });
      await closeAsTest(s, inc.id, 'AI Monitoring 확인');
      // 닫은 뒤의 root 세션 한 번이 창에 남은 옛 실패 때문에 같은 사건을 다시 열지 않는가(STEP 04에서 고친 것)
      const tc = Date.now();
      sh('sudo', ['-n', 'true']);
      await sleep(25000);
      const re = db('soc', 'SELECT id, corr_rule FROM incidents WHERE corr_key=? AND created>=?', key, tc);
      note('상관분석', '사건을 닫은 직후의 성공 한 번으로 같은 사건이 다시 생기지 않음', re.length === 0, JSON.stringify(re));
    } finally {
      const back = await setMon(before.monitoring, before.monitoring_min_level || 10);
      note('AI Monitoring', '정리: 설정을 원래대로', back.monitoring === !!before.monitoring && back.monitoring_min_level === (before.monitoring_min_level || 10) && back.provider === before.provider, JSON.stringify({ m: back.monitoring, l: back.monitoring_min_level }));
    }
  },

  // 학습 센터·실습 랩: 본문이 가리키는 화면이 모두 열리고, 실습 전제 조건 표시가 실제 상태와 같은가
  async learn(s) {
    for (const p of ['/learn', '/lab']) {
      await s.page.goto(base + p);
      const hrefs = [...new Set(await s.page.locator('main a[href^="/"]').evaluateAll(a => a.map(x => x.getAttribute('href'))))];
      const bad = [];
      for (const h of hrefs) { const st = await s.page.evaluate(u => fetch(u).then(r => r.status), h); if (st !== 200) bad.push(`${h} ${st}`); }
      note('학습 센터', `${p}: 본문 링크 ${hrefs.length}개가 모두 열림`, hrefs.length > 0 && bad.length === 0, bad.join(', '));
    }
    const rows = await s.page.locator('main table.grid').first().locator('tr').evaluateAll(trs => trs.map(t => t.innerText.replace(/\s+/g, ' ')));
    const l = sh('sudo', ['-n', '/var/ossec/bin/agent_control', '-l']);
    const real = { 'Windows 에이전트 연결됨': /ID: 002.*Active/.test(l), '별도 에이전트 연결됨': (l.match(/ID: 00[1-9].*Active/g) || []).length > 0,
      'Wazuh Manager 데몬': sh('systemctl', ['is-active', 'wazuh-manager'], true).trim() === 'active', 'hnsoc-ingest가': sh('systemctl', ['is-active', 'hnsoc-ingest'], true).trim() === 'active' };
    for (const [k, v] of Object.entries(real)) {
      const row = rows.find(r => r.includes(k)) || '';
      note('학습 센터', `실습 랩 전제 조건 "${k}…" 표시 = 실제 상태(${v ? '있음' : '없음'})`, !!row && row.startsWith(v ? '준비됨' : '없음'), row);
    }
    await s.page.screenshot({ path: `${out}/lab.png` });
  },
};

(async () => {
  fs.mkdirSync(out, { recursive: true });
  let s = await session({ width: 1500, height: 900 });
  s.page.on('dialog', d => d.accept());
  for (const k of only) {
    console.log(`\n== ${k}`);
    try {
      if (await steps[k](s)) { await s.browser.close().catch(() => {}); s = await session({ width: 1500, height: 900 }); s.page.on('dialog', d => d.accept()); }
    } catch (e) { note(k, '점검 스크립트 오류', false, e.message.split('\n')[0]); }
  }
  fs.appendFileSync(`${out}/step04-results.tsv`, results.map(r => r.join('\t')).join('\n') + '\n');
  const fail = results.filter(r => r[0] === 'FAIL').length;
  console.log(`\n확인 ${results.length}건: 통과 ${results.length - fail}, 실패 ${fail}`);
  await s.browser.close();
  sh('sudo', ['-n', 'systemctl', 'start', 'wazuh-manager'], true);
})().catch(e => { console.error(e); process.exit(1); });
