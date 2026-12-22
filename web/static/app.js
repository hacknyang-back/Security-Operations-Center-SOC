// HackNyang SOC Sentinel — 최소 JS: 이벤트 상세 서랍, 실시간 모니터, 진행 중 화면 자동 갱신, 표 정렬·찾기, 키보드 단축키.
// 프레임워크·빌드 없음. 화면에 나가는 문자열은 T()로 감싼다(영어 사전은 base.html의 #i18n 블록).
(function () {
  const $ = (s, el) => (el || document).querySelector(s);
  const $$ = (s, el) => [...(el || document).querySelectorAll(s)];
  const dict = JSON.parse(($('#i18n') || {}).textContent || '{}');
  const T = s => dict[s] || s;
  const csrf = ($('meta[name=csrf]') || {}).content;
  const drawer = $('#drawer'), body = $('#drawer-body');
  const el = (tag, attrs, ...kids) => {
    const n = document.createElement(tag);
    for (const k in attrs || {}) attrs[k] != null && n.setAttribute(k, attrs[k]);
    kids.flat().forEach(k => k != null && k !== false && n.append(k));
    return n;
  };
  const fmt = ms => ms ? new Date(ms).toLocaleString('sv-SE', { timeZone: document.body.dataset.tz || undefined }) : '-';
  const kindName = k => k === 'alert' ? T('경보') : T('이벤트');

  // 화면 갱신과 상세가 함께 쓰는 조회. 세션이 끝났으면 오류 글자 대신 로그인으로 보낸다.
  async function getJSON(url) {
    const r = await fetch(url);
    if (r.status === 401) { location.href = '/login'; throw new Error(T('세션이 끝났습니다')); }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || 'HTTP ' + r.status);
    return d;
  }

  // ---- 서랍: 연 곳을 기억했다가 닫을 때 초점을 돌려준다 ----
  let opener = null, viaRow = false, asked = 0;
  function showDrawer(row) {
    // 서랍 안의 버튼으로 내용을 바꾸면 그 버튼이 사라져 초점이 body로 간다. 그때는 처음 연 곳을 그대로 둔다
    const at = document.activeElement;
    if (drawer.hidden || at !== document.body && !drawer.contains(at)) opener = at;
    viaRow = !!row;
    drawer.hidden = false;
    $('.close', drawer).focus();
  }
  function hideDrawer() {
    asked++;                                   // 아직 오는 중인 답이 서랍을 다시 열지 않게
    if (drawer.hidden) return;
    drawer.hidden = true;
    for (const to of [viaRow && cur(), opener]) {   // 행에서 열었으면 지금 행으로(j·k로 옮겨 다녔을 수 있다), 아니면 연 버튼으로
      if (to && to.isConnected) to.focus({ preventScroll: true });
      if (to && document.activeElement === to) break;
    }
    opener = null;
  }

  async function openEvent(uid, evidence, original) {
    const url = (evidence ? '/api/evidence/' + evidence : '/api/events/' + encodeURIComponent(uid)) + (original ? '?original=1' : '');
    const mine = ++asked;
    let d, failed;
    try { d = await getJSON(url); } catch (err) { failed = err; }
    if (mine !== asked) return;                // 그사이 다른 행을 열었거나 닫았다: 늦게 온 답을 보여 주지 않는다
    body.replaceChildren();
    if (failed) { body.append(el('p', { class: 'err', role: 'alert' }, T('조회 실패') + ': ' + failed.message)); showDrawer(true); return; }
    const pv = (label, key, val) => val ? el('a', { class: 'btn', href: '/explorer?' + new URLSearchParams({ [key]: val, range: '24h' }) }, label + ' ' + val) : null;
    body.append(
      el('h2', {}, d.say || d.rule_desc || (d.kind === 'alert' ? T('경보') : T('규칙이 붙지 않은 이벤트'))),
      el('p', { class: 'meta' }, evidence ? `${T('증거')} E${d.evidence_id} · ` : '', kindName(d.kind),
        d.rule_id ? [' · ', el('span', { class: 'mono' }, `rule ${d.rule_id}`), ` · level ${d.rule_level}`] : null,
        d.say && d.rule_desc ? ' · ' + d.rule_desc : null),
      evidence ? el('p', {}, el('span', { class: 'lab ' + (d.integrity_ok ? 'ok' : 'failed') }, d.integrity_ok ? T('해시 일치') : T('해시 불일치')), ' SHA-256 ', el('code', {}, d.sha256)) : '',
      el('p', { class: 'hint' }, original ? T('보호된 원본을 보고 있습니다(조회가 감사 로그에 기록됨).') : `${T('마스킹 사본')} (${T('가려진 항목')} ${d.masked}). `,
        original ? null : el('button', { 'data-original': evidence ? 'e' + evidence : uid }, T('마스킹 없이 보기'))),
      el('dl', { class: 'kv' },
        ...[[T('Manager 처리 시각'), fmt(d.ts)], [T('원본 발생 시각(원문)'), d.orig_ts], [T('SOC 반입 시각'), fmt(d.ingested_at)],
            [T('자산'), `${d.agent_name || '-'} (${d.agent_id || '-'})`], [T('출발지 → 목적지'), `${d.src_ip || '-'} → ${d.dst_ip || '-'}`],
            [T('사용자'), d.user], [T('디코더 / 프로그램'), `${d.decoder || '-'} / ${d.program || '-'}`], [T('위치(location)'), d.location],
            ['MITRE', d.mitre ? (d.mitre.id || []).map((id, i) => `${id} ${(d.mitre.technique || [])[i] || ''}`).join(', ') : null],
            ['uid', d.uid], evidence ? [T('연결 메모'), d.note] : null].filter(Boolean).flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v || '-')])),
      el('div', { class: 'pivots' }, pv(T('자산'), 'agent', d.agent_id), pv('IP', 'ip', d.src_ip), pv(T('사용자'), 'user', d.user), pv(T('규칙'), 'rule', d.rule_id),
        d.kind === 'alert' ? (d.related_event ? el('button', { 'data-uid': d.related_event, class: 'btn' }, T('원본 이벤트(archives) 보기'))
          : el('span', { class: 'lab warn' }, T('원본 이벤트 연결 불확실'))) : null),
      el('details', { class: 'raw' }, el('summary', {}, T('원본 로그 보기')),
        el('h3', {}, T('메시지 (full_log)')), el('pre', {}, d.message || '-'),
        el('h3', {}, T('원본 Wazuh JSON')), el('pre', {}, JSON.stringify(d.raw, null, 2))));
    const slot = $('#drawer-actions-tpl');
    if (slot) { const f = slot.content.cloneNode(true); f.querySelectorAll('[name=uid]').forEach(i => i.value = d.uid); body.append(f); }
    showDrawer(true);
  }

  // ---- 목록의 현재 행(키보드 j/k, 클릭) ----
  const rows = () => $$('main table.grid tbody tr').filter(r => r.offsetParent);
  const cur = () => $('main tr.cur');
  function setCur(r, show) {
    $$('tr.cur, tr.sel').forEach(x => x.classList.remove('cur', 'sel'));
    if (!r) return;
    r.classList.add('cur');
    r.scrollIntoView({ block: 'nearest' });
    if (show || !drawer.hidden) openRow(r, true);
  }
  function openRow(r, drawerOnly) {
    if (r.dataset.uid) { r.classList.add('sel'); openEvent(r.dataset.uid); }
    else if (r.dataset.evidence) openEvent(null, r.dataset.evidence);
    else if (!drawerOnly) { const a = $('a.what[href], td a[href]', r); if (a) location.href = a.href; }
  }

  document.addEventListener('click', e => {
    if (e.target.closest('[data-close]')) { hideDrawer(); return; }
    const nav = e.target.closest('.nav-toggle');
    if (nav) { nav.setAttribute('aria-expanded', nav.getAttribute('aria-expanded') !== 'true'); return; }
    if (e.target.closest('[data-keys]')) { showKeys(); return; }
    const o = e.target.closest('[data-original]');
    if (o) { const v = o.dataset.original; v[0] === 'e' && /^e\d+$/.test(v) ? openEvent(null, v.slice(1), true) : openEvent(v, null, true); return; }
    const th = e.target.closest('table.sortable thead th');
    if (th) { sortBy(th); return; }
    const c = e.target.closest('[data-evidence]');
    if (c && !e.target.closest('a, input')) { openEvent(null, c.dataset.evidence); return; }
    if (e.target.closest('a, button:not([data-uid]), input, select, label')) return;
    const t = e.target.closest('[data-uid]');
    if (t) { t.tagName === 'TR' ? setCur(t, true) : openEvent(t.dataset.uid); }
  });
  document.addEventListener('submit', e => {
    const msg = e.target.dataset.confirm;
    if (msg && !confirm(msg)) e.preventDefault();
  });

  // ---- 키보드 단축키 ----
  const GO = { o: '/', a: '/alerts', i: '/incidents', e: '/explorer', l: '/live', r: '/runs', h: '/health', s: '/sources' };
  const KEYS = [['/', T('전체 로그 검색으로 이동')], ['j  k', T('목록에서 아래·위 행으로')], ['Enter', T('현재 행 열기(상세 서랍 또는 상세 화면)')],
    ['x', T('현재 행 선택·해제')], ['f', T('이 표에서 찾기')], ['[  ]', T('이전·다음 탭')], ['g o', T('보안 개요')], ['g a', T('경보 센터')], ['g i', T('사건 센터')],
    ['g e', T('로그 탐색')], ['g l', T('실시간 이벤트')], ['g r', T('대응 실행')], ['g s', T('데이터 소스')], ['g h', T('엔진 상태')], ['Esc', T('서랍 닫기 · 입력에서 나가기')], ['?', T('이 도움말')]];
  function showKeys() {
    asked++;
    body.replaceChildren(el('h2', {}, T('키보드 단축키')), el('dl', { class: 'kv keys' }, ...KEYS.flatMap(([k, v]) => [el('dt', {}, el('kbd', {}, k)), el('dd', {}, v)])));
    showDrawer();
  }
  let gAt = 0;
  document.addEventListener('keydown', e => {
    const typing = e.target.matches('input, textarea, select, [contenteditable]');
    if (e.key === 'Escape') { if (typing) e.target.blur(); else if (drawer) hideDrawer(); return; }   // 아직 열리지 않았어도 부른다: 오는 중인 답을 버린다
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('table.sortable thead th')) { e.preventDefault(); sortBy(e.target); return; }
    if ((e.key === 'ArrowLeft' || e.key === 'ArrowRight') && e.target.closest('svg.hist')) {
      const bars = $$('a', e.target.closest('svg.hist')), to = bars[bars.indexOf(e.target.closest('a')) + (e.key === 'ArrowRight' ? 1 : -1)];
      if (to) { e.preventDefault(); bars.forEach(b => b.setAttribute('tabindex', b === to ? 0 : -1)); to.focus(); }
      return;
    }
    if (e.key === 'Enter') {
      const r = e.target.matches('tr') ? e.target : (e.target.closest('a, button, summary') ? null : cur());
      if (r) { e.preventDefault(); const inDrawer = r.dataset.uid || r.dataset.evidence; setCur(r, !!inDrawer); if (!inDrawer) openRow(r); }
      return;
    }
    if (Date.now() - gAt < 1500 && GO[e.key]) { location.href = GO[e.key]; return; }
    gAt = 0;
    const list = rows(), i = list.indexOf(cur());
    switch (e.key) {
      case 'g': gAt = Date.now(); break;
      case '/': e.preventDefault(); $('.gsearch input').focus(); break;
      case 'j': if (list.length) setCur(list[Math.min(i + 1, list.length - 1)]); break;
      case 'k': if (list.length) setCur(list[Math.max(i - 1, 0)]); break;
      case 'x': { const b = cur() && $('input[type=checkbox]', cur()); if (b) b.click(); break; }
      case 'f': { const f = $('main input.tfilter'); if (f) { e.preventDefault(); f.focus(); } break; }
      case '[': case ']': {
        const tabs = $$('main nav.tabs a'), at = tabs.findIndex(a => a.getAttribute('aria-current') === 'page');
        const to = tabs[at + (e.key === ']' ? 1 : -1)];
        if (at >= 0 && to) location.href = to.href;
        break;
      }
      case '?': showKeys(); break;
    }
  });

  // ---- 표: 머리글을 눌러 정렬, 행이 많으면 찾기 상자 ----
  // 서버가 페이지를 나누는 목록(data-uid 행, data-nosort)은 빼고, 화면에 다 나온 표만 다룬다.
  const cellAt = (tr, col) => { let n = 0; for (const td of tr.cells) { if (col < n + td.colSpan) return td; n += td.colSpan; } return null; };
  const val = td => td ? (td.dataset.v != null ? td.dataset.v : td.innerText.trim()) : '';
  const num = s => /^-?[\d,.]+\s*(%|건|초|분|ms|MiB|GiB|B)?$/.test(s) ? parseFloat(s.replace(/,/g, '')) : NaN;
  function sortBy(th) {
    const table = th.closest('table'), col = [...th.parentNode.cells].slice(0, th.cellIndex).reduce((n, c) => n + c.colSpan, 0);
    const dir = th.getAttribute('aria-sort') === 'ascending' ? -1 : 1;
    $$('thead th', table).forEach(x => x.removeAttribute('aria-sort'));
    th.setAttribute('aria-sort', dir > 0 ? 'ascending' : 'descending');
    for (const tb of table.tBodies) {
      const list = [...tb.rows].map(r => [val(cellAt(r, col)), r]);
      const numeric = list.every(([v]) => v === '' || v === '-' || !isNaN(num(v)));
      list.sort(([a], [b]) => dir * (numeric ? (num(a) || 0) - (num(b) || 0) : a.localeCompare(b, undefined, { numeric: true })));
      tb.append(...list.map(x => x[1]));
    }
  }
  function initTables(root) {
    for (const t of $$('table.grid', root)) {
      if (!t.tHead || t.dataset.nosort != null || $('tr[data-uid]', t) || t.classList.contains('sortable')) continue;
      const n = [...t.tBodies].reduce((s, b) => s + b.rows.length, 0);
      if (n < 2) continue;
      t.classList.add('sortable');
      $$('thead th', t).forEach(th => { if (th.innerText.trim()) { th.tabIndex = 0; th.title = T('눌러서 정렬'); } });
      if (n < 8) continue;
      const count = el('span', { class: 'hint' }, `${n}`);
      const box = el('input', { type: 'search', class: 'tfilter', placeholder: T('이 표에서 찾기'), 'aria-label': T('이 표에서 찾기') });
      box.addEventListener('input', () => {
        const q = box.value.trim().toLowerCase(); let shown = 0;
        for (const tb of t.tBodies) for (const r of tb.rows) { r.hidden = !!q && !r.innerText.toLowerCase().includes(q); shown += !r.hidden; }
        count.textContent = q ? `${shown} / ${n}` : `${n}`;
      });
      t.before(el('div', { class: 'tfind' }, box, count));
    }
  }
  // 막대 49개가 저마다 Tab을 차지하면 키보드로 표까지 가기 어렵다: 막대 전체를 Tab 한 번으로 치고 안에서는 ← →로 옮긴다
  function initBars(root) { for (const s of $$('svg.hist', root)) $$('a', s).forEach((a, i, all) => a.setAttribute('tabindex', i === all.length - 1 ? 0 : -1)); }
  initTables(document);
  initBars(document);
  // 좁은 화면의 메뉴는 접어 둔다(스크립트가 없으면 펼친 채로 남는다)
  if ($('.nav-toggle') && matchMedia('(max-width: 860px)').matches) $('.nav-toggle').setAttribute('aria-expanded', 'false');

  // ---- 진행 중인 화면(대응 실행, AI 분석)은 스스로 갱신한다. 입력 중이거나 탭이 가려져 있으면 건너뛴다 ----
  (function poll() {
    const mark = $('main [data-refresh]');
    if (!mark) return;
    setTimeout(async () => {
      const busy = document.hidden || (document.activeElement && document.activeElement.matches('main input, main textarea, main select'));
      if (!busy) {
        try {
          const r = await fetch(location.href);
          if (r.redirected && new URL(r.url).pathname === '/login') { location.href = '/login'; return; }
          const next = r.ok && new DOMParser().parseFromString(await r.text(), 'text/html').querySelector('main');
          if (next) { $('main').replaceWith(next); initTables(next); initBars(next); }
        } catch (err) { /* 다음 주기에 다시 시도 */ }
      }
      poll();
    }, (+mark.dataset.refresh || 3) * 1000);
  })();

  // ---- 실시간 이벤트 모니터: 주기 조회 + 일시정지 ----
  const live = $('#live');
  if (live) {
    let paused = false, last = 0, turn = 0;
    const tbody = $('tbody', live), stat = $('#live-stat'), btn = $('#live-pause');
    btn.addEventListener('click', () => { paused = !paused; btn.textContent = paused ? btn.dataset.resume : btn.dataset.pause; });
    async function tick() {
      if (!paused && !document.hidden) {
        const mine = turn;
        try {
          const q = new URLSearchParams(new FormData($('#live-form'))); q.set('after', last);
          const d = await getJSON('/api/live?' + q);
          if (mine !== turn) { setTimeout(tick, 0); return; }   // 기다리는 동안 조건이 바뀌었다: 옛 조건의 행을 섞지 않는다
          if (d.skipped) tbody.prepend(el('tr', { class: 'gap' }, el('td', { colspan: 5 }, `${d.skipped.toLocaleString()} ${T('건은 한 번에 다 보여 줄 수 없어 건너뛰었습니다. 전체는 로그 탐색에서 봅니다.')}`)));
          for (const r of d.rows) {
            tbody.prepend(el('tr', { 'data-uid': r.uid, tabindex: 0 }, el('td', { class: 'num' }, fmt(r.ts)),
              el('td', {}, el('span', { class: 'kind ' + r.kind }, kindName(r.kind))),
              el('td', {}, r.rule_level != null && r.rule_id ? el('span', { class: 'sev ' + r.sev }, r.rule_level) : ''),
              el('td', {}, r.agent_name || ''),
              el('td', { class: 'msg' }, r.say ? [el('span', { class: 'what' }, r.say), el('span', { class: 'ident', 'data-raw': '' }, el('span', { class: 'mono' }, 'rule ' + r.rule_id), ' · ' + (r.message || ''))]
                : el('code', {}, (r.rule_desc ? r.rule_id + ' ' + r.rule_desc + ' — ' : '') + (r.message || '')))));
          }
          while (tbody.children.length > 300) tbody.lastChild.remove();
          last = d.last;
          stat.setAttribute('aria-live', 'off');               // 3초마다 바뀌는 숫자는 소리 내어 읽지 않는다. 실패만 알린다
          stat.textContent = `${T('반입 지연')} ${d.lag_s == null ? '-' : d.lag_s + T('초')} · ${T('반입 대기')} ${d.lag_bytes} B · ${fmt(Date.now()).slice(11)}`;
        } catch (err) { stat.setAttribute('aria-live', 'polite'); stat.textContent = T('조회 실패') + ': ' + err.message; }
      }
      setTimeout(tick, 3000);
    }
    $('#live-form').addEventListener('change', () => { turn++; last = 0; tbody.replaceChildren(); });
    tick();
  }
  // 메뉴 묶음: 여닫은 상태를 브라우저에 기억한다. 지금 화면이 든 묶음은 서버가 연 그대로 둔다.
  document.querySelectorAll('.side details').forEach(d => {
    const k = 'hnsoc-nav' + d.dataset.g;
    try {
      const v = localStorage.getItem(k);
      if (v !== null && !d.querySelector('[aria-current]')) d.open = v === '1';
      d.addEventListener('toggle', () => localStorage.setItem(k, d.open ? '1' : '0'));
    } catch (e) { /* 저장소를 못 쓰는 브라우저: 서버가 정한 기본 상태로 동작 */ }
  });
  window.hnsoc = { csrf };
})();
