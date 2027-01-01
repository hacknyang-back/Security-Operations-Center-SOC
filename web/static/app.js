// HackNyang SOC Sentinel — 최소 JS: 메뉴 틀의 움직임, 이벤트 상세 서랍, 실시간 모니터, 진행 중 화면 자동 갱신, 표 정렬·찾기, 키보드 단축키.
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
  const pending = new Map();
  function getJSON(url) {
    if (!pending.has(url)) pending.set(url, readJSON(url).finally(() => pending.delete(url)));
    return pending.get(url);
  }
  async function readJSON(url) {
    let r;
    try { r = await fetch(url, {signal: AbortSignal.timeout(30000)}); }
    catch (e) { throw new Error(e.name === 'TimeoutError' ? T('응답 시간 초과') : T('연결 실패')); }
    if (r.status === 401) { location.href = '/login'; throw new Error(T('세션이 끝났습니다')); }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || 'HTTP ' + r.status);
    return d;
  }

  // ---- 틀: 묶음 접기, 아이콘 레일의 펼침 메뉴(Ember·아레나), 좁은 화면의 메뉴 서랍, 메뉴 폭 접기(클래식·한 화면), 화면 모드 창 ----
  // 마크업과 모양은 HSF 1.3.0의 틀 규격이고, 서버가 그려 보낸 메뉴에 움직임만 붙인다. 움직임의 규칙은 HSF hn-shell.js를 따른다.
  let closeFrame = () => false;                 // Esc: 틀이 연 것을 닫았으면 true
  (function frame() {
    const shell = $('.hn-shell'); if (!shell) return;
    const root = document.documentElement, nav = $('.hn-nav', shell), side = $('.hn-side', shell), page = $('.hn-frame', shell);
    const menuBtn = $('.hn-menu-btn', shell), look = $('details.look', shell), phone = matchMedia('(max-width: 860px)');
    root.classList.add('js');
    const secs = $$('.hn-nsec', nav), rail = () => root.dataset.design === 'ember' && !phone.matches;

    // 묶음: 여닫은 상태를 브라우저에 기억한다. 지금 화면이 든 묶음은 서버가 연 그대로 둔다
    const store = (k, v) => { try { return v === undefined ? localStorage.getItem(k) : localStorage.setItem(k, v); } catch (e) { return null; } };   // 저장소를 못 쓰는 브라우저: 서버가 정한 상태로 동작
    for (const sec of secs) {
      const b = $('.hn-nav-label', sec), k = 'hnsoc-nav' + sec.dataset.g, saved = store(k);
      if (saved !== null && !sec.classList.contains('current')) b.setAttribute('aria-expanded', String(saved === '1'));
      b.addEventListener('click', () => { const on = b.getAttribute('aria-expanded') !== 'true'; b.setAttribute('aria-expanded', String(on)); store(k, on ? '1' : '0'); });
    }

    // 펼침 메뉴: 마우스를 올리거나 Tab으로 들어가면 열리고, 창 밖으로 나가지 않는다
    let open = null, closing = 0;
    function fly(sec) {
      clearTimeout(closing);
      if (open === sec) return;
      if (open) open.classList.remove('open');
      open = sec;
      if (!sec) return;
      const list = $('.hn-nsec-l', sec), r = sec.getBoundingClientRect(), h = list.offsetHeight;
      sec.classList.toggle('long', list.scrollHeight > innerHeight - 16);
      list.style.setProperty('--y', Math.round(Math.max(8, Math.min(r.top + r.height / 2 - h / 2, innerHeight - h - 8))) + 'px');
      sec.classList.add('open');
    }
    nav.addEventListener('pointerover', e => { const n = e.pointerType !== 'touch' && rail() && e.target.closest('.hn-nsec'); if (n) fly(n); });
    nav.addEventListener('pointerout', e => {
      if (!open || open.contains(e.relatedTarget)) return;
      clearTimeout(closing);
      closing = setTimeout(() => { if (open && !open.querySelector(':focus-visible')) fly(null); }, open.classList.contains('long') ? 400 : 140);
    });
    nav.addEventListener('focusin', e => { if (rail() && e.target.matches(':focus-visible')) fly(e.target.closest('.hn-nsec')); });
    nav.addEventListener('focusout', e => { if (!nav.contains(e.relatedTarget)) fly(null); });
    nav.addEventListener('scroll', () => fly(null));
    // 터치에는 올리기가 없다: 레일 아이콘의 첫 탭은 목록을 열고, 열린 아이콘을 다시 누르면 첫 화면으로 간다
    let touch = false;
    nav.addEventListener('pointerdown', e => { touch = e.pointerType === 'touch'; });
    nav.addEventListener('click', e => {
      const r = e.target.closest('.hn-rail'), sec = r && r.closest('.hn-nsec');
      if (r && touch && rail() && open !== sec) { e.preventDefault(); fly(sec); }
    });
    document.addEventListener('pointerdown', e => {
      if (open && !nav.contains(e.target)) fly(null);
      if (look.open && !look.contains(e.target)) look.open = false;
    });
    // 방향키: 레일에서는 아이콘 사이, 그 밖에서는 화면 사이. → 로 목록에 들어가고 ← 로 아이콘에 돌아온다
    nav.addEventListener('keydown', e => {
      const a = e.target.closest('a, button'), step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
      if (!a || e.ctrlKey || e.metaKey || e.altKey) return;
      const sec = a.closest('.hn-nsec'), icon = a.classList.contains('hn-rail');
      let to = null;
      if (step) {
        const list = rail() ? (icon ? $$('.hn-rail', nav) : $$('.hn-nsec-l a[href]', sec)) : $$('.hn-nav-label, .hn-nsec-l a[href]', nav).filter(x => x.offsetParent);
        to = list[(list.indexOf(a) + step + list.length) % list.length];
      } else if (rail() && e.key === 'ArrowRight' && icon) { fly(sec); to = $('.hn-nsec-l a[href]', sec); }
      else if (rail() && e.key === 'ArrowLeft' && !icon) to = $('.hn-rail', sec);
      if (to) { e.preventDefault(); to.focus(); }
    });

    // 메뉴 버튼: 좁은 화면에서는 서랍, 넓은 화면에서는 폭 접기(쿠키에 기억해 다음 화면이 처음부터 접힌 채로 온다)
    function menuDrawer(on) {
      if (shell.classList.contains('nav-open') === on) return;
      shell.classList.toggle('nav-open', on); menuBtn.setAttribute('aria-expanded', String(on)); page.inert = on;
      if (on) { const at = $('.hn-nsec-l a[aria-current]', nav) || $('.hn-nsec-l a[href]', nav); if (at) at.focus(); }
      else if (side.contains(document.activeElement)) menuBtn.focus();
    }
    const expanded = () => menuBtn.setAttribute('aria-expanded', String(phone.matches ? shell.classList.contains('nav-open') : !shell.classList.contains('folded')));
    menuBtn.addEventListener('click', () => {
      if (phone.matches) { menuDrawer(!shell.classList.contains('nav-open')); return; }
      const folded = shell.classList.toggle('folded');
      for (const a of $$('.hn-nsec-l a[href]', nav)) folded ? a.title = $('.lbl', a).textContent : a.removeAttribute('title');   // 아이콘만 남으면 이름을 풍선으로
      document.cookie = `nav=${folded ? 'folded' : 'full'}; path=/; max-age=31536000; samesite=strict; secure`;
      expanded();
    });
    phone.addEventListener('change', () => { menuDrawer(false); fly(null); expanded(); });
    expanded();
    $('[data-nav-close]', shell).addEventListener('click', () => menuDrawer(false));
    closeFrame = () => {
      if (look.open) { look.open = false; $('summary', look).focus(); return true; }
      if (shell.classList.contains('nav-open')) { menuDrawer(false); return true; }
      if (open) { if (open.contains(document.activeElement)) $('.hn-rail', open).focus(); fly(null); return true; }
      return false;
    };

    // 긴 메뉴에서도 지금 화면이 보이게 한다(페이지는 움직이지 않는다)
    const pills = $('.hn-pills', shell), on = pills && $('[aria-current]', pills), row = $('.hn-nsec.current .hn-nsec-l a[aria-current]', nav);
    if (on && pills.clientWidth) pills.scrollLeft = Math.max(0, on.offsetLeft - pills.offsetLeft - 40);
    if (row && row.offsetParent && !rail()) { const r = row.getBoundingClientRect(), n = nav.getBoundingClientRect(); if (r.top < n.top || r.bottom > n.bottom) nav.scrollTop += r.top - n.top - n.height / 2; }
  })();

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
      evidence ? el('p', {}, el('span', { class: 'lab ' + (d.integrity_ok ? 'ok' : 'failed') }, d.integrity_ok ? T('해시 일치') : T('해시 불일치')), d.sha256 ? [' SHA-256 ', el('code', {}, d.sha256)] : null) : '',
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
    if (e.key === 'Escape') { if (closeFrame()) return; if (typing) e.target.blur(); else if (drawer) hideDrawer(); return; }   // 아직 열리지 않았어도 부른다: 오는 중인 답을 버린다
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
      const labels = Array.from(t.tBodies).flatMap(tb => Array.from(tb.rows, r => [r, r.innerText.toLowerCase()]));
      box.addEventListener('input', () => {
        const q = box.value.trim().toLowerCase(); let shown = 0;
        for (const [r, text] of labels) { r.hidden = !!q && !text.includes(q); shown += !r.hidden; }
        count.textContent = q ? `${shown} / ${n}` : `${n}`;
      });
      t.before(el('div', { class: 'tfind' }, box, count));
    }
  }
  // 막대 49개가 저마다 Tab을 차지하면 키보드로 표까지 가기 어렵다: 막대 전체를 Tab 한 번으로 치고 안에서는 ← →로 옮긴다
  function initBars(root) { for (const s of $$('svg.hist', root)) $$('a', s).forEach((a, i, all) => a.setAttribute('tabindex', i === all.length - 1 ? 0 : -1)); }
  initTables(document);
  initBars(document);

  // ---- 진행 중인 화면(대응 실행, AI 분석)은 스스로 갱신한다. 입력 중이거나 탭이 가려져 있으면 건너뛴다 ----
  let failures = 0;
  (function poll() {
    const mark = $('main [data-refresh]');
    if (!mark) return;
    setTimeout(async () => {
      const busy = () => document.hidden || (document.activeElement && document.activeElement.matches('main input, main textarea, main select'))
        || $$('main form :is(input:not([type=hidden]), textarea, select)').some(i => i.options ? i.selectedIndex !== Math.max(0, [...i.options].findIndex(o => o.defaultSelected)) : /^(checkbox|radio)$/.test(i.type) ? i.checked !== i.defaultChecked : i.value !== i.defaultValue);   // 적어 둔 사유를 지우지 않는다
      if (!busy()) {
        try {
          const r = await fetch(location.href, {signal: AbortSignal.timeout(30000)});
          if (r.redirected && new URL(r.url).pathname === '/login') { location.href = '/login'; return; }
          const next = r.ok && new DOMParser().parseFromString(await r.text(), 'text/html').querySelector('main');
          failures = next ? 0 : Math.min(4, failures + 1);
          if (next && !busy() && mark.isConnected) { $('main').replaceWith(next); initTables(next); initBars(next); }
        } catch (err) { failures = Math.min(4, failures + 1); }
      }
      poll();
    }, (+mark.dataset.refresh || 3) * 1000 * 2**failures);
  })();

  // ---- 실시간 이벤트 모니터: 주기 조회 + 일시정지 ----
  const live = $('#live');
  if (live) {
    let paused = false, last = 0, turn = 0, timer;
    function schedule(delay) {
      clearTimeout(timer);
      if (!paused && !document.hidden) timer = setTimeout(tick, delay);
    }
    function reset() {
      turn++;
      failures = 0;
      schedule(150);
    }
    document.addEventListener('visibilitychange', reset);
    window.addEventListener('pagehide', () => { turn++; clearTimeout(timer); });
    const tbody = $('tbody', live), stat = $('#live-stat'), btn = $('#live-pause');
    btn.addEventListener('click', () => { paused = !paused; reset(); btn.textContent = paused ? btn.dataset.resume : btn.dataset.pause; });
    async function tick() {
      if (!paused && !document.hidden) {
        const mine = turn;
        try {
          const q = new URLSearchParams(new FormData($('#live-form'))); q.set('after', last);
          const d = await getJSON('/api/live?' + q);
          if (mine !== turn || paused || document.hidden) return;   // 기다리는 동안 조건이 바뀌었다: 옛 조건의 행을 섞지 않는다
          failures = 0;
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
        } catch (err) {
          if (mine !== turn) return;
          failures = Math.min(4, failures + 1);
          stat.setAttribute('aria-live', 'polite'); stat.textContent = T('조회 실패') + ': ' + err.message; }
      }
      schedule(3000 * 2**failures);
    }
    const changed = () => { last = 0; tbody.replaceChildren(); reset(); };
    $('#live-form').addEventListener('input', changed);
    $('#live-form').addEventListener('submit', e => { e.preventDefault(); changed(); });
    tick();
  }
  window.hnsoc = { csrf };
})();
