(() => {
  const root = document.getElementById('academy');
  const en = document.documentElement.lang === 'en';
  const error = document.getElementById('ac-error');
  let timer, saving = false;
  // 같은 탭·세션·시도의 선택 번호와 계산값만 보관한다. 관찰지 원문은 제외한다.
  const exam = document.getElementById('exam');
  const draft = exam?.dataset.draft;
  if (draft) {
    try {
      const saved = JSON.parse(sessionStorage.getItem(draft));
      if (Array.isArray(saved)) saved.slice(0, 5).forEach((v, i) => {
        if (typeof v === 'string' && /^-?[0-9.]{1,12}$/.test(v)) exam.elements['q'+i].value = v;
      });
    } catch { /* 브라우저 저장소가 차단되어도 평가 가능 */ }
    exam.addEventListener('input', () => {
      const data = new FormData(exam);
      const values = Array.from({length:5}, (_,i) => data.get('q'+i));
      try { sessionStorage.setItem(draft, JSON.stringify(values)); }
      catch {
        error.hidden = false;
        error.textContent = en ? 'Draft unavailable. Submit before leaving.' : '임시 저장 실패. 이동하기 전에 제출하세요.';
      }
    });
  }
  function press(key, note, value) {
    root.querySelectorAll('[data-' + key + ']').forEach(b => b.setAttribute('aria-pressed', String(b.dataset[key] === value)));
    root.querySelectorAll('[data-' + note + ']').forEach(p => { p.hidden = p.dataset[note] !== value; });
  }
  root.addEventListener('click', e => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.node) press('node', 'note', b.dataset.node);
    if (b.dataset.condition) press('condition', 'case', b.dataset.condition);
    if (b.id === 'print') window.print();
    if (b.id === 'present') b.setAttribute('aria-pressed', String(document.body.classList.toggle('ac-present')));
    if (b.dataset.timer) {
      clearInterval(timer);
      const end = Date.now() + Number(b.dataset.timer)*1000;
      const update = () => {
        const left = Math.max(0, Math.ceil((end-Date.now())/1000));
        root.querySelector('output').textContent = left + ' s';
        if (!left) clearInterval(timer);
      };
      timer = setInterval(update, 500);
      update();
    }
  });
  window.addEventListener('pagehide', () => clearInterval(timer));
  window.addEventListener('beforeprint', () => {
    root.querySelectorAll('textarea').forEach(el => { el.nextElementSibling.textContent = el.value; });
  });
  root.addEventListener('submit', async e => {
    const button = e.submitter;
    if (!button || !button.dataset.op) return;
    e.preventDefault();
    if (saving) return;
    saving = true;
    error.hidden = true;
    const data = new FormData(e.target);
    const op = button.dataset.op;
    const body = {op, rev: +root.dataset.rev, demo: root.dataset.demo === '1', unit: +root.dataset.unit};
    try {
      if (op === 'predict') body.prediction = data.get('prediction');
      if (op === 'grade') body.answers = Array.from({length:5}, (_,i) => data.get('q'+i));
      if (op === 'work') body.fields = Array.from(root.querySelectorAll('textarea'), el => el.value);
      if (op === 'mark') Object.assign(body, {scores: data.getAll('score').map(Number), code: button.dataset.code, revision:+button.dataset.version});
      if (op === 'restore') {
        const file = e.target.querySelector('input').files[0];
        if (file.size > 65536) throw Error('64 KiB');
        body.backup = JSON.parse(await file.text());
      }
      const r = await fetch('/learn/academy', {method:'POST', headers:{'Content-Type':'application/json',
        'X-CSRF-Token':document.querySelector('meta[name=csrf]').content}, body:JSON.stringify(body)});
      if (r.redirected || !r.ok || !r.headers.get('content-type')?.includes('application/json')) {
        throw Object.assign(Error(r.status === 409 ? (en ? 'Reload to review changes in another tab.' : '다른 탭의 변경을 확인한 후 새로고침하세요.')
          : r.status === 403 && op === 'restore' ? (en ? 'This progress file belongs to another account. Nothing was changed.' : '다른 계정의 진도 파일입니다. 아무것도 바꾸지 않았습니다.')
          : r.status === 400 ? (en ? 'Check the file, answers and sensitive values.' : '파일, 미작성 문항, 민감한 값 포함 여부를 확인하세요.') : 'HTTP ' + r.status), {refused: r.status === 403 && op === 'restore'});
      }
      const saved = await r.json();
      if (draft) {
        try { sessionStorage.removeItem(draft); } catch { /* already saved on server */ }
      }
      const url = new URL(location.href);
      url.searchParams.set('saved', saved.rev ?? 'grade');
      url.searchParams.delete('restored');
      if (saved.restored) url.searchParams.set('restored', saved.restored);
      location.replace(url);
    } catch (err) {
      saving = false;
      error.hidden = false;
      error.textContent = (err.refused ? '' : en ? 'Save unconfirmed. Retry. ' : '저장 확인 불가. 다시 시도하세요. ') +
        (err instanceof SyntaxError ? 'JSON' : err.message);
      error.scrollIntoView({block:'center'});
    }
  });
})();
