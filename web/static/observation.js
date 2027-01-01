'use strict';
for (const input of document.querySelectorAll('input[data-load]')) {
  input.addEventListener('change', async () => {
    const file = input.files[0];
    const target = document.getElementById(input.dataset.load);
    input.setCustomValidity('');
    if (!file) return;
    const old = target.value;
    try {
      if (file.size > (target.name === 'body' && target.id === 'intel-input' ? 512000 : 32768)) throw Error();
      const body = new TextDecoder('utf-8', {fatal:true}).decode(await file.arrayBuffer());
      if (input.files[0] === file && old === target.value) target.value = body;
    } catch {
      if (input.files[0] !== file) return;
      input.setCustomValidity(document.documentElement.lang==='en' ? 'Check size and UTF-8.' : '파일 크기와 UTF-8 인코딩을 확인하세요.');
      input.reportValidity();
    }
  });
}
