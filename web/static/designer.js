'use strict';
(() => {
  const list = document.getElementById('designer-steps');
  const form = list.closest('form');
  const save = document.getElementById('save-preview');
  function dirty() {
    if (save) save.disabled = true;
    form.elements.order.value = JSON.stringify(Array.from(list.children, el => Number(el.dataset.index)));
  }
  document.addEventListener('input', dirty);
  document.addEventListener('change', dirty);
  list.addEventListener('click', e => {
    const button = e.target.closest('[data-move]');
    if (!button) return;
    const row = button.closest('li');
    if (button.dataset.move === '-1' && row.previousElementSibling) row.previousElementSibling.before(row);
    else if (button.dataset.move === '1' && row.nextElementSibling) row.nextElementSibling.after(row);
    button.focus();
    dirty();
  });
  let source;
  list.addEventListener('dragstart', e => {
    source = e.target.closest('li');
    if (source) e.dataTransfer.setData('text/plain',source.dataset.index);
  });
  list.addEventListener('dragover', e => { if (source) e.preventDefault(); });
  list.addEventListener('drop', e => {
    e.preventDefault();
    const dest = e.target.closest('li');
    if (!source || !dest || source === dest) return;
    if (source.compareDocumentPosition(dest) & Node.DOCUMENT_POSITION_FOLLOWING) dest.after(source);
    else dest.before(source);
    dirty();
  });
  list.addEventListener('dragend', () => {source = null;});
})();
