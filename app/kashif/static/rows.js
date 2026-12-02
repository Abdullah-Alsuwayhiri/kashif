// Add / remove system rows (wizard and file page). New rows get the next free index.
(function () {
  const list = document.querySelector('[data-sys-list]');
  const tpl = document.getElementById('sys-template');
  const add = document.getElementById('add-system');
  if (!list || !tpl || !add) return;
  function nextIndex() {
    let max = -1;
    list.querySelectorAll('input[name^="sys-"]').forEach(i => {
      const m = i.name.match(/^sys-(\d+)-/); if (m) max = Math.max(max, +m[1]);
    });
    return max + 1;
  }
  add.addEventListener('click', () => {
    const html = tpl.innerHTML.replace(/__I__/g, String(nextIndex()));
    list.insertAdjacentHTML('beforeend', html);
    list.lastElementChild.querySelector('input[type=text]').focus();
    list.dispatchEvent(new Event('change', { bubbles: true }));
  });
  list.addEventListener('click', ev => {
    const b = ev.target.closest('[data-remove-row]');
    if (!b) return;
    b.closest('[data-sys]').remove();
    list.dispatchEvent(new Event('change', { bubbles: true }));
  });
})();

// One-click system suggestions: fill the last empty row, or add a row.
(function () {
  const list = document.querySelector('[data-sys-list]');
  const add = document.getElementById('add-system');
  if (!list || !add) return;
  document.querySelectorAll('[data-suggest-name]').forEach(b => b.addEventListener('click', () => {
    let rows = Array.from(list.querySelectorAll('[data-sys]'));
    let row = rows.find(r => !r.querySelector('input[type=text]').value.trim());
    if (!row) { add.click(); rows = Array.from(list.querySelectorAll('[data-sys]')); row = rows[rows.length - 1]; }
    row.querySelector('input[type=text]').value = b.dataset.suggestName;
    const ps = b.dataset.suggestPlatforms.split('|');
    row.querySelectorAll('input[type=checkbox][name$="-platform"]').forEach(c => { c.checked = ps.includes(c.value); });
    list.dispatchEvent(new Event('change', { bubbles: true }));
  }));
})();
