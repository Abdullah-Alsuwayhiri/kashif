// Machine groups (add page and the page of one set). A new row gets the next free number.
(function () {
  const list = document.querySelector('[data-sys-list]'), tpl = document.getElementById('sys-template'), add = document.getElementById('add-system');
  if (!list || !tpl || !add) return;
  const rows = () => Array.from(list.querySelectorAll('[data-sys]')), nameOf = r => r.querySelector('input[type=text]');
  const boxes = r => Array.from(r.querySelectorAll('input[type=checkbox][name$="-platform"]'));
  const changed = () => list.dispatchEvent(new Event('change', { bubbles: true }));
  const chips = Array.from(document.querySelectorAll('[data-suggest-name]')), toggles = chips.some(b => b.hasAttribute('aria-pressed'));
  function say() {   // the line "Platforms: ..." of each row, and which suggestions are in use
    rows().forEach(r => { r.querySelector('[data-platforms-said]').textContent = boxes(r).filter(c => c.checked).map(c => c.value).join(', ') || 'every platform'; });
    if (toggles) chips.forEach(b => b.setAttribute('aria-pressed', rows().some(r => nameOf(r).value.trim() === b.dataset.suggestName)));
  }
  function addRow() {
    const used = Array.from(list.querySelectorAll('input[name^="sys-"]')).map(i => +(i.name.match(/^sys-(\d+)-/) || [0, -1])[1]);
    list.insertAdjacentHTML('beforeend', tpl.innerHTML.replace(/__I__/g, String(Math.max(-1, ...used) + 1)));
    return list.lastElementChild;
  }
  const empty = () => rows().find(r => !nameOf(r).value.trim() && !boxes(r).some(c => c.checked));
  // on the add page the empty first row is for a browser without scripts: here the buttons above make the rows
  if (toggles && empty() && rows().length === 1) empty().hidden = true;

  add.addEventListener('click', () => {
    const r = empty() || addRow();
    r.hidden = false; nameOf(r).focus(); changed();
  });
  list.addEventListener('click', ev => {
    const b = ev.target.closest('[data-remove-row]');
    if (b) { b.closest('[data-sys]').remove(); changed(); }
  });
  chips.forEach(b => b.addEventListener('click', () => {   // one press adds a suggested group; on the add page a second press takes it out
    const there = rows().find(r => nameOf(r).value.trim() === b.dataset.suggestName);
    if (there && toggles) { there.remove(); changed(); return; }
    const r = rows().find(x => !nameOf(x).value.trim()) || addRow(), want = b.dataset.suggestPlatforms.split('|');
    r.hidden = false; nameOf(r).value = b.dataset.suggestName;
    boxes(r).forEach(c => { c.checked = want.includes(c.value); });
    r.querySelector('details.platforms').open = false;
    changed();
  }));
  list.addEventListener('change', say); list.addEventListener('input', say);
  say();
})();
