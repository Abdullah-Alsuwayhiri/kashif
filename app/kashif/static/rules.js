// The rules list: choose a set, find a rule, and a long list in parts. Without it the whole list is shown.
(function () {
  const pick = document.getElementById('set-pick');
  if (pick) pick.addEventListener('change', () => pick.submit());
  const table = document.getElementById('rules-table'), find = document.getElementById('rules-find');
  if (!table || !find) return;
  const rows = [...table.tBodies[0].rows], text = rows.map(r => r.textContent.toLowerCase()), shown = document.getElementById('rules-shown');
  const open = document.getElementById('rules-open'), FIRST = 25;
  const more = document.createElement('button');
  more.type = 'button'; more.className = 'btn secondary'; more.id = 'rules-more'; table.after(more);
  let all = false;
  function show() {
    const words = find.value.toLowerCase().split(/\s+/).filter(Boolean);
    const hit = rows.filter((r, i) => words.every(w => text[i].includes(w)) && (!open || !open.checked || r.querySelector('.no-way')));
    const now = new Set(all ? hit : hit.slice(0, FIRST));
    rows.forEach(r => { r.hidden = !now.has(r); });
    more.hidden = now.size === hit.length; more.textContent = 'Show all ' + hit.length + ' rules';
    shown.textContent = hit.length === rows.length ? '' : hit.length + ' of ' + rows.length + ' rules';
  }
  find.addEventListener('input', show); if (open) open.addEventListener('change', show);
  more.addEventListener('click', () => { const at = rows.filter(r => !r.hidden).length; all = true; show(); const a = rows.filter(r => !r.hidden)[at]; if (a) a.querySelector('a').focus(); });
  show();
})();
