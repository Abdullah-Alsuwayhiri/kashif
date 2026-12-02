// Wizard: the data-source list shows only names that exist on the systems' platforms.
(function () {
  const form = document.getElementById('dsform');
  const items = Array.from(form.querySelectorAll('label.ds'));
  const q = document.getElementById('q');
  const count = document.getElementById('count');

  function chosenPlatforms() {
    const rows = Array.from(form.querySelectorAll('[data-sys]'));
    let all = rows.length === 0;
    const set = new Set();
    rows.forEach(r => {
      const ticked = Array.from(r.querySelectorAll('input[type=checkbox][name$="-platform"]:checked')).map(x => x.value);
      if (!ticked.length) all = true;           // a system without platforms = all platforms
      ticked.forEach(p => set.add(p));
    });
    return all ? null : set;
  }
  function update() {
    const plats = chosenPlatforms();
    const term = q.value.trim().toLowerCase();
    let shown = 0;
    items.forEach(el => {
      const box = el.querySelector('input');
      const ps = el.dataset.platforms.split('|');
      const onPlatform = !plats || ps.some(p => plats.has(p));
      if (!onPlatform) box.checked = false;     // not on any system's platform: cannot be selected
      box.disabled = !onPlatform;
      const visible = onPlatform && (!term || el.dataset.name.includes(term));
      el.hidden = !visible;
      if (visible) shown++;
    });
    form.querySelectorAll('.dsgroup').forEach(g => { g.hidden = !g.querySelector('label.ds:not([hidden])'); });
    const on = items.filter(el => el.querySelector('input').checked).length;
    count.textContent = `(${on} switched on, ${shown} shown)`;
  }
  form.addEventListener('change', update);
  q.addEventListener('input', update);
  document.getElementById('all-on').addEventListener('click', () => {
    items.forEach(el => { if (!el.hidden) el.querySelector('input').checked = true; }); update();
  });
  document.getElementById('all-off').addEventListener('click', () => {
    items.forEach(el => { el.querySelector('input').checked = false; }); update();
  });
  update();
})();
