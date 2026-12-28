// Wizard: the data-source list shows only names that exist on the systems' platforms.
(function () {
  const form = document.getElementById('dsform');
  const items = Array.from(form.querySelectorAll('label.ds'));
  const q = document.getElementById('q');
  const count = document.getElementById('count');
  const byName = new Map(items.map(el => [el.querySelector('input').value, el.querySelector('input')]));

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
    // a product preset is offered only when it is used on a chosen platform and gives something there
    form.querySelectorAll('input[name=preset]').forEach(p => {
      const any = p.dataset.names.split('|').some(n => { const b = byName.get(n); return b && !b.disabled; });
      const used = p.dataset.platforms.split('|').filter(Boolean);
      const offer = any && (!plats || !used.length || used.some(x => plats.has(x)));
      p.closest('label').hidden = !offer;
      if (!offer) p.checked = false;
    });
    const on = items.filter(el => el.querySelector('input').checked).length;
    count.textContent = `(${on} switched on, ${shown} shown)`;
  }
  // product presets: ticking a product switches on its data sources; unticking switches off those no other ticked product gives
  const presets = Array.from(form.querySelectorAll('input[name=preset]'));
  presets.forEach(p => p.addEventListener('change', () => {
    const keep = new Set();
    presets.filter(x => x.checked).forEach(x => x.dataset.names.split('|').forEach(n => keep.add(n)));
    p.dataset.names.split('|').forEach(n => {
      const box = byName.get(n);
      if (box && !box.disabled) box.checked = p.checked ? true : keep.has(n);
    });
  }));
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
