// Add log sources: the machine groups decide which products and which kinds of logs are offered; a ticked product ticks its kinds.
// The long list (name="ds") is what is sent; the ticks inside a product follow it. rows.js adds and removes the machine groups.
(function () {
  const form = document.getElementById('dsform');
  const $ = id => document.getElementById(id);
  const items = Array.from(form.querySelectorAll('label.ds'));
  const boxOf = new Map(items.map(el => [el.querySelector('input').value, el.querySelector('input')]));
  const products = Array.from(form.querySelectorAll('[data-product]')).map(row => {
    const tick = row.querySelector('input[name=preset]'), list = k => tick.dataset[k].split('|').filter(Boolean);
    return { row, tick, on: row.querySelector('[data-on]'), names: list('names'), platforms: list('platforms'), main: list('main'), kinds: Array.from(row.querySelectorAll('[data-kind]')) };
  });
  const CLOUD = ['SaaS', 'Office Suite', 'Identity Provider', 'IaaS'];
  let all = false;   // "Show all products"

  // the machine groups: a row without a name is not a group yet
  function groups() {
    return Array.from(form.querySelectorAll('[data-sys]')).map(r => ({
      name: r.querySelector('input[type=text]').value.trim(),
      platforms: Array.from(r.querySelectorAll('input[type=checkbox][name$="-platform"]:checked')).map(x => x.value),
    })).filter(s => s.name || s.platforms.length);
  }
  // the groups a product's logs come from: the same rule as presets.systems_for
  function groupsOf(p, all) {
    const every = s => !s.platforms.length;
    if (p.tick.value.startsWith('NSM:')) return all.filter(s => every(s) || !s.platforms.every(x => CLOUD.includes(x)));
    for (const wanted of [p.main, p.platforms]) {
      const found = all.filter(s => every(s) || s.platforms.some(x => wanted.includes(x)));
      if (found.length) return found;
    }
    return [];
  }

  function update() {
    const gs = groups(), any = !gs.length || gs.some(s => !s.platforms.length);
    const plats = any ? null : new Set(gs.flatMap(s => s.platforms));
    const term = $('q').value.trim().toLowerCase();
    let shown = 0;
    items.forEach(el => {
      const box = el.querySelector('input'), ok = !plats || el.dataset.platforms.split('|').some(p => plats.has(p));
      if (!ok) box.checked = false;               // on no platform of these machines: it cannot be chosen
      box.disabled = !ok;
      el.hidden = !(ok && (!term || el.dataset.name.includes(term)));
      if (!el.hidden) shown++;
    });
    form.querySelectorAll('.dsgroup').forEach(g => { g.hidden = !g.querySelector('label.ds:not([hidden])'); });
    let seen = 0;
    products.forEach(p => {
      const gives = p.names.some(n => boxOf.has(n) && !boxOf.get(n).disabled);
      const fits = gives && (!plats || !p.platforms.length || p.platforms.some(x => plats.has(x)));
      if (!fits) p.tick.checked = false;
      p.tick.disabled = !fits;
      p.row.hidden = !(all || (gs.length && fits));
      if (!p.row.hidden) seen++;
      p.on.textContent = gs.length && fits ? groupsOf(p, gs).map(s => s.name || 'no name').join(', ') : '';
      p.kinds.forEach(k => { const b = boxOf.get(k.dataset.kind); k.checked = !!b && b.checked && p.tick.checked; k.disabled = !b || b.disabled; });
    });
    document.querySelectorAll('[data-own-kind]').forEach(k => { const b = boxOf.get(k.dataset.ownKind); k.closest('label').hidden = !b || b.disabled; if (!b || b.disabled) k.checked = false; });
    const n = products.length;
    $('products-count').textContent = !gs.length && !all ? 'Choose machines first' : `Shown: ${all ? n : seen} of ${n}`;
    $('all-products').textContent = all ? 'Show matching products' : `Show all products (${n})`;
    const ticked = items.filter(el => el.querySelector('input').checked).map(el => el.querySelector('input').value);
    const own = new Map();
    document.querySelectorAll('[data-own-kind]:checked').forEach(k => own.set(k.dataset.product, (own.get(k.dataset.product) || []).concat(k.dataset.ownKind)));
    const kinds = new Set([...ticked, ...[...own.values()].flat()]), chosen = products.filter(p => p.tick.checked), nProducts = chosen.length + own.size;
    $('count').textContent = `(ticked ${ticked.length} · shown ${shown})`;
    $('sum-kinds').textContent = kinds.size; $('sum-word').textContent = kinds.size === 1 ? 'log' : 'logs';
    $('sum-from').textContent = `Products ${nProducts} · Machine groups ${gs.length}`;
    $('sum-groups').replaceChildren(...gs.flatMap(s => {
      const c = chosen.filter(p => groupsOf(p, gs).includes(s)).length + own.size, dt = document.createElement('dt'), dd = document.createElement('dd');
      dt.textContent = s.name || 'no name'; dd.textContent = `${c} product${c === 1 ? '' : 's'}`;
      return [dt, dd];
    }));
  }

  // a product ticks its kinds; without it go those that no other ticked product gives
  products.forEach(p => {
    p.tick.addEventListener('change', () => {
      const keep = new Set(products.filter(x => x.tick.checked).flatMap(x => x.names));
      p.names.forEach(n => { const b = boxOf.get(n); if (b && !b.disabled) b.checked = p.tick.checked || keep.has(n); });
    });
    p.kinds.forEach(k => k.addEventListener('change', () => {
      if (k.checked && !p.tick.checked) p.tick.checked = true;   // one kind of a product is ticked: the product is in use, with this kind only
      boxOf.get(k.dataset.kind).checked = k.checked;
    }));
  });

  // a product without a list: every kind of log, nothing ticked
  function ownList(product, kept) {
    const box = document.createElement('div'), head = document.createElement('p'), kinds = document.createElement('div');
    box.dataset.ownList = product; head.append(Object.assign(document.createElement('b'), { textContent: product }), '');
    kinds.className = 'kinds';
    items.forEach(el => {
      const name = el.querySelector('input').value, l = document.createElement('label'), i = document.createElement('input');
      Object.assign(i, { type: 'checkbox', name: 'own', value: `${product}|${name}`, checked: kept.includes(name) });
      i.dataset.ownKind = name; i.dataset.product = product;
      l.append(i, Object.assign(document.createElement('span'), { textContent: el.textContent.trim() })); kinds.append(l);
    });
    box.append(head, kinds); $('own-lists').append(box);
  }
  function ownToggle(b, kept) {
    const on = b.getAttribute('aria-pressed') !== 'true';
    b.setAttribute('aria-pressed', on);
    if (on) ownList(b.dataset.ownProduct, kept); else document.querySelector(`[data-own-list="${CSS.escape(b.dataset.ownProduct)}"]`).remove();
    update();
  }
  document.querySelectorAll('[data-own-product]').forEach(b => {
    b.addEventListener('click', () => ownToggle(b, []));
    const kept = JSON.parse($('own-lists').dataset.kept).filter(x => x.startsWith(b.dataset.ownProduct + '|')).map(x => x.split('|')[1]);
    if (kept.length) { ownToggle(b, kept); $('own-products').open = true; }
  });

  form.addEventListener('change', update);
  form.addEventListener('input', e => { if (e.target === $('q') || (e.target.name || '').endsWith('-name')) update(); });
  $('all-products').addEventListener('click', () => { all = !all; update(); });
  $('all-on').addEventListener('click', () => { items.forEach(el => { if (!el.hidden) el.querySelector('input').checked = true; }); update(); });
  $('all-off').addEventListener('click', () => { items.forEach(el => { el.querySelector('input').checked = false; }); update(); });
  update();
})();
