// File page: data-source entries table.
(function () {
  const form = document.getElementById('entries-form');
  if (!form) return;
  const table = form.querySelector('table.entries');
  const body = form.querySelector('[data-entries]');
  const tpl = document.getElementById('entry-template');
  let next = +table.dataset.next;
  const today = new Date().toLocaleDateString('en-CA');   // YYYY-MM-DD in the browser's zone

  function dqInputs(row) { return Array.from(row.querySelectorAll('[data-dq]')); }
  // closed dropdowns are narrow: keep the full official text of the chosen score as tooltip
  // Closed: short text ("3 - Good"); open: the full official text of every score.
  function syncTitle(sel) { const o = sel.options[sel.selectedIndex]; sel.title = o ? (o.dataset.full || o.text) : ''; }
  function setTexts(sel, full) {
    Array.from(sel.options).forEach(o => { if (o.dataset.full) o.text = full ? o.dataset.full : o.dataset.short; });
  }
  function prepare(root) { root.querySelectorAll('select[data-dq]').forEach(sel => { syncTitle(sel); setTexts(sel, false); }); }
  prepare(form);
  const isDq = t => t && t.matches && t.matches('select[data-dq]');
  form.addEventListener('mousedown', ev => { if (isDq(ev.target)) setTexts(ev.target, true); });
  form.addEventListener('focusin', ev => { if (isDq(ev.target)) setTexts(ev.target, true); });
  form.addEventListener('focusout', ev => { if (isDq(ev.target)) setTexts(ev.target, false); });
  form.addEventListener('change', ev => { if (isDq(ev.target)) { setTexts(ev.target, false); syncTitle(ev.target); } });

  // "Enabled" as in the DeTT&CT Editor: off -> all scores 0 (remember them), on -> restore or all 1
  body.addEventListener('change', ev => {
    const t = ev.target, row = t.closest('[data-entry]');
    if (!row) return;
    if (t.matches('[data-enabled]')) {
      const dq = dqInputs(row);
      if (!t.checked) {
        row.dataset.prev = JSON.stringify(dq.map(i => i.value));
        dq.forEach(i => { i.value = 0; });
      } else {
        const prev = row.dataset.prev ? JSON.parse(row.dataset.prev) : null;
        dq.forEach((i, n) => { i.value = prev && prev.some(v => +v > 0) ? prev[n] : 1; });
      }
      dq.forEach(syncTitle);
      dq.forEach(sel => setTexts(sel, false));
    } else if (t.matches('[data-dq]')) {
      syncTitle(t);
      row.querySelector('[data-enabled]').checked = dqInputs(row).some(i => +i.value > 0);
    } else if (t.matches('[data-remove]')) {
      row.classList.toggle('is-removed', t.checked);
    } else if (t.name && t.name.endsWith('-applicable_to') && t.checked) {
      // 'all' cannot be combined with other machine groups (DeTT&CT rule)
      const boxes = Array.from(row.querySelectorAll('input[name$="-applicable_to"]'));
      if (t.matches('[data-all]')) boxes.forEach(b => { if (b !== t) b.checked = false; });
      else boxes.forEach(b => { if (b.matches('[data-all]')) b.checked = false; });
    }
  });

  function lastRowOf(ds) { return Array.from(body.querySelectorAll('[data-entry]')).filter(r => r.dataset.ds === ds).pop(); }
  const names = new Map(Array.from(document.querySelectorAll('#add-ds option')).map(o => [o.value, o.text]));
  const from = new Map(Array.from(document.querySelectorAll('#add-ds option')).map(o => [o.value, o.dataset.from]));   // where a log usually comes from
  function addEntry(ds) {
    const html = tpl.innerHTML.replace(/__K__/g, String(next++));
    const holder = document.createElement('tbody');
    holder.innerHTML = html;
    const row = holder.firstElementChild;
    row.dataset.ds = ds;
    row.querySelector('input[name$="-ds"]').value = ds;
    row.querySelector('[data-dsname]').textContent = names.get(ds) || ds;
    const says = row.querySelector('[data-from]');
    if (from.get(ds)) says.lastElementChild.textContent = from.get(ds); else says.remove();
    row.querySelector('[data-add-entry]').dataset.addEntry = ds;
    row.querySelector('input[name$="-date_registered"]').value = today;
    const last = lastRowOf(ds); if (last) last.after(row); else body.appendChild(row);
    prepare(row);
    return row;
  }
  body.addEventListener('click', ev => {
    const b = ev.target.closest('[data-add-entry]');
    if (b) addEntry(b.dataset.addEntry);
  });
  // a new row, already named: what was typed in other rows stays
  document.getElementById('add-ds-form').addEventListener('submit', ev => {
    ev.preventDefault();
    const sel = document.getElementById('add-ds'), ds = sel.value;
    if (!ds) return;
    const row = addEntry(ds);
    row.classList.add('here');
    sel.querySelector(`option[value="${CSS.escape(ds)}"]`).remove();
    sel.value = ''; sel.dispatchEvent(new Event('change'));
    document.getElementById('add-log').open = false;
    row.scrollIntoView({ block: 'center' });
    row.querySelector('input[name$="-applicable_to"]').focus({ preventScroll: true });
  });
})();

// Products: chips + curated dropdown + "Other" with autocomplete; the textarea (one per line) is what is posted.
(function () {
  const form = document.getElementById('entries-form');
  if (!form) return;
  const known = Array.from(document.querySelectorAll('#known-products option')).map(o => o.value);
  const canonical = name => known.find(k => k.toLowerCase() === name.toLowerCase()) || name;
  const shown = new Map(Array.from(document.querySelectorAll('#known-products option')).map(o => [o.value, o.label])), named = v => shown.get(v) || v;   // the name on the page; the file keeps its own
  function cell(el) { return el.closest('[data-products]'); }
  function values(c) { return Array.from(c.querySelectorAll('[data-chips] li [data-name]')).map(s => s.dataset.name); }
  function sync(c) { c.querySelector('[data-products-raw]').value = values(c).join('\n'); }
  function addChip(c, name) {
    name = canonical(name.trim());
    if (!name) return;                                     // empty items are never saved
    if (values(c).some(v => v.toLowerCase() === name.toLowerCase() || named(v).toLowerCase() === named(name).toLowerCase())) return;
    const li = document.createElement('li');
    const sp = document.createElement('span'); sp.textContent = named(name); sp.dataset.name = name;
    if (named(name).toLowerCase() !== name.toLowerCase()) sp.append(' ', Object.assign(document.createElement('span'), { className: 'id mid', textContent: name }));
    const x = document.createElement('button'); x.type = 'button'; x.className = 'x'; x.textContent = '×';
    x.setAttribute('data-chip-remove', ''); x.setAttribute('aria-label', 'Remove ' + named(name));
    li.append(sp, x); c.querySelector('[data-chips]').appendChild(li); sync(c);
  }
  form.addEventListener('change', ev => {
    const t = ev.target;
    if (!t.matches('[data-product-pick]')) return;
    const c = cell(t);
    if (t.value === '__other__') { c.querySelector('[data-other]').hidden = false; c.querySelector('[data-other-input]').focus(); }
    else if (t.value) addChip(c, t.value);
    t.value = '';
  });
  form.addEventListener('click', ev => {
    const rm = ev.target.closest('[data-chip-remove]');
    if (rm) { const c = cell(rm); rm.closest('li').remove(); sync(c); return; }
    const ad = ev.target.closest('[data-other-add]');
    if (ad) { const c = cell(ad); const i = c.querySelector('[data-other-input]'); addChip(c, i.value); i.value = ''; c.querySelector('[data-other]').hidden = true; }
  });
  form.addEventListener('keydown', ev => {
    if (ev.key === 'Enter' && ev.target.matches('[data-other-input]')) {
      ev.preventDefault(); const c = cell(ev.target); addChip(c, ev.target.value); ev.target.value = '';
      c.querySelector('[data-other]').hidden = true;
    }
  });

  // 'all' in one entry: that data source can have only that entry (Kashif rule; the server blocks it too)
  function checkGroups() {
    const by = new Map();
    form.querySelectorAll('tr[data-entry]').forEach(r => { r.querySelector('[data-group-msg]').textContent = ''; r.classList.remove('conflict'); if (!r.querySelector('[data-remove]').checked) by.set(r.dataset.ds, [...(by.get(r.dataset.ds) || []), r]); });
    by.forEach(rows => {
      if (rows.length < 2 || !rows.some(r => r.querySelector('[data-all]').checked)) return;
      rows[0].querySelector('[data-group-msg]').textContent = "⚠ One row is “all”: remove the other rows, or choose machine groups";
      rows.forEach(r => r.classList.add('conflict'));
    });
  }
  form.addEventListener('change', checkGroups);
  form.addEventListener('click', ev => { if (ev.target.closest('[data-add-entry]')) setTimeout(checkGroups, 0); });
  checkGroups();

  // search in the list of "Add log"
  const q = document.getElementById('add-ds-q'), sel = document.getElementById('add-ds');
  if (q && sel) q.addEventListener('input', () => {
    const term = q.value.trim().toLowerCase();
    sel.querySelectorAll('optgroup').forEach(g => {
      let any = false;
      g.querySelectorAll('option').forEach(o => { const hit = !term || o.value.toLowerCase().includes(term) || g.label.toLowerCase().includes(term); o.hidden = !hit; o.disabled = !hit; any = any || hit; });
      g.hidden = !any;
    });
    const first = sel.querySelector('optgroup:not([hidden]) option:not([hidden])');
    if (term && first) { sel.value = first.value; sel.dispatchEvent(new Event('change')); }
  });
  const where = document.getElementById('add-ds-from');
  const tell = () => { const o = sel.selectedOptions[0]; where.lastElementChild.textContent = (o && o.dataset.from) || ''; where.classList.toggle('off', !(o && o.dataset.from)); };
  if (sel && where) { sel.addEventListener('change', tell); tell(); }
})();

// Compact rows – a real checkbox opens the row's quality panel (CSS :has + this class, so it works
// without JavaScript too); the badge is rendered by the server and kept up to date here.
(function () {
  const form = document.getElementById('entries-form');
  if (!form) return;
  function badge(row) {
    const b = row.querySelector('[data-qbadge]'); if (!b) return;
    const v = Array.from(row.querySelectorAll('select[data-dq]')).map(s => +s.value || 0);
    const avg = v.length ? v.reduce((a, c) => a + c, 0) / v.length : 0;
    if (!v.some(x => x > 0)) { b.textContent = 'Quality: not scored'; b.className = 'qbadge q-none'; }
    else { b.textContent = 'Quality ' + avg.toFixed(1) + '/5'; b.className = 'qbadge'; }
  }
  function say(row) {   // the closed row says what its fields hold
    const all = row.querySelector('[data-all]').checked;
    row.querySelector('[data-said-groups]').textContent = all ? 'all' : Array.from(row.querySelectorAll('input[name$="-applicable_to"]:checked')).map(b => b.value).join(', ');
    row.querySelector('[data-said-products]').textContent = Array.from(row.querySelectorAll('[data-chips] li [data-name]')).map(s => s.firstChild.textContent.trim()).join(', ') || '–';
    row.querySelectorAll('select[data-dq]').forEach((s, i) => { row.querySelectorAll('[data-said-quality] b')[i].textContent = s.value; });
  }
  function sync(row) {
    const t = row.querySelector('.more-toggle'); if (!t) return;
    row.classList.toggle('open', t.checked);
    const l = row.querySelector('[data-more]'); if (l) l.textContent = t.checked ? 'Close' : 'Open';
  }
  form.querySelectorAll('tr[data-entry]').forEach(r => { badge(r); sync(r); });
  form.addEventListener('change', e => {
    const r = e.target.closest('tr[data-entry]'); if (!r) return;
    if (e.target.classList.contains('more-toggle')) sync(r); else { badge(r); say(r); }
  });
  form.addEventListener('click', e => { const r = e.target.closest('tr[data-entry]'); if (r && e.target.closest('[data-products]')) setTimeout(() => say(r), 0); });
  new MutationObserver(ms => ms.forEach(m => m.addedNodes.forEach(n => {
    if (n.matches && n.matches('tr[data-entry]')) { const t = n.querySelector('.more-toggle'); if (t) t.checked = true; badge(n); sync(n); say(n); }
  }))).observe(form.querySelector('[data-entries]'), {childList: true});
})();

// "Change the quality of one product's log sources at once": the boxes start on what the picked product has now.
(function () {
  const data = document.getElementById('fill-data'); if (!data) return;
  const products = JSON.parse(data.textContent), form = document.querySelector('#fill-product form');
  const set = (name, now) => {
    const s = form.elements[name], differ = s.querySelector('[data-differ]');
    differ.hidden = differ.disabled = now !== null;
    s.value = now === null ? '' : now === true ? 'yes' : now === false ? 'no' : String(now);
  };
  function show() {
    const p = products.find(x => x.product === form.elements.product.value); if (!p) return;
    Object.entries(p.dq).forEach(([d, v]) => set('dq_' + d, v));
    set('analytics', p.analytics);
    form.elements.only_unscored.checked = p.unscored > 0;
  }
  form.elements.product.addEventListener('change', show);
  show();  // the browser may have kept another product from before a reload
})();
