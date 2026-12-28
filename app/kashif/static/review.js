// The guided review: what the answers do, keys, help on request. Without it every page works with plain check boxes. The count at the top
// is of saved answers only, so it does not change while the user chooses.
(function () {
  const will = document.getElementById('rv-will'), save = document.getElementById('rv-save');
  const low = x => x.trim().toLowerCase(), json = x => JSON.parse(x || '[]');
  const s = (n, word) => n + ' ' + word + (n === 1 ? '' : 's');

  // how far rules reach, as services/ways.py Env.reach() works it out: 'full', 'part' or ''
  function reach(rules, need) {
    const mine = rules.filter(r => r && r.s > 0);
    if (!mine.length) return '';
    if (mine.some(r => !r.g.length)) return 'full';
    const on = new Set(mine.flatMap(r => r.g).map(low)), all = [...new Set(need.map(low))];
    if (!all.length) return 'part';
    const n = all.filter(g => on.has(g)).length;
    return n === all.length ? 'full' : n ? 'part' : '';
  }
  // published rules: asked for only when the user opens the line
  document.querySelectorAll('details[data-public]').forEach(d => d.addEventListener('toggle', async () => {
    if (!d.open || d.dataset.done) return;
    d.dataset.done = '1'; const box = d.querySelector('.rv-public');
    try { const r = await fetch(d.dataset.public); if (!r.ok) throw 0; box.innerHTML = await r.text(); }  // made and escaped by the server
    catch (e) { box.textContent = 'The public rules could not be read. Close this line and open it again.'; delete d.dataset.done; }
  }));

  const opener = document.querySelector('[data-open-all]');
  if (opener) opener.addEventListener('click', () => {
    const on = opener.getAttribute('aria-pressed') !== 'true';
    document.querySelectorAll('.rv-way .rv-more, .rv-quick .rv-d:not([data-public])').forEach(d => { d.open = on; });
    opener.setAttribute('aria-pressed', on); opener.textContent = on ? 'Hide the steps' : 'Show the steps of every way';
  });

  const undo = document.getElementById('rv-undo');
  const typing = e => e.target.closest('textarea, select, input[type=text], [contenteditable]') || e.ctrlKey || e.metaKey || e.altKey;
  document.addEventListener('keydown', e => { if (e.key.toLowerCase() === 'u' && undo && !typing(e)) { e.preventDefault(); undo.requestSubmit(); } });

  // ---------------------------------------------------------------- several yes-or-no questions
  const quick = document.getElementById('rv-quick');
  if (quick) {
    const asks = [...quick.querySelectorAll('[data-ask]')];
    const own = a => (a.querySelector('input[type=radio]:checked') || {}).value || '';
    const first = a => a.closest('.rv-quick').querySelector('[data-ask]');
    const answer = a => own(a) || (own(first(a)) === 'na' ? 'na' : '');  // "cannot happen" is about the attack, so it holds for every rule
    const show = () => {
      asks.forEach(a => { a.dataset.answer = answer(a); a.classList.toggle('off', own(first(a)) === 'na' && a !== first(a)); });
      const n = asks.filter(answer).length, open = asks.length - n;
      will.textContent = n ? s(n, 'answer') + (open ? '; ' + open + ' stay open' : '') + '.' : 'Questions without an answer stay open.';
      save.textContent = n ? 'Save ' + s(n, 'answer') + ' and go on' : 'Leave these for later';
    };
    const current = () => document.activeElement.closest('[data-ask]') || asks.find(a => !answer(a)) || asks[0];
    const mark = a => asks.forEach(x => x.classList.toggle('now', x === a));
    quick.addEventListener('change', show);
    quick.addEventListener('focusin', () => mark(current()));
    document.addEventListener('keydown', e => {
      const v = { y: 'yes', n: 'no' }[e.key.toLowerCase()];
      if (e.key === 'Enter' && !e.target.closest('a, button, summary, textarea, input[type=text]')) { e.preventDefault(); quick.requestSubmit(); return; }
      if (!v || typing(e)) return;
      e.preventDefault();
      const a = current(); a.querySelector('input[value=' + v + ']').checked = true; show();
      const next = asks.slice(asks.indexOf(a) + 1).find(x => !answer(x)) || asks.find(x => !answer(x));
      const to = next ? next.querySelector('input[type=radio]') : save;
      to.focus({ preventScroll: true }); (next || save).scrollIntoView({ block: 'nearest' }); if (next) mark(next);
    });
    show(); mark(current());
    return;
  }

  // ---------------------------------------------------------------- one rule and one technique
  const form = document.getElementById('rv-form'); if (!form) return;
  const rows = [...form.querySelectorAll('.rv-way')], known = json(form.dataset.rules), machines = json(form.dataset.groups), mine = json(form.dataset.mine);
  const field = (row, name) => form.elements[name + '/' + row.dataset.n];
  const box = row => row.querySelector('[data-all]'), isNa = row => field(row, 'na').checked, sameTo = row => field(row, 'repeats').value;
  const add = (parent, tag, text, cls) => { const x = document.createElement(tag); x.textContent = text; if (cls) x.className = cls; parent.append(x); return x; };
  let extra = {};  // ways that share words with a pasted search

  function show() {
    let covered = 0, some = 0, counted = 0, na = 0, ticked = 0;
    rows.forEach(row => {
      const on = box(row).checked, by = row.querySelector('.rv-by'), hint = row.querySelector('[data-extra]'), words = extra[row.dataset.way];
      row.classList.toggle('on', on); row.classList.toggle('out', isNa(row) || !!sameTo(row));
      if (by) by.hidden = !on;
      row.querySelector('[data-na-tag]').hidden = !isNa(row);
      hint.hidden = !words; if (words) { hint.replaceChildren('Your search also has '); words.forEach((w, i) => { if (i) hint.append(', '); add(hint, 'mark', w); }); }
      ticked += on;
      if (isNa(row)) { na += 1; return; }
      if (sameTo(row)) return;
      counted += 1;
      const with_ = [row, ...rows.filter(x => x !== row && !isNa(x) && low(sameTo(x)) === low(row.dataset.way))];  // the rules of a repeat come along
      const typed = with_.map(x => field(x, 'more').value.trim()).filter(Boolean).map(l => known.find(r => low(r.l) === low(l)) || { s: 1, g: [] });
      const labels = with_.flatMap(x => (box(x).checked ? mine : []).concat(json(x.dataset.others)));
      const only = json(row.dataset.only), r = reach(labels.map(l => known.find(k => k.l === l)).concat(typed), only.length ? only : machines);
      covered += r === 'full'; some += r === 'part';
    });
    will.textContent = 'After saving, this attack has ' + covered + ' of ' + s(counted, 'way') + ' covered' + (some ? ', ' + some + ' on some machines only' : '')
      + (na ? '; ' + na + ' cannot happen here' : '') + '.';
    save.textContent = (ticked ? 'Save. ' : 'None of these. ') + (save.dataset.next === 'Next rule' ? 'Next rule' : 'Go on') + ' →';
    form.querySelectorAll('[data-elsewhere]').forEach(h => { h.hidden = isNa(h.closest('.rv-way')); });
  }
  form.addEventListener('change', e => {
    const row = e.target.closest('.rv-way');
    if (row && e.target.name === 'na/' + row.dataset.n && e.target.checked) { box(row).checked = false; field(row, 'repeats').value = ''; }
    if (row && e.target === box(row) && e.target.checked) field(row, 'na').checked = false;
    show();
  });
  form.addEventListener('input', e => { if (e.target.name && e.target.name.startsWith('more/')) show(); });
  form.addEventListener('click', e => {
    const na = e.target.closest('[data-na]');
    if (na) { const f = form.elements['na/' + na.dataset.na]; f.checked = true; f.dispatchEvent(new Event('change', { bubbles: true })); }
  });
  document.addEventListener('keydown', e => {
    if (typing(e)) return;
    if (/^[1-9]$/.test(e.key) && rows[e.key - 1]) { e.preventDefault(); box(rows[e.key - 1]).click(); }
    else if (e.key === 'Enter' && !e.target.closest('a, button, summary')) { e.preventDefault(); form.requestSubmit(); }
    else if (e.key.toLowerCase() === 's') { const a = document.getElementById('rv-skip'); if (a) { e.preventDefault(); a.click(); } }
  });
  const compare = document.getElementById('rv-compare');
  if (compare) compare.addEventListener('click', async () => {
    const said = document.getElementById('rv-compared'), text = document.getElementById('rv-text').value;
    if (!text.trim()) { said.textContent = 'Paste the search first.'; return; }
    const r = await fetch(compare.dataset.url, { method: 'POST', body: new URLSearchParams({ text, t: compare.dataset.t }) });
    if (!r.ok) { said.textContent = 'It could not be compared.'; return; }
    extra = (await r.json()).fits; const n = Object.keys(extra).length;
    said.textContent = n ? s(n, 'way') + ' marked above. It is a hint: you decide.' : 'No way stands out: the search has no rare word of one of these ways.';
    show();
  });
  show();
})();
