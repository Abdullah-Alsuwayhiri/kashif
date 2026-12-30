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
  document.addEventListener('toggle', async e => {
    const d = e.target; if (!d.matches || !d.matches('details[data-public]') || !d.open || d.dataset.done) return;
    d.dataset.done = '1'; const box = d.querySelector('.rv-public');
    try { const r = await fetch(d.dataset.public); if (!r.ok) throw 0; box.innerHTML = await r.text(); }  // made and escaped by the server
    catch (x) { box.textContent = 'The published rules could not be read. Open this line again.'; delete d.dataset.done; }
  }, true);

  document.addEventListener('click', e => {
    const opener = e.target.closest('[data-open-all]'); if (!opener) return;
    const on = opener.getAttribute('aria-pressed') !== 'true';
    document.querySelectorAll('.rv-way .rv-more, .rv-quick .rv-d:not([data-public])').forEach(d => { d.open = on; });
    opener.setAttribute('aria-pressed', on); opener.textContent = on ? 'Hide all steps' : 'Show all steps';
  });

  const now = document.querySelector('#rv-list [aria-current]');  // the technique in question, also in a long list
  if (now) { const box = document.getElementById('rv-list'); box.scrollTop = now.offsetTop - box.offsetTop - 60; }
  const press = id => { const a = document.getElementById(id); if (a) a.click(); return !!a; };
  const typing = e => e.target.closest('textarea, select, input[type=text], [contenteditable]') || e.ctrlKey || e.metaKey || e.altKey;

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
      will.textContent = 'Answered: ' + n + '/' + asks.length + (n ? ' · not saved yet' : '');
      save.textContent = n ? 'Save' : 'Skip';
    };
    const current = () => document.activeElement.closest('[data-ask]') || asks.find(a => !answer(a)) || asks[0];
    const mark = a => asks.forEach(x => x.classList.toggle('now', x === a));
    quick.addEventListener('change', show);
    quick.addEventListener('focusin', () => mark(current()));
    document.addEventListener('keydown', e => {
      const k = e.key.toLowerCase(), v = { y: 'yes', n: 'no', u: 'owner' }[k];
      if (e.key === 'Enter' && !e.target.closest('a, button, summary, textarea, input[type=text]')) { e.preventDefault(); quick.requestSubmit(); return; }
      if (typing(e)) return;
      if (k === 'j' || k === 'k') { const x = asks[asks.indexOf(current()) + (k === 'j' ? 1 : -1)]; if (x) { e.preventDefault(); x.querySelector('input[type=radio]').focus(); mark(x); } return; }
      if (!v) return;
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
  function question(form) {
  const will = form.querySelector('#rv-will'), save = form.querySelector('#rv-save'), here_ = !!form.dataset.here;  // here = inside step 3 of an assessment
  const rows = [...form.querySelectorAll('.rv-way')], known = json(form.dataset.rules), machines = json(form.dataset.groups), mine = json(form.dataset.mine);
  const field = (row, name) => form.elements[name + '/' + row.dataset.n];
  const box = row => row.querySelector('[data-all]'), no = row => row.querySelector('[data-none]'), isNa = row => field(row, 'na').checked, sameTo = row => field(row, 'repeats').value;
  const said = row => box(row).checked || no(row).checked || isNa(row) || !!sameTo(row);
  let here = rows.find(r => !said(r)) || rows[0];  // the way the keys answer
  const mark = row => { here = row; rows.forEach(r => r.classList.toggle('now', r === row)); };
  const rest = document.getElementById('rv-rest');
  const add = (parent, tag, text, cls) => { const x = document.createElement(tag); x.textContent = text; if (cls) x.className = cls; parent.append(x); return x; };
  let extra = {};  // ways that share words with a pasted search

  function show() {
    let covered = 0, some = 0, counted = 0, na = 0, ticked = 0;
    rows.forEach(row => {
      const on = box(row).checked, by = row.querySelector('.rv-by'), hint = row.querySelector('[data-extra]'), words = extra[row.dataset.way];
      row.classList.toggle('on', on); row.classList.toggle('out', isNa(row) || !!sameTo(row));
      if (by) by.hidden = !on;
      row.querySelector('[data-na-tag]').hidden = !isNa(row);
      hint.hidden = !words; if (words) { hint.replaceChildren('Same words as the search: '); words.forEach((w, i) => { if (i) hint.append(', '); add(hint, 'mark', w); }); }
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
    const open = rows.filter(r => !said(r)).length;
    save.disabled = open > 0; if (rest) rest.disabled = !open;
    if (open) will.textContent = 'Answered: ' + (rows.length - open) + '/' + rows.length + ' · not saved yet';
    else will.textContent = 'After saving: ' + covered + '/' + s(counted, 'way') + (some ? ' · ' + some + ' on some machines only' : '')
      + (na ? ' · ' + na + ' not applicable' : '');
    save.textContent = 'Save';
    form.querySelectorAll('[data-elsewhere]').forEach(h => { h.hidden = isNa(h.closest('.rv-way')); });
  }
  form.addEventListener('change', e => {
    const row = e.target.closest('.rv-way');
    if (row && e.target.name === 'na/' + row.dataset.n && e.target.checked) { box(row).checked = no(row).checked = false; field(row, 'repeats').value = ''; }
    if (row) mark(row);
    if (row && (e.target === box(row) || e.target === no(row)) && e.target.checked) field(row, 'na').checked = false;
    show();
  });
  form.addEventListener('input', e => { if (e.target.name && e.target.name.startsWith('more/')) show(); });
  form.addEventListener('click', e => {
    const na = e.target.closest('[data-na]');
    if (e.target === rest) { e.preventDefault(); rows.filter(r => !said(r)).forEach(r => { no(r).checked = true; }); show(); save.focus(); return; }  // nobody pressed Save yet
    if (na) { const f = form.elements['na/' + na.dataset.na]; f.checked = true; f.dispatchEvent(new Event('change', { bubbles: true })); }
  });
  document.addEventListener('keydown', e => {
    if (!form.isConnected || typing(e)) return;
    const k = e.key.toLowerCase(), way = (here_ ? { u: 'rv-owner' } : { j: 'rv-skip', k: 'rv-before', u: 'rv-owner' })[k];
    const go = row => { mark(row); row.scrollIntoView({ block: 'nearest' }); };
    if (!here_ && /^[1-9]$/.test(k) && rows[k - 1]) { e.preventDefault(); go(rows[k - 1]); box(rows[k - 1]).focus(); }
    else if (k === 'y' || k === 'n') {
      if (!here) return;
      e.preventDefault(); (k === 'y' ? box : no)(here).click();
      const next = rows.slice(rows.indexOf(here) + 1).find(r => !said(r)) || rows.find(r => !said(r));
      if (next) { go(next); box(next).focus({ preventScroll: true }); } else save.focus();
    }
    else if (e.key === 'Enter' && !e.target.closest('a, button, summary') && (!here_ || form.contains(e.target))) { e.preventDefault(); if (!save.disabled) form.requestSubmit(save); }
    else if (way && press(way)) e.preventDefault();
  });
  const compare = document.getElementById('rv-compare');
  if (compare) compare.addEventListener('click', async () => {
    const said = document.getElementById('rv-compared'), text = document.getElementById('rv-text').value;
    if (!text.trim()) { said.textContent = 'Search is empty'; return; }
    const r = await fetch(compare.dataset.url, { method: 'POST', body: new URLSearchParams({ text, t: compare.dataset.t }) });
    if (!r.ok) { said.textContent = 'Not compared: error'; return; }
    extra = (await r.json()).fits; const n = Object.keys(extra).length;
    said.textContent = n ? s(n, 'way') + ' with the same words' : 'No way with the same words';
    show();
  });
  if (here) mark(here);
  show();
  }
  window.kashifQuestion = question;
  const form = document.getElementById('rv-form'); if (form) question(form);
})();
