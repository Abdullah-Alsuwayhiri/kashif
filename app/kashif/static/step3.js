// Step 3 of an assessment: one technique at a time. The form holds every technique, so nothing that was typed is lost by going on. A question
// about ways is the same question as on its own page (web/review.py): it is fetched, answered here and saved by the same address.
(function () {
  const det = document.getElementById('det'), form = document.getElementById('tech-form'); if (!det || !form) return;
  const ask = document.getElementById('ask'), keep = document.getElementById('keep-go');
  const lines = () => [...det.querySelectorAll('li[data-for]')], shown = () => lines().filter(l => !l.hidden);
  const part = id => document.getElementById('d-' + id);
  let now = '', dirty = false;
  det.classList.add('single');

  // ---------------------------------------------------------------- which technique
  function go(id, focus) {
    if (!part(id)) return;
    now = id;
    det.querySelectorAll('.dt').forEach(s => s.classList.toggle('now', s.dataset.tid === id));
    lines().forEach(l => { const a = l.querySelector('a'); if (l.dataset.for === id) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current'); });
    const l = lines().find(x => x.dataset.for === id), box = l.closest('.tri-list');
    if (box.scrollHeight > box.clientHeight) box.scrollTop = l.offsetTop - box.offsetTop - 80;
    else l.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    const at = shown().indexOf(l);
    document.getElementById('go-prev').disabled = at === 0; document.getElementById('go-next').disabled = at === shown().length - 1;
    closeAsk();
    if (focus) document.getElementById('h-' + id).focus({ preventScroll: true });
    if (focus && det.getBoundingClientRect().top < 0) det.scrollIntoView();
    const a = part(id).querySelector('a[data-open]'); if (a) open_(a.getAttribute('href'), id);
  }
  const step = by => { const all = shown(), at = all.findIndex(l => l.dataset.for === now), to = all[at + by] || (at < 0 ? all[0] : null); if (to) go(to.dataset.for, true); };
  document.getElementById('go-prev').addEventListener('click', () => step(-1));
  document.getElementById('go-next').addEventListener('click', () => step(1));
  det.querySelector('.tri-list').addEventListener('click', e => { const l = e.target.closest('li[data-for]'); if (l) { e.preventDefault(); go(l.dataset.for, true); } });
  const from = () => { const id = location.hash.replace('#d-', ''); return location.hash.startsWith('#d-') && part(id) ? id : ''; };
  window.addEventListener('hashchange', () => { if (from()) go(from(), true); });
  // "Hide" only takes them out of the list. Their scores are saved with all others.
  if (keep) keep.addEventListener('click', () => {
    const on = keep.getAttribute('aria-pressed') !== 'true'; keep.setAttribute('aria-pressed', on);
    keep.textContent = on ? 'Show all' : keep.dataset.keep;
    lines().forEach(l => { l.hidden = on && l.dataset.sign === 'done'; });
    const l = lines().find(x => x.dataset.for === now); go(l.hidden ? shown()[0].dataset.for : now, false);
  });

  // ---------------------------------------------------------------- scores
  const names = {}; det.querySelectorAll('.scale label').forEach(l => { names[l.querySelector('input').value] = l.dataset.name; });
  const chosen = p => p.querySelector('.scale input:checked').value;
  function say(section) {  // the line of the technique in the list
    const parts = [...section.querySelectorAll('.det-part')], text = parts.map(p => { const h = p.querySelector('h4'), v = chosen(p); return (h ? h.textContent + ' ' : '') + (v === '-1' ? (h ? 'none' : 'no score') : v + (h ? '' : ' ' + names[v])); });
    lines().find(l => l.dataset.for === section.dataset.tid).querySelector('[data-short]').textContent = text.join(', ');
    const all = section.querySelector('[data-together]'); if (all) all.textContent = 'All machines together: calculated with “Save and calculate”';
  }
  function changed(p) {
    const v = chosen(p), rules = p.dataset.rulesScore, b = p.querySelector('.use-rules'), same = v === rules;
    p.querySelector('[data-origin]').textContent = (v === '-1' ? 'No score' : 'Score ' + v + ' ' + names[v]) + (rules === undefined ? '' : same ? ' · same as the rule' : ' · score of the rule: ' + rules) + ' · not saved yet';
    if (b) b.hidden = same;
    say(p.closest('.dt'));
  }
  const fit = t => { t.style.height = 'auto'; if (t.scrollHeight) t.style.height = (t.scrollHeight + 2) + 'px'; };
  form.addEventListener('change', e => {
    const s = e.target;
    if (s.matches('.scale input')) { const p = s.closest('.det-part'); changed(p); p.querySelector('.basis').open = true; }
    if (s.matches('select[data-current]')) { const r = s.closest('.vis-row').querySelector('.reason'); r.required = s.value !== s.dataset.current; r.classList.toggle('need', r.required); }
  });
  form.addEventListener('input', e => { dirty = true; if (e.target.tagName === 'TEXTAREA') fit(e.target); });
  form.addEventListener('toggle', e => { if (e.target.open) e.target.querySelectorAll('textarea').forEach(fit); }, true);
  form.addEventListener('submit', () => { dirty = false; });
  form.addEventListener('invalid', e => {  // a reason is missing in a technique that is not on the screen
    const s = e.target.closest('.dt'); if (!s || s.classList.contains('now')) return;
    e.preventDefault(); const f = e.target.closest('details'); if (f) f.open = true;
    go(s.dataset.tid, false); setTimeout(() => e.target.reportValidity(), 0);
  }, true);
  window.addEventListener('beforeunload', e => { if (dirty) e.preventDefault(); });
  form.addEventListener('click', e => {
    const b = e.target.closest('button'); if (!b) return;
    const s = b.closest('.dt');
    if (b.classList.contains('use-rules')) {
      const p = b.closest('.det-part'); dirty = true;
      p.querySelector('.scale input[value="' + p.dataset.rulesScore + '"]').checked = true;
      p.querySelector('textarea[name$="-location"]').value = p.dataset.rules; changed(p);
    }
    if (b.classList.contains('use-offer')) {
      dirty = true; s.querySelector('[data-parts]').replaceChildren(s.querySelector('template[data-offer]').content.cloneNode(true));
      s.querySelector('[data-offer-line]').textContent = 'From the rules · not saved yet'; say(s);
      s.querySelector('.scale input:checked').focus();
    }
  });

  // ---------------------------------------------------------------- the question about ways
  const closeAsk = () => { ask.hidden = true; ask.replaceChildren(); det.querySelectorAll('.dt-ways').forEach(w => { w.hidden = false; }); };
  const page = async (url, init) => { const r = await fetch(url, init); return { ok: r.ok, url: r.url, doc: new DOMParser().parseFromString(await r.text(), 'text/html') }; };
  const lost = href => { ask.replaceChildren(); const p = document.createElement('p'); p.textContent = 'The ways could not be read. '; const a = document.createElement('a'); a.href = href; a.textContent = 'Open review'; p.append(a); ask.append(p); ask.hidden = false; };
  function put(doc, id, href) {  // the question of this technique out of its own page; false = that page asks about something else
    const q = doc.getElementById('rv-form') || doc.getElementById('rv-same'); if (!q || q.querySelector('[name=t]').value !== id) return false;
    const parts = [doc.getElementById('rv-errors'), q].filter(Boolean).map(x => document.importNode(x, true)), f = parts[parts.length - 1];
    f.querySelectorAll('#rv-before, #rv-skip, #rv-next-rule, .rv-stop, .rv-card > .id, .rv-tech').forEach(x => x.remove());
    f.querySelectorAll('h1').forEach(h => { const n = document.createElement('h3'); n.id = h.id; n.append(...h.childNodes); h.replaceWith(n); });
    f.dataset.here = '1'; f.querySelectorAll('.go').forEach(b => { b.className = 'ghost'; });  // the main button of this page is the one that saves the scores
    const list = doc.getElementById('rv-rules'); if (list && !f.contains(list)) f.append(document.importNode(list, true));
    ask.replaceChildren(...parts); ask.hidden = false; part(id).querySelector('.dt-ways').hidden = true;
    if (f.id === 'rv-form') window.kashifQuestion(f);
    f.addEventListener('submit', e => { e.preventDefault(); send(f, e.submitter, id, href); });
    return true;
  }
  let asked = 0;  // only the newest request may fill the place: a reply that comes late would take away what was answered since
  async function open_(href, id) {
    const mine = ++asked, wanted = () => mine === asked && now === id;
    try { const p = await page(href); if (wanted() && !(p.ok && put(p.doc, id, href))) lost(href); } catch (e) { if (wanted()) lost(href); }
  }
  async function send(f, by, id, href) {
    const data = new URLSearchParams(new FormData(f)); if (by && by.name) data.append(by.name, by.value);
    f.querySelectorAll('button').forEach(b => { b.disabled = true; });
    const mine = ++asked, wanted = () => mine === asked && now === id;  // no: another technique is on the screen by now
    let p; try { p = await page(f.getAttribute('action'), { method: 'POST', body: data }); } catch (e) { if (wanted()) lost(href); return; }
    if (!p.ok && !wanted()) return;
    if (!p.ok) { if (!put(p.doc, id, href)) lost(href); return; }
    if (f.id === 'rv-same') { if (wanted() && !put(p.doc, id, href)) lost(href); return; }  // nothing was saved: the ways come next
    await fresh(p.doc.querySelector('.rv-flash'), id);
    if (wanted() && !put(p.doc, id, href)) closeAsk();
  }
  // the page again, for the parts that an answer changes; the scores that were typed stay
  async function fresh(flash, id) {
    const { doc } = await page(location.pathname);
    doc.querySelectorAll('.dt-ways').forEach(w => { const mine = document.getElementById(w.id); if (mine) mine.replaceWith(document.importNode(w, true)); });
    lines().forEach(l => {
      const x = doc.querySelector('li[data-for="' + l.dataset.for + '"]'); if (!x) return;
      const text = l.querySelector('[data-short]').textContent; l.dataset.sign = x.dataset.sign;
      l.querySelector('a').firstElementChild.replaceWith(document.importNode(x.querySelector('a').firstElementChild, true));
      l.querySelector('small').replaceWith(document.importNode(x.querySelector('small'), true)); l.querySelector('[data-short]').textContent = text;
    });
    const h = doc.getElementById('headline'); document.getElementById('headline').replaceWith(document.importNode(h, true));
    const next = document.getElementById('ways-next'), its = doc.getElementById('ways-next'); if (next) { if (its) next.replaceWith(document.importNode(its, true)); else next.remove(); }
    document.querySelectorAll('.rv-flash').forEach(x => x.remove());
    const said = flash || document.importNode(doc.getElementById('headline'), false); if (!flash) return;
    const box = document.importNode(said, true); part(id).querySelector('.dt-ways').before(box);
    const undo = box.querySelector('form'); if (undo) undo.addEventListener('submit', async e => {
      e.preventDefault(); const p = await page(undo.getAttribute('action'), { method: 'POST', body: new URLSearchParams(new FormData(undo)) });
      if (p.ok) { await fresh(null, id); go(id, false); } else box.textContent = 'Not undone: the rule set was changed after that answer.';
    });
  }
  form.addEventListener('click', e => {
    const a = e.target.closest('a[data-ask]'); if (!a || e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault(); open_(a.getAttribute('href'), now);
  });

  // ---------------------------------------------------------------- keys. Y, N and U belong to the question (review.js)
  document.addEventListener('keydown', e => {
    if (e.target.closest('textarea, select, input[type=text], [contenteditable]') || e.ctrlKey || e.metaKey || e.altKey) return;
    const k = e.key.toLowerCase();
    if (k === 'j' || k === 'k') { e.preventDefault(); step(k === 'j' ? 1 : -1); return; }
    if (!/^[0-5]$/.test(k) || !part(now)) return;
    const at = e.target.closest('.det-part') || part(now).querySelector('.det-part'), r = at.querySelector('.scale input[value="' + k + '"]');
    e.preventDefault(); r.click(); r.focus({ preventScroll: true });
  });
  const open1 = lines().find(l => l.dataset.sign === 'open') || lines().find(l => l.dataset.sign !== 'done') || lines()[0];
  go(from() || (open1 && open1.dataset.for), false);
})();
