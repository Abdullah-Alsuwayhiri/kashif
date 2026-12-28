// The ways page: rules as tags with a searchable list, the count after saving, and a warning before leaving with unsaved choices.
// Without this script the page works too: tags are check boxes, and the server checks everything.
(function () {
  const filter = document.getElementById('ways-filter');
  if (filter) filter.addEventListener('change', e => {  // a filter works as soon as it is chosen; the search box has its button
    if (e.target.tagName !== 'SELECT') return;
    if (e.target.name === 'threat' && e.target.value) filter.elements.show.value = 'threat';
    filter.submit();
  });
  const form = document.getElementById('ways-form');
  if (!form) return;
  const rules = JSON.parse(document.getElementById('my-rules-data').textContent);  // {l: label, t: techniques, n: new, not saved yet}
  const tools = JSON.parse(document.getElementById('tools-data').textContent);  // where rules run: SIEM, EDR, ...
  const low = x => x.trim().toLowerCase();
  const spelled = text => {  // "siem: x" is written as this rule set writes it: "SIEM: x"
    const i = text.indexOf(':'), t = i > 0 && text.slice(i + 1).trim() && tools.find(s => low(s) === low(text.slice(0, i)));
    return t ? t + ': ' + text.slice(i + 1).trim() : text;
  };
  const find = text => rules.find(r => low(r.l) === low(text));
  const state = document.getElementById('ways-state'), start = state.textContent;
  let refused = !!form.dataset.refused, saving = false, open = null, serial = 0;

  const field = (tr, name) => tr.querySelector(`[name^="${name}/"]`);
  const tags = tr => [...tr.querySelectorAll('.rule-tag')].map(t => t.dataset.label);
  const onlyOn = tr => [...tr.querySelectorAll('.way-only input[type=checkbox]:checked')].map(i => i.value);
  const isBlank = tr => tr.classList.contains('new-way') && !field(tr, 'way').value.trim() && !tags(tr).length && !field(tr, 'add').value.trim() && !field(tr, 'reason').value;

  // ---- what a way says now, against what is saved
  function saved(tr) { const w = field(tr, 'was'); return w ? JSON.parse(w.value) : null; }
  function isChanged(tr) {
    if (isBlank(tr)) return false;
    const was = saved(tr), gone = field(tr, 'remove');
    if (!was || (gone && gone.checked) || field(tr, 'add').value.trim()) return true;
    const reason = field(tr, 'reason').value, mine = reason ? [] : tags(tr);
    const choice = reason || (mine.length ? 'rule' : was[0] ? 'none' : '');
    if (repeatsOf(tr) !== was[2]) return true;
    const same = (a, b) => a.length === b.length && a.every(x => b.some(y => low(x) === low(y)));
    return choice !== was[0] || !same(mine, was[1]) || !same(onlyOn(tr), was[3]);
  }
  const inUse = card => [...card.querySelectorAll('tr.way')].filter(tr => !isBlank(tr) && !(field(tr, 'remove') || {}).checked);
  const isCounted = tr => !field(tr, 'reason').value;

  // ---- leaving a way out of the count
  const dialog = document.getElementById('way-ask');
  function ask(text, yes, go) {  // nothing changes unless the user says so
    document.getElementById('way-ask-q').textContent = text;
    dialog.querySelector('[data-ask=yes]').textContent = yes;
    dialog.onclick = e => { const b = e.target.closest('[data-ask]'); if (b) { dialog.close(); if (b.dataset.ask === 'yes') go(); } };
    dialog.showModal();
  }
  function choose(select, value) {  // also a value that is not in the list the server made
    select.value = value;
    if (select.value !== value) { const o = document.createElement('option'); o.value = value; select.append(o); select.value = value; }
  }
  function setReason(tr, reason, drop, repeats) {
    choose(field(tr, 'reason'), reason); choose(field(tr, 'repeats'), repeats || ''); field(tr, 'drop').checked = drop;
    touch(tr);
  }
  // A row that gets shorter while the mouse button is down would move the thing under the pointer away, and the click would be lost.
  let pressed = false;
  document.addEventListener('pointerdown', () => { pressed = true; }, true);
  ['pointerup', 'pointercancel'].forEach(k => document.addEventListener(k, () => { pressed = false; }, true));
  function released(go) {
    if (!pressed) { go(); return; }
    const end = () => { ['pointerup', 'pointercancel'].forEach(k => document.removeEventListener(k, end, true)); setTimeout(go, 0); };
    ['pointerup', 'pointercancel'].forEach(k => document.addEventListener(k, end, true));
  }
  function hold(tr) { if (pressed) { tr.style.height = tr.offsetHeight + 'px'; released(() => { tr.style.height = ''; }); } }
  const nameOf = tr => field(tr, 'way').value.trim();
  const repeatsOf = tr => field(tr, 'reason').value === 'other' ? field(tr, 'repeats').value : '';

  // ---- "This is a repeat of another way": the steps of both side by side; no named way, no change
  const cmp = document.getElementById('way-compare'), cmpPick = document.getElementById('way-compare-pick');
  const part = n => cmp.querySelector('[data-cmp=' + n + ']');
  function stepsOf(tr) {
    const box = document.createElement('div'), d = tr && tr.querySelector('details.steps');
    if (d) [...d.children].forEach(x => { if (x.tagName !== 'SUMMARY') box.append(x.cloneNode(true)); });
    else if (tr) box.textContent = 'A way of your own: it has no steps.';
    return box;
  }
  function compare(tr, wanted) {
    const others = inUse(tr.closest('.way-card')).filter(x => x !== tr && (isCounted(x) || nameOf(x) === wanted));
    const chosen = () => others.find(x => nameOf(x) === cmpPick.value);
    cmpPick.replaceChildren(new Option('Pick the way it repeats …', ''), ...others.map(x => new Option(nameOf(x), nameOf(x))));
    cmpPick.value = others.some(x => nameOf(x) === wanted) ? wanted : '';
    const show = () => {
      const o = chosen(), mine = tags(tr);
      part('name').textContent = nameOf(tr); part('mine').replaceChildren(stepsOf(tr)); part('other').replaceChildren(stepsOf(o));
      part('rules').hidden = !mine.length || !o;
      part('rules').querySelector('span').textContent = 'Move your ' + (mine.length === 1 ? 'rule' : 'rules') + ' “' + mine.join('”, “') + '” to “' + (o ? nameOf(o) : '') + '”';
      cmp.querySelector('[data-cmp-yes]').disabled = !o; cmp.querySelector('[data-cmp-swap]').hidden = !o || !!pointing(tr).length || !!pointing(o).length;
    };
    cmpPick.onchange = show;
    cmp.onclick = e => {
      if (e.target.closest('[data-cmp-no]')) cmp.close();
      else if (e.target.closest('[data-cmp-swap]')) { const o = chosen(); cmp.close(); compare(o, nameOf(tr)); }
      else if (e.target.closest('[data-cmp-yes]') && chosen()) {
        const o = chosen(), mine = tags(tr), move = part('rules').querySelector('input').checked;
        cmp.close(); if (!isCounted(o)) setReason(o, '', false);
        setReason(tr, 'other', mine.length > 0, nameOf(o));
        if (move) mine.forEach(label => put(o, label, false));
      }
    };
    part('rules').querySelector('input').checked = true; show();
    if (!cmp.open) cmp.showModal();
  }
  const pointing = tr => inUse(tr.closest('.way-card')).filter(x => x !== tr && low(repeatsOf(x)) === low(nameOf(tr)) && nameOf(tr));
  function leaveOut(tr, reason) {
    const mine = tags(tr), n = mine.length;
    if (!n) { setReason(tr, reason, false); return; }
    ask((n === 1 ? 'The rule “' + mine[0] + '” detects' : n + ' of your rules detect') + ' “' + field(tr, 'way').value + '”. If you leave this way out of the count, '
      + (n === 1 ? 'the rule is' : 'they are') + ' taken off it. The ' + (n === 1 ? 'rule itself stays' : 'rules themselves stay') + ' in your list.',
      'Take the ' + (n === 1 ? 'rule' : 'rules') + ' off and leave the way out', () => setReason(tr, reason, true));
  }
  form.addEventListener('click', e => {
    const more = e.target.closest('.way-more');
    if (more) { const tr = more.closest('tr'); tr.classList.add('adding'); field(tr, 'add').focus(); return; }
    const b = e.target.closest('[data-leave], [data-count], [data-compare]'); if (!b) return;
    const tr = b.closest('tr'), like = tr.querySelector('.way-like');
    if (b.dataset.leave === 'other') compare(tr, '');
    else if ('compare' in b.dataset) compare(tr, repeatsOf(tr) || (like ? like.dataset.like : ''));
    else if (b.dataset.leave) leaveOut(tr, b.dataset.leave);
    else setReason(tr, '', false);
  });
  function showLinks(tr, rows) {
    const links = tr.querySelector('.way-links'); if (!links) return;
    const reason = field(tr, 'reason').value, to = repeatsOf(tr), from = pointing(tr), like = tr.querySelector('.way-like');
    links.querySelector('[data-leave=na]').hidden = !!reason || !!from.length;
    links.querySelector('[data-leave=other]').hidden = !!reason || !!from.length || !rows.some(x => x !== tr && isCounted(x));
    links.querySelector('.way-out').hidden = !reason; links.querySelector('.way-from').hidden = !!reason || !from.length;
    links.querySelector('.way-from').textContent = 'Counted as one with this: ' + from.map(x => '“' + nameOf(x) + '”').join(', ');
    links.querySelector('[data-why]').textContent = reason === 'na' ? 'it cannot happen here.' : to ? 'a repeat of “' + to + '”.' : 'marked as a repeat, but of which way?';
    links.querySelector('[data-compare]').hidden = reason !== 'other';
    links.querySelector('[data-compare]').textContent = to ? 'Compare' : 'Say which one';
    if (like) {
      const o = rows.find(x => low(nameOf(x)) === low(like.dataset.like));
      like.hidden = !!reason || !o || !isCounted(o) || !!from.length;
    }
  }

  // how far the rules of a way reach, as services/ways.py Env.reach() works it out: 'full', 'part' or '' (a rule that is new has score 1)
  function reach(card, tr) {
    const mine = tags(tr).map(find).filter(r => r && (r.n || r.s > 0));
    if (!mine.length) return '';
    if (mine.some(r => !(r.g || []).length)) return 'full';
    const on = new Set(mine.flatMap(r => r.g).map(low)), only = onlyOn(tr), need = [...new Set((only.length ? only : JSON.parse(card.dataset.groups)).map(low))];
    if (!need.length) return 'part';
    const n = need.filter(g => on.has(g)).length;
    return n === need.length ? 'full' : n ? 'part' : '';
  }
  function refresh(card) {
    const rows = inUse(card);
    const tick = card.querySelector('.way-reviewed input');
    const changed = [...card.querySelectorAll('tr.way')].some(isChanged) || !!(tick && tick.checked);
    card.classList.toggle('changed', changed);
    const counted = rows.filter(isCounted);
    const state_ = counted.map(tr => reach(card, tr)), some = state_.filter(s => s === 'part').length;
    const after = card.querySelector('.way-after');
    after.hidden = !changed;
    const out = k => rows.filter(tr => field(tr, 'reason').value === k).length, twice = out('other'), never = out('na');
    after.textContent = 'after saving: ' + state_.filter(s => s === 'full').length + ' of ' + counted.length + (counted.length === 1 ? ' way' : ' ways')
      + (some ? '; ' + some + ' more on some machines only' : '')
      + (twice ? '; ' + twice + ' counted as ' + (twice === 1 ? 'a repeat' : 'repeats') : '') + (never ? '; ' + never + ' cannot happen here' : '');
    showFree(card, rows);
    card.querySelector('.way-half').hidden = 2 * (twice + never) <= rows.length;
    rows.forEach(tr => {
      showLinks(tr, rows);
      const reason = field(tr, 'reason').value, none = tr.querySelector('.way-none'), was = saved(tr);
      tr.classList.toggle('has-rule', tags(tr).length > 0 || !!reason);
      tr.querySelector('.way-rules').hidden = !!reason;
      tr.querySelectorAll('.way-rules input').forEach(i => { i.disabled = !!reason; });
      const off = reason ? tags(tr).length : 0;
      if (off) none.textContent = 'Saving takes ' + off + (off === 1 ? ' rule' : ' rules') + ' off this way, as you chose.';
      else if (!was || reason || tags(tr).length || !(was[0] || changed)) none.textContent = '';
      else if (!none.querySelector('a')) {
        none.textContent = 'No rule. ';
        const a = document.createElement('a'); a.href = '/sigma?t=' + card.dataset.tid; a.target = '_blank'; a.rel = 'noopener'; a.textContent = 'Look for a public rule'; none.append(a);
      }
    });
    const n = form.querySelectorAll('.way-card.changed').length;
    const text = n ? n + (n === 1 ? ' technique' : ' techniques') + ' changed, not saved yet.' : '';
    state.textContent = refused ? 'Not saved. Correct the problem above, then save again. ' + text : text || start;
  }
  function hint(tr) {
    const tid = tr.closest('.way-card').dataset.tid, box = tr.querySelector('.way-hint'), text = field(tr, 'add').value.trim(), out = [];
    if (text && !find(text) && !open) out.push('“' + text + '” is not one of your rules. Pick one from the list, or add it as a new rule.');
    tags(tr).map(find).filter(Boolean).forEach(r => {
      if (r.n) out.push('“' + r.l + '” is new: it will be tagged with ' + tid + ' and start with score 1 (Basic).');
      else if (!r.t.includes(tid)) out.push('“' + r.l + '” is not tagged with ' + tid + ', so it does not count for the detection score of it.');
    });
    box.textContent = out.join(' '); box.hidden = !out.length;
  }
  // ---- "Your rules tagged with it, without a way": one press beside a way puts such a rule on it
  const freeOf = card => { const box = card.querySelector('.no-way'); return box ? JSON.parse(box.dataset.rules) : []; };
  form.querySelectorAll('.way-card').forEach(card => {
    freeOf(card).slice(0, 3).reverse().forEach(label => card.querySelectorAll('tr.way:not(.new-way)').forEach(tr => {
      const b = document.createElement('button');
      b.type = 'button'; b.className = 'link way-place'; b.dataset.label = label; b.textContent = '+ ' + label;
      b.setAttribute('aria-label', 'Put ' + label + ' on ' + nameOf(tr));
      b.addEventListener('click', () => { put(tr, label, false); field(tr, 'add').closest('.way-rules').querySelector('.way-more').focus(); });
      field(tr, 'add').after(b);
    }));
  });
  function showFree(card, rows) {
    const free = freeOf(card); if (!free.length) return;
    const on = new Set(rows.filter(isCounted).flatMap(tags).map(low)), left = free.filter(x => !on.has(low(x)));
    card.querySelector('.no-way').hidden = !left.length; card.querySelector('.no-way b').textContent = left.join('; ');
    rows.forEach(tr => { const mine = tags(tr).map(low); tr.querySelectorAll('.way-place').forEach(b => { b.hidden = mine.includes(low(b.dataset.label)); }); });
  }
  const touch = tr => { hint(tr); refresh(tr.closest('.way-card')); };

  // ---- tags
  function dress(tag, label, isNew) {  // a check box without the script, a tag with an × here
    const name = tag.querySelector('input').name;
    tag.dataset.label = label; tag.textContent = label + (isNew ? ' (new)' : '');
    const add = n => { const i = document.createElement('input'); i.type = 'hidden'; i.name = n; i.value = label; tag.append(i); };
    add(name); if (isNew) add(name.replace(/^rule/, 'new'));
    const x = document.createElement('button');
    x.type = 'button'; x.className = 'tag-x'; x.textContent = '×'; x.setAttribute('aria-label', 'Take off ' + label);
    x.addEventListener('click', () => { const tr = tag.closest('tr'); tag.remove(); forget(label); touch(tr); if (!tags(tr).length) field(tr, 'add').focus(); });
    tag.append(x);
  }
  function forget(label) {  // a new rule that no way has any more is not offered any more
    const r = find(label);
    if (r && r.n && ![...form.querySelectorAll('.rule-tag')].some(t => low(t.dataset.label) === low(label))) rules.splice(rules.indexOf(r), 1);
  }
  function put(tr, label, isNew) {
    const input = field(tr, 'add'), known = find(label);
    label = known ? known.l : spelled(label); isNew = known ? !!known.n : isNew;
    if (!known) rules.push({ l: label, t: [tr.closest('.way-card').dataset.tid], n: true });
    input.value = '';
    if (!tags(tr).some(t => low(t) === low(label))) {
      const tag = document.createElement('span'), i = document.createElement('input');
      tag.className = 'rule-tag'; i.name = input.name.replace(/^add/, 'rule'); tag.append(i);
      dress(tag, label, isNew); tr.querySelector('.tags').append(tag);
    }
    touch(tr);
  }

  // ---- the list under the field
  function close() {
    if (!open) return;
    open.list.remove(); open.input.setAttribute('aria-expanded', 'false'); open.input.removeAttribute('aria-activedescendant'); open = null;
  }
  function pick(input, o) { close(); put(input.closest('tr'), o.label, o.isNew); input.focus(); close(); }
  function show(input) {
    close();
    const tr = input.closest('tr'), text = low(input.value), tid = tr.closest('.way-card').dataset.tid, has = tags(tr).map(low);
    const hit = rules.filter(r => !has.includes(low(r.l)) && text.split(/\s+/).every(w => low(r.l).includes(w)));
    const list = document.createElement('ul');
    list.className = 'rule-list'; list.setAttribute('role', 'listbox'); list.id = 'rule-list-' + (++serial);
    const options = [];
    const head = t => { const li = document.createElement('li'); li.className = 'rule-head'; li.setAttribute('role', 'presentation'); li.textContent = t; list.append(li); };
    const add = (r, isNew) => {
      const li = document.createElement('li');
      li.setAttribute('role', 'option'); li.id = list.id + '-' + options.length;
      li.textContent = isNew ? 'Add “' + r.l + '” as a new rule' + (tools.some(s => low(r.l).startsWith(low(s) + ':')) ? '' : ', without a tool') : r.l + (r.n ? ' (new, not saved yet)' : '');
      const o = { li, label: r.l, isNew };
      li.addEventListener('mousedown', e => { e.preventDefault(); pick(input, o); });
      options.push(o); list.append(li);
    };
    const mine = hit.filter(r => r.n || r.t.includes(tid)), others = hit.filter(r => !r.n && !r.t.includes(tid));
    if (mine.length) { head('Tagged with ' + tid); mine.forEach(r => add(r, false)); }
    if (others.length) { head('Your other rules'); others.slice(0, 200).forEach(r => add(r, false)); }
    if (others.length > 200) head('Type to see more');
    const typed = spelled(input.value.trim().replace(/\s+/g, ' '));
    if (text && !find(typed)) {
      const named = tools.some(s => low(typed).startsWith(low(s) + ':'));
      if (!named) tools.slice(0, 6).filter(s => !find(s + ': ' + typed)).forEach(s => add({ l: s + ': ' + typed }, true));  // say where it runs
      add({ l: typed }, true);
    }
    if (!options.length) head(rules.length ? 'All your rules are on this way. Type the name of a new one.' : 'No rules yet. Type the name of a new one.');
    input.after(list);
    input.setAttribute('aria-expanded', 'true'); input.setAttribute('aria-controls', list.id);
    open = { input, list, options, at: -1 };
  }
  function move(step) {
    const o = open.options; if (!o.length) return;
    if (open.at >= 0) o[open.at].li.removeAttribute('aria-selected');
    open.at = open.at < 0 ? (step > 0 ? 0 : o.length - 1) : (open.at + step + o.length) % o.length;
    o[open.at].li.setAttribute('aria-selected', 'true'); o[open.at].li.scrollIntoView({ block: 'nearest' });
    open.input.setAttribute('aria-activedescendant', o[open.at].li.id);
  }
  form.querySelectorAll('input[name^="add/"]').forEach(input => {
    input.setAttribute('role', 'combobox'); input.setAttribute('aria-expanded', 'false'); input.setAttribute('aria-autocomplete', 'list');
    input.addEventListener('focus', () => show(input));
    input.addEventListener('click', () => { if (!open) show(input); });
    input.addEventListener('blur', () => { hold(input.closest('tr')); close(); if (find(input.value)) put(input.closest('tr'), input.value, false); else hint(input.closest('tr')); if (!input.value.trim()) released(() => { if (document.activeElement !== input) input.closest('tr').classList.remove('adding'); }); });
    input.addEventListener('keydown', e => {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); if (!open) show(input); move(e.key === 'ArrowDown' ? 1 : -1); }
      else if (e.key === 'Enter') {
        e.preventDefault();
        if (open && open.at >= 0) pick(input, open.options[open.at]);
        else if (find(input.value)) pick(input, { label: input.value, isNew: false });
        else if (open && input.value.trim() && open.options.length === 1) pick(input, open.options[0]);
      } else if (e.key === 'Escape') { close(); hint(input.closest('tr')); }
      else if (e.key === 'Backspace' && !input.value) { const last = [...input.closest('tr').querySelectorAll('.tag-x')].pop(); if (last) last.click(); }
    });
  });

  form.addEventListener('input', e => {
    const tr = e.target.closest('tr.way'), card = e.target.closest('.way-card');
    if (e.target.name.startsWith('add/')) show(e.target);
    if (tr) touch(tr); else if (card) refresh(card);
  });
  form.querySelectorAll('.rule-tag').forEach(tag => {
    const label = tag.querySelector('input').value, isNew = !!tag.querySelector('[name^="new/"]');
    if (isNew && !find(label)) rules.push({ l: label, t: [], n: true });
    dress(tag, label, isNew);
  });
  form.querySelectorAll('tr.way').forEach(tr => { hint(tr); if (field(tr, 'add').value.trim()) tr.classList.add('adding'); });
  form.querySelectorAll('.way-card').forEach(refresh);
  form.addEventListener('submit', () => { saving = true; });
  window.addEventListener('pageshow', () => { saving = false; });
  window.addEventListener('beforeunload', e => { if (!saving && form.querySelector('.way-card.changed')) e.preventDefault(); });
})();
