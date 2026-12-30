// The two long lists of a threat: attacker groups (#actors) and techniques (#techs). Search, "only ticked", and what is ticked as small
// tags with a cross. Without a script both are plain lists with tick boxes.
(function () {
  const el = id => document.getElementById(id);
  const box = row => row.querySelector('input');
  function tags(list, rows, label, again) {
    list.replaceChildren(...rows.map(row => {
      const li = document.createElement('li'), name = document.createElement('span'), x = document.createElement('button');
      name.textContent = label(row); li.title = row.dataset.name || '';
      x.type = 'button'; x.className = 'x'; x.textContent = '×'; x.setAttribute('aria-label', 'Remove ' + name.textContent);
      x.addEventListener('click', () => { box(row).checked = false; again(); });
      li.append(name, x);
      return li;
    }));
  }

  const actors = el('actors');
  if (actors) {
    const rows = [...actors.querySelectorAll('tbody tr')], q = el('actor-q'), chips = el('actor-chips'), build = el('actor-build');
    const show = () => {
      const t = q.value.trim().toLowerCase(), ticked = rows.filter(r => box(r).checked);
      rows.forEach(r => { r.hidden = !(!t || r.dataset.q.includes(t) || (chips && box(r).checked)); });
      el('actor-count').textContent = rows.filter(r => !r.hidden).length + ' shown · ' + ticked.length + ' chosen';
      if (chips) tags(chips, ticked, r => r.children[1].firstChild.textContent.trim(), show);
      if (build) { build.disabled = !ticked.length; build.dataset.ids = ticked.map(r => box(r).value).join(','); }
      const mode = document.querySelector('input[name=mode][value=attack]');  // the expert form: a tick means "these groups"
      if (mode && ticked.length) mode.checked = true;
    };
    q.addEventListener('input', show); actors.addEventListener('change', show); show();
    if (build) build.addEventListener('click', () => { location.href = '/threats/new?groups=' + encodeURIComponent(build.dataset.ids); });
  }

  const techs = el('techs');
  if (techs) {
    const rows = [...techs.querySelectorAll('tbody tr')], q = el('tq'), tactic = el('ttac'), only = el('tonly'), said = el('tq-unknown');
    rows.forEach(r => { r.dataset.name = r.children[2].textContent; });
    const show = () => {
      const t = q.value.trim().toLowerCase(), a = tactic.value, ticked = rows.filter(r => box(r).checked);
      rows.forEach(r => { r.hidden = !((!t || r.dataset.q.includes(t)) && (!a || r.dataset.tac.split('|').includes(a)) && (!only.checked || box(r).checked)); });
      el('sel-count').textContent = ticked.length + ' chosen';
      tags(el('sel-chips'), ticked, r => box(r).value, show);
    };
    // pasted IDs, many at once: they are ticked, and the unknown ones are named. Without a script the server reads the field
    q.removeAttribute('name');
    const ids = text => { const x = text.toUpperCase().split(/[\s,;|]+/).filter(Boolean); return x.length && x.every(i => /^T\d{4}(\.\d{3})?$/.test(i)) ? [...new Set(x)] : []; };
    const take = found => {
      const unknown = found.filter(i => { const r = rows.find(r => box(r).value === i); if (r) box(r).checked = true; return !r && !document.querySelector(`input[name=technique][value="${i}"]`); });
      said.textContent = unknown.length ? 'Unknown: ' + unknown.join(', ') : ''; q.value = ''; show();
    };
    q.addEventListener('paste', () => setTimeout(() => { const found = ids(q.value); if (found.length > 1) take(found); }));
    q.addEventListener('keydown', e => { if (e.key !== 'Enter') return; e.preventDefault(); const found = ids(q.value); if (found.length) take(found); });
    [q, tactic, only].forEach(e => e.addEventListener('input', show)); techs.addEventListener('change', show); show();
  }
})();
