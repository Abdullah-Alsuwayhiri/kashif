// The map on Home. The page works without this file: every square is a link with its text. This adds the box beside a square, the search, the
// arrow keys (one Tab stop per tactic) and the mark on the same technique in other tactics.
(function () {
  const field = document.getElementById('map'), find = document.getElementById('map-find'), says = document.getElementById('map-found');
  if (!field) return;
  const groups = [...field.querySelectorAll('.sq')], all = [...field.querySelectorAll('.sq > *')];
  const id = x => x.dataset.t, twins = x => all.filter(y => id(y) === id(x));
  const tactic = x => x.closest('.sq').parentElement.querySelector('h3').firstChild.textContent.trim();
  all.forEach(x => { x.removeAttribute('title'); x.tabIndex = -1; });
  groups.forEach(g => { if (g.firstElementChild) g.firstElementChild.tabIndex = 0; });

  // the box beside a square: it floats over the page and takes no space. A screen reader reads the name of the square, which says the same.
  const box = document.createElement('div'); box.className = 'sq-tip'; box.id = 'map-tip'; box.hidden = true; box.setAttribute('aria-hidden', 'true');
  field.closest('.k').append(box);
  const line = (tag, text, cls) => { const e = document.createElement(tag); e.textContent = text; if (cls) e.className = cls; box.append(e); return e; };
  let lit = [], at = null;
  function place(x) {
    const r = x.getBoundingClientRect(), gap = 8, w = document.documentElement.clientWidth, h = window.innerHeight;
    box.style.left = box.style.top = '0px';
    const b = box.getBoundingClientRect(), fit = (v, size, room) => Math.max(gap, Math.min(v, room - size - gap));
    let left = r.right + gap, top = fit(r.top - 4, b.height, h);
    if (left + b.width + gap > w) left = r.left - gap - b.width;             // no room on the right: on the left
    if (left < gap) {                                                         // a phone: under the square, or above it
      left = fit(r.left, b.width, w);
      top = r.bottom + gap + b.height + gap <= h ? r.bottom + gap : r.top - gap - b.height;
    }
    box.style.left = left + 'px'; box.style.top = top + 'px';
  }
  function show(x) {
    lit.forEach(y => y.classList.remove('twin')); lit = []; at = x;
    if (!x) { box.hidden = true; return; }
    lit = twins(x); lit.forEach(y => y.classList.add('twin'));
    box.replaceChildren();
    const head = line('p', '', 'tip-name');
    head.append(Object.assign(document.createElement('b'), { textContent: x.dataset.n }), ' ', Object.assign(document.createElement('span'), { className: 'id', textContent: id(x) }));
    (x.dataset.lines || x.getAttribute('aria-label').split(': ').slice(1).join(': ')).split('\n').forEach(t => line('p', t));
    if (lit.length > 1) line('small', lit.map(tactic).join(', '));
    box.hidden = false; place(x);
  }
  const focused = () => document.activeElement && document.activeElement.closest('#map .sq > *');
  field.addEventListener('mouseover', e => { const x = e.target.closest('.sq > *'); if (x) show(x); else if (!focused()) show(null); });
  field.addEventListener('mouseleave', () => show(focused()));
  addEventListener('scroll', () => { if (at) place(at); }, { passive: true, capture: true });
  addEventListener('resize', () => { if (at) place(at); });
  addEventListener('keydown', e => { if (e.key === 'Escape') show(null); });
  // by touch: the first touch shows the box, a second one on the same square opens it
  let touched = null;
  field.addEventListener('pointerdown', e => { touched = e.pointerType === 'touch' ? { x: e.target.closest('.sq > *'), was: at } : null; });
  field.addEventListener('click', e => {
    const x = e.target.closest('.sq > *');
    if (touched && x && touched.was !== x) { e.preventDefault(); show(x); }
    touched = null;
  });
  document.addEventListener('pointerdown', e => { if (at && !field.contains(e.target)) show(null); });
  field.addEventListener('focusin', e => {
    const x = e.target.closest('.sq > *');
    if (!x) return;
    [...x.parentElement.children].forEach(y => { y.tabIndex = y === x ? 0 : -1; });
    if (!(touched && touched.x === x)) show(x);
  });
  field.addEventListener('focusout', e => { if (!field.contains(e.relatedTarget)) show(null); });

  // arrow keys: left and right in the order of the squares, up and down to the nearest square of the next line, then the next tactic
  function step(x, key) {
    const here = [...x.parentElement.children], i = here.indexOf(x), g = groups.indexOf(x.parentElement);
    if (key === 'Home') return here[0];
    if (key === 'End') return here[here.length - 1];
    if (key === 'ArrowRight') return here[i + 1] || (groups[g + 1] && groups[g + 1].firstElementChild);
    if (key === 'ArrowLeft') return here[i - 1] || (groups[g - 1] && groups[g - 1].lastElementChild);
    const a = x.getBoundingClientRect(), down = key === 'ArrowDown';
    const next = here.map(y => [y, y.getBoundingClientRect()]).filter(([, r]) => down ? r.top > a.top + 2 : r.top < a.top - 2);
    next.sort((p, q) => Math.abs(p[1].top - a.top) - Math.abs(q[1].top - a.top) || Math.abs(p[1].left - a.left) - Math.abs(q[1].left - a.left));
    return next.length ? next[0][0] : null;
  }
  field.addEventListener('keydown', e => {
    const x = e.target.closest('.sq > *');
    if (!x || e.ctrlKey || e.metaKey || e.altKey || !/^(Arrow(Left|Right|Up|Down)|Home|End)$/.test(e.key)) return;
    e.preventDefault();
    const to = step(x, e.key);
    if (to) to.focus();
  });

  // search: a part of a name or an ID
  let hits = [];
  function found() {
    if (!find || !find.value.trim()) return '';
    const n = new Set(hits.map(id)).size, s = hits.length;
    return n ? n + (n === 1 ? ' technique' : ' techniques') + (s > n ? ', ' + s + ' squares' : '') : 'No match';
  }
  function search() {
    const q = find.value.trim().toLowerCase();
    hits = q ? all.filter(x => (id(x) + ' ' + x.dataset.n).toLowerCase().includes(q)) : [];
    field.classList.toggle('seek', !!q);
    all.forEach(x => x.classList.toggle('hit', hits.includes(x)));
    says.textContent = found(); says.hidden = !q;
  }
  if (find) {
    find.addEventListener('input', search);
    find.addEventListener('blur', () => { says.hidden = true; });
    find.addEventListener('focus', () => { says.hidden = !find.value.trim(); });
    find.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); if (hits.length) hits[0].focus(); }
      if (e.key === 'Escape') { find.value = ''; search(); }
    });
    document.addEventListener('keydown', e => {
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || document.querySelector('dialog[open]')) return;
      if (e.target.closest('input, textarea, select')) return;
      e.preventDefault(); find.focus(); find.select();
    });
    if (find.value) search();
  }
})();
