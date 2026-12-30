// The help windows: the one behind "? Explain this page", and those behind the "?" of a score. They open only when asked for. A click
// outside closes none of them: Close, Done or Esc does.
(function () {
  if (window.kashifGuide) return; window.kashifGuide = true;  // a page can have several of these windows, each with this script
  const outside = w => w.addEventListener('mousedown', e => { if (e.target === w) e.preventDefault(); });  // it would take the keyboard away from the window
  document.querySelectorAll('.gd-help').forEach(w => {
    outside(w);
    w.addEventListener('keydown', e => e.stopPropagation());
    w.addEventListener('click', e => { if (e.target.closest('[data-close]')) w.close(); });
  });
  document.querySelectorAll('[data-score-help]').forEach(b => b.addEventListener('click', () => document.getElementById('score-' + b.dataset.scoreHelp).showModal()));
  const box = document.getElementById('guide'); if (!box || !box.showModal) return;
  const points = JSON.parse(box.dataset.points || '[]'), W = +box.dataset.w, H = +box.dataset.h;
  const says = [...box.querySelectorAll('.gd-say p')], view = box.querySelector('.gd-view'), page = box.querySelector('.gd-page');
  const lit = box.querySelector('.gd-lit'), next = box.querySelector('[data-gd=next]'), back = box.querySelector('[data-gd=back]');
  let at = 0; outside(box);
  function show(n) {
    at = n;
    says.forEach((p, i) => { p.hidden = i !== n; p.id = i === n ? 'gd-text' : ''; });
    back.disabled = !n; next.textContent = n === says.length - 1 ? 'Done' : 'Next';
    const b = points[n - 1], scale = view.clientWidth / W, room = view.clientHeight, all = H * scale;
    lit.hidden = !b;
    if (b) { const px = v => v * scale + 'px'; lit.style.left = px(b[0]); lit.style.top = px(b[1]); lit.style.width = px(b[2]); lit.style.height = px(b[3]); }
    const high = b ? b[3] * scale : 0, middle = !b ? 0 : high > room - 24 ? b[1] * scale - 12 : b[1] * scale + high / 2 - room / 2;  // a tall part: its top
    page.style.transform = 'translateY(' + -Math.max(0, Math.min(middle, all - room)) + 'px)';
  }
  function open() { box.showModal(); show(0); next.focus(); }
  box.addEventListener('click', e => {
    const b = e.target.closest('[data-gd]'), what = b ? b.dataset.gd : '';
    if (what === 'close' || (what === 'next' && at === says.length - 1)) box.close();
    else if (what === 'next') show(at + 1);
    else if (what === 'back') { show(at - 1); if (!at) next.focus(); }
  });
  box.addEventListener('keydown', e => {
    e.stopPropagation();  // the keys of the page behind it (Y, N, 1 to 9) do nothing now
    if (e.key === 'ArrowRight' && at < says.length - 1) show(at + 1);
    if (e.key === 'ArrowLeft' && at) show(at - 1);
  });
  window.addEventListener('resize', () => { if (box.open) show(at); });
  document.querySelectorAll('.gd-open').forEach(b => b.addEventListener('click', open));
})();
