// Light / dark theme toggle; the choice is kept in this browser (localStorage).
(function () {
  const root = document.documentElement;
  const btn = document.getElementById('theme-toggle');
  function sync() { btn.setAttribute('aria-pressed', root.dataset.theme === 'dark' ? 'true' : 'false'); }
  btn.addEventListener('click', function () {
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem('kashif-theme', root.dataset.theme); } catch (e) {}
    sync();
  });
  sync();
})();
// a phone: the navigation is one row that scrolls; the page you are on is in sight
(function () { const a = document.querySelector('.k-nav [aria-current]'); if (a) a.parentElement.scrollLeft = a.offsetLeft - a.parentElement.offsetLeft - 60; })();
// menus: one open at a time; close when clicking elsewhere
document.addEventListener('click', function (e) {
  document.querySelectorAll('details.row-menu[open]').forEach(function (m) { if (!m.contains(e.target)) m.open = false; });
});
document.addEventListener('keydown', function (e) {  // Esc closes the menu and goes back to its button
  const m = e.key === 'Escape' && document.querySelector('details.row-menu[open]');
  if (m) { m.open = false; m.querySelector('summary').focus(); }
});
// Settings page: theme radio buttons
document.querySelectorAll('input[name=theme-choice]').forEach(function (r) {
  r.checked = (document.documentElement.dataset.theme === r.value);
  r.addEventListener('change', function () {
    document.documentElement.dataset.theme = r.value;
    try { localStorage.setItem('kashif-theme', r.value); } catch (e) {}
  });
});
// matrix pages: show the "scroll sideways" hint only when the matrix is wider than the screen
(function () {
  const pairs = [...document.querySelectorAll('.mx-hint')].map(function (h) { return [h, h.parentElement.querySelector('.mx')]; });
  if (!pairs.length) return;
  function check() { pairs.forEach(function (p) { if (p[1]) p[0].classList.toggle('overflowing', p[1].scrollWidth > p[1].clientWidth + 1); }); }
  window.addEventListener('resize', check); check();
})();
// a table that fits its place does not scroll sideways: then its head can stay in sight while the page scrolls
(function () {
  const boxes = document.querySelectorAll('.tw'); if (!boxes.length || !window.ResizeObserver) return;
  const fit = function (b) { b.classList.remove('fits'); if (b.scrollWidth <= b.clientWidth) b.classList.add('fits'); };
  const seen = new ResizeObserver(function (es) { es.forEach(function (e) { fit(e.target); }); });
  boxes.forEach(function (b) { seen.observe(b); });
})();
document.addEventListener('click', function (e) {  // "No" closes a question
  const b = e.target.closest('[data-close]'), d = b && b.closest('details'); if (d) { d.open = false; d.querySelector('summary').focus(); }
});
document.addEventListener('submit', function (e) {  // a save that takes a moment says so at once
  const b = e.submitter;
  if (b && b.dataset.busy && !e.defaultPrevented) { b.dataset.was = b.textContent; b.textContent = b.dataset.busy; b.setAttribute('aria-busy', 'true'); }
});
window.addEventListener('pageshow', function () {  // back in the browser: the button is itself again
  document.querySelectorAll('[data-was]').forEach(function (b) { b.textContent = b.dataset.was; b.removeAttribute('aria-busy'); b.removeAttribute('data-was'); });
});
// a list that gets shorter while a person types keeps its height: what stands under it stays in its place
document.addEventListener('input', e => {
  if (e.target.type !== 'search') return;
  const list = e.target.closest('#long-list') || (e.target.closest('form, section, main') || document).querySelector('.actor-box, .tech-box');
  if (list && !list.style.minHeight) list.style.minHeight = list.offsetHeight + 'px';
}, true);
