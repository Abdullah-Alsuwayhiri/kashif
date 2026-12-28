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
// menus: one open at a time; close when clicking elsewhere
document.addEventListener('click', function (e) {
  document.querySelectorAll('details.nav-more[open], details.row-menu[open]').forEach(function (m) { if (!m.contains(e.target)) m.open = false; });
});
document.addEventListener('keydown', function (e) {  // Esc closes the menu and goes back to its button
  const m = e.key === 'Escape' && document.querySelector('details.nav-more[open], details.row-menu[open]');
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
document.addEventListener('submit', function (e) {  // a save that takes a moment says so at once
  const b = e.submitter;
  if (b && b.dataset.busy && !e.defaultPrevented) { b.dataset.was = b.textContent; b.textContent = b.dataset.busy; b.setAttribute('aria-busy', 'true'); }
});
window.addEventListener('pageshow', function () {  // back in the browser: the button is itself again
  document.querySelectorAll('[data-was]').forEach(function (b) { b.textContent = b.dataset.was; b.removeAttribute('aria-busy'); b.removeAttribute('data-was'); });
});
