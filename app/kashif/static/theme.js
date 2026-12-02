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
  document.querySelectorAll('details.nav-more[open]').forEach(function (m) { if (!m.contains(e.target)) m.open = false; });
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
