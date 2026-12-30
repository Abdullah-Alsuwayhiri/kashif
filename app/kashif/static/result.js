// The one table of a result: a click on a line, or a square of the map, opens the rest of a technique. Without a script all lines are open.
(function () {
  const table = document.getElementById('tech-table'); if (!table) return;
  const set = (line, on) => { line.classList.toggle('on', on); line.nextElementSibling.classList.toggle('on', on); line.querySelector('.opens').setAttribute('aria-expanded', on); };
  table.addEventListener('click', e => {
    const line = e.target.closest('tr.line'); if (!line || e.target.closest('a, summary, .q-says')) return;
    set(line, !line.classList.contains('on'));
  });
  const from = () => { const line = document.getElementById(decodeURIComponent(location.hash.slice(1))); if (line && line.matches('tr.line')) { set(line, true); line.scrollIntoView({ block: 'center' }); } };
  window.addEventListener('hashchange', from); from();
})();
