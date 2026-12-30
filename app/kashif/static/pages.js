// Small scripts of pages under More: two runs to compare, and the machine groups of the chosen log sources.
(function () {
  const f = document.getElementById('compare-form');
  if (f) {
    const boxes = Array.from(f.querySelectorAll('tbody input[type=checkbox]')), btn = document.getElementById('compare-btn'), msg = document.getElementById('cmp-msg');
    f.addEventListener('change', () => {
      const on = boxes.filter(b => b.checked), ok = on.length === 2 && on[0].dataset.kind === on[1].dataset.kind;
      btn.disabled = !ok;
      msg.textContent = on.length === 2 && !ok ? 'These runs are of different kinds.' : 'Tick two finished runs of the same kind.';
      document.getElementById('cmp-a').value = on[0] ? on[0].value : '';
      document.getElementById('cmp-b').value = on[1] ? on[1].value : '';
    });
  }
  const s = document.getElementById('cov-system');
  if (s) {
    const fill = () => {
      const pick = document.querySelector('input[name=file]:checked');
      s.innerHTML = '<option value="">All</option>';
      (pick ? (pick.dataset.systems || '').split('|').filter(Boolean) : []).forEach(x => { const o = document.createElement('option'); o.value = x; o.textContent = x; s.appendChild(o); });
    };
    document.getElementById('coverage-form').addEventListener('change', e => { if (e.target.name === 'file') fill(); });
    fill();
  }
})();
