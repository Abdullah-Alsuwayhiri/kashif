// Score dropdowns: short text when closed, official text when open; mark changed visibility as needing a reason.
(function () {
  const form = document.getElementById('tech-form');
  if (!form) return;
  const set = (sel, full) => Array.from(sel.options).forEach(o => { if (o.dataset.full) o.text = full ? o.dataset.full : o.dataset.short; });
  const title = sel => { const o = sel.options[sel.selectedIndex]; sel.title = o ? o.dataset.full : ''; };
  form.querySelectorAll('select.score').forEach(s => { set(s, false); title(s); });
  const is = t => t && t.matches && t.matches('select.score');
  form.addEventListener('mousedown', e => { if (is(e.target)) set(e.target, true); });
  form.addEventListener('focusin', e => { if (is(e.target)) set(e.target, true); });
  form.addEventListener('focusout', e => { if (is(e.target)) set(e.target, false); });
  form.addEventListener('change', e => {
    if (!is(e.target)) return;
    set(e.target, false); title(e.target);
    if (e.target.dataset.current !== undefined) {
      const reason = e.target.closest('tr').querySelector('input[name$="-reason"]');
      const changed = e.target.value !== e.target.dataset.current;
      reason.required = changed; reason.classList.toggle('need', changed);
    }
  });
})();
