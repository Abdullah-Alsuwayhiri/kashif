// The short "?": a click, Enter, Space or a tap shows its text beside it; the same again, Esc, or a click elsewhere puts it away.
// The text is the button's title, so the mouse shows it too. The long ones open a window (guide.js).
(function () {
  let from = null;
  const text = document.createElement('div');
  text.className = 'tip-text'; text.hidden = true; text.setAttribute('role', 'status'); document.body.append(text);  // read aloud when it fills
  function hide() { if (!from) return; from.setAttribute('aria-expanded', 'false'); from = null; text.hidden = true; text.textContent = ''; }
  function show(b) {
    hide(); from = b; b.setAttribute('aria-expanded', 'true');
    text.hidden = false; text.textContent = b.title; text.style.left = text.style.top = '0';
    const at = b.getBoundingClientRect(), w = text.offsetWidth, h = text.offsetHeight, below = at.bottom + 8 + h <= innerHeight || at.top < h + 8;
    text.style.left = scrollX + Math.max(8, Math.min(at.left + at.width / 2 - w / 2, document.documentElement.clientWidth - w - 8)) + 'px';
    text.style.top = scrollY + (below ? at.bottom + 8 : at.top - h - 8) + 'px';
  }
  document.querySelectorAll('[data-tip]').forEach(b => b.setAttribute('aria-expanded', 'false'));
  document.addEventListener('click', e => {
    const b = e.target.closest('[data-tip]');
    if (b && b !== from) show(b); else if (!text.contains(e.target)) hide();
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') hide(); });
  document.addEventListener('focusin', e => { if (from && e.target !== from) hide(); });
  window.addEventListener('resize', hide);
})();
