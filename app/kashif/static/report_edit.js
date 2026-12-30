// Live preview: the unsaved form is rendered by the server (nothing is stored) and shown in the frame.
(function () {
  const form = document.getElementById('report-form'), frame = document.getElementById('live-preview');
  const state = document.getElementById('save-state');
  // what the server sent against what is in the boxes now (also right when the browser kept typed text after "back")
  const unsaved = () => Array.from(form.elements).some(x => x.type === 'checkbox' ? x.checked !== x.defaultChecked
    : x.type !== 'hidden' && 'defaultValue' in x && x.value.replace(/\r\n/g, '\n') !== x.defaultValue.replace(/\r\n/g, '\n'));
  const mark = () => { const u = unsaved(); state.textContent = u ? 'Not saved yet' : 'Saved'; state.classList.toggle('open', u); };
  let leaving = false;
  window.addEventListener('beforeunload', e => { if (!leaving && unsaved()) { e.preventDefault(); e.returnValue = ''; } });
  const drop = document.getElementById('drop-ask');
  form.addEventListener('submit', e => {  // "Back to generated text" and "AI draft" load the saved report again
    const b = e.submitter;
    if (b && b.hasAttribute('formaction') && unsaved() && !leaving) {
      e.preventDefault(); drop.returnValue = 'no'; drop.showModal();
      drop.onclose = () => { if (drop.returnValue === 'yes') { leaving = true; form.requestSubmit(b); } };
      return;
    }
    leaving = true;
  });
  window.addEventListener('pageshow', () => { leaving = false; mark(); });
  const use = document.getElementById('use-it');
  if (use) use.addEventListener('click', e => {  // put the suggestion into the box; nothing is saved yet
    e.preventDefault(); form.elements.decision.value = use.parentElement.querySelector('.lines').textContent;
    form.elements.decision.dispatchEvent(new Event('input', {bubbles: true})); form.elements.decision.focus();
  });
  let timer = null, n = 0;
  function refresh() {
    const my = ++n;
    fetch(form.action + '/live-preview', {method: 'POST', body: new FormData(form)})
      .then(r => r.text()).then(html => {
        if (my !== n) return;
        const y = frame.contentWindow ? frame.contentWindow.scrollY : 0;
        frame.srcdoc = html;
        frame.onload = () => { try { frame.contentWindow.scrollTo(0, y); } catch (e) {} };
      });
  }
  form.addEventListener('input', e => {
    mark(); clearTimeout(timer); timer = setTimeout(refresh, 600);
    const sec = e.target.closest('.sec'); const b = sec && sec.querySelector('.gen-mark');
    if (b && !b.dataset.edited) { b.dataset.edited = '1'; b.className = 'badge gen-mark'; b.textContent = 'edited (not saved yet)'; }
  });
  form.addEventListener('focusin', e => {          // scroll the preview to the section being edited
    const card = e.target.closest('.card'); if (!card) return;
    const k = card.dataset.goto;
    try { const el = frame.contentDocument.getElementById(k); if (el) el.scrollIntoView({behavior: 'smooth'}); } catch (err) {}
  });
})();
