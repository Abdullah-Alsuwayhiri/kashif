// File pickers (macro `file` in _guide.html): the chosen names in the app's own words, and what is missing in English.
(function () {
  const show = input => {
    const box = input.closest('[data-filepick]'), out = box.querySelector('[data-fp-name]');
    const names = Array.from(input.files, f => f.name);
    out.textContent = names.length > 3 ? `${names.length} files: ${names.slice(0, 3).join(', ')} …` : names.join(', ') || out.dataset.none;
    box.classList.toggle('chosen', names.length > 0);
    input.title = names.join(', ') || out.dataset.none;  // instead of the browser's own tooltip
    const mb = +box.dataset.mb, large = Array.from(input.files).find(f => f.size > mb * 1024 * 1024);
    input.setCustomValidity(large ? `${large.name} is ${(large.size / 1048576).toFixed(1)} MB. The limit is ${mb} MB for one file.`
      : input.required && !names.length ? 'Choose a file first.' : '');
  };
  const all = () => document.querySelectorAll('[data-filepick] input').forEach(show);
  document.addEventListener('change', e => { if (e.target.matches('[data-filepick] input')) show(e.target); });
  document.addEventListener('reset', () => setTimeout(all));
  ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(t => document.addEventListener(t, e => {
    const box = e.target.closest && e.target.closest('[data-filepick]');
    if (box) box.classList.toggle('over', t === 'dragenter' || t === 'dragover');
  }));
  window.addEventListener('pageshow', all);  // also after "back", when the browser kept the files
  all();
})();
