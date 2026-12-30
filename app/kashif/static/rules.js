// The rules page works without this. It opens the rule sets when a link points at them, and sends a choice as soon as it is made.
(function () {
  const sets = document.getElementById('rule-sets');
  const look = () => { if (sets && location.hash === '#rule-sets') sets.open = true; };
  addEventListener('hashchange', look); look();
  const tool = document.getElementById('rules-tool');
  if (tool) { tool.querySelector('button').hidden = true; tool.addEventListener('change', () => tool.submit()); }
})();
