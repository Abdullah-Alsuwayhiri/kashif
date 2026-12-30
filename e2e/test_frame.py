"""Every page on a phone and on a desktop: a picture of each page, the navigation lies over no text, no page scrolls sideways, no text is cut.

It only reads: it follows the links of the pages, two steps from the navigation, and opens one page of each kind."""

import os
import re

from playwright.sync_api import sync_playwright

KASHIF = os.environ['KASHIF_URL']
OUT = os.path.join(os.environ.get('E2E_OUT', '/tmp/out'), 'frame')
# [text under a link of the navigation, or a link that is cut] and whether the current place is in sight
LOOK = r"""() => {
  const nav = document.querySelector('.k-nav'), box = nav.getBoundingClientRect(), bad = [];
  const cross = (a, b) => Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1;
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode());) {
    if (!n.data.trim() || nav.contains(n) || !n.parentElement.checkVisibility()) continue;
    const r = document.createRange(); r.selectNodeContents(n);
    for (const x of r.getClientRects()) if (cross(x, box)) bad.push(n.data.trim().slice(0, 40));
  }
  for (const a of nav.querySelectorAll('a')) {
    const r = a.getBoundingClientRect();
    if (r.top < box.top - 1 || r.bottom > box.bottom + 1 || a.scrollWidth > a.clientWidth + 1) bad.push('cut: ' + a.textContent);
  }
  const here = nav.querySelector('[aria-current]').getBoundingClientRect();
  if (here.left < box.left - 1 || here.right > box.right + 1) bad.push('the current place is not in sight');
  if (nav.scrollHeight > nav.clientHeight + 1) bad.push('more than one row');
  return bad;
}"""
# what sticks out of the page, or is cut by its own box; a table that scrolls inside itself and a text with "…" are meant to
WIDE = r"""() => {
  const bad = [], wide = innerWidth, scrolls = e => { for (; e && e !== document.body; e = e.parentElement) {
    const o = getComputedStyle(e).overflowX; if (o === 'auto' || o === 'scroll') return true; } return false; };
  if (document.documentElement.scrollWidth > wide) bad.push('the page is ' + document.documentElement.scrollWidth + ' wide');
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n; (n = walk.nextNode());) {
    const e = n.parentElement, text = n.data.trim().slice(0, 40);
    if (!text || !e.checkVisibility({ visibilityProperty: true }) || e.closest('.unseen, .sr, select, svg')) continue;
    let hidden = false;  // a text only for screen readers
    for (let u = e; u; u = u.parentElement) hidden ||= getComputedStyle(u).clipPath !== 'none';
    if (hidden) continue;
    const r = document.createRange(); r.selectNodeContents(n); const x = r.getBoundingClientRect(), s = getComputedStyle(e);
    if (x.width && (x.right > wide + 1 || x.left < -1) && !scrolls(e)) bad.push('outside: ' + text);
    const one = parseFloat(s.lineHeight) || parseFloat(s.fontSize) * 1.3;  // a box so narrow that its words break to pieces
    if (n.data.trim().length > 12 && x.width < 45 && x.height > 4 * one) bad.push('squeezed: ' + text);
    if (/hidden|clip/.test(s.overflowX) && s.textOverflow !== 'ellipsis' && e.scrollWidth > e.clientWidth + 1) bad.push('cut: ' + text);
  }
  // a scroll bar that a line or a pixel too much brings: the place scrolls, and there is nothing to scroll to
  for (const e of document.querySelectorAll('body *')) {
    const s = getComputedStyle(e), over = [e.scrollWidth - e.clientWidth, e.scrollHeight - e.clientHeight], seen = s.scrollbarWidth !== 'none' && e.clientWidth;
    if (seen && /auto|scroll/.test(s.overflowX) && over[0] > 0 && over[0] < 6) bad.push('stray bar below: ' + e.tagName + '.' + e.className);
    if (seen && /auto|scroll/.test(s.overflowY) && over[1] > 0 && over[1] < 6) bad.push('stray bar beside: ' + e.tagName + '.' + e.className);
  }
  const one = document.body.innerText.match(
      /(^|[^\d.,:-])1 (techniques|rules|groups|ways|logs|kinds|questions|assessments|entries|rows|squares|calculations|machine groups|log sources)\b/g);
  if (one) bad.push('one in the plural: ' + one.join(' | '));
  const all = document.body.innerText.match(/\b(\d+) of (\d+)\b[^\n]{0,40}\(100%\)|100%[^%]{0,60}?\b(\d+) of (\d+)\b/);
  if (all && (all[1] || all[3]) !== (all[2] || all[4])) bad.push('not all, and 100%: ' + all[0]);
  return bad;
}"""
LINKS = "() => [...document.querySelectorAll('main a[href^=\"/\"], .k-nav a')].map(a => a.getAttribute('href').split('#')[0])"


def kind(url):
    """Pages that differ only in an id, a name or a question are of one kind."""
    path = re.sub(r'/(a-|run-|r-)?\d[\w-]*', '/N', url.split('?')[0])
    return re.sub(
        r'^/(datasources|threats|techniques|reports|items/\w+|runs)/(?!new\b|edit\b|upload\b|N\b)[^/]+', r'/\1/N', path
    )


def test_every_page_fits_a_phone_and_a_desktop():
    os.makedirs(OUT, exist_ok=True)
    seen, bad, todo = set(), {}, [('/', 0)]
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_context(viewport={'width': 390, 'height': 844}, reduced_motion='reduce').new_page()
        while todo:
            url, depth = todo.pop(0)
            if kind(url) in seen or re.search(
                r'download|\.(json|yaml|xlsx|csv|svg)\b|/print|/export\b|^/files/|/template', url
            ):
                continue
            seen.add(kind(url))
            page.goto(KASHIF + url)
            if not page.locator('.k-nav').count():
                continue  # a report on its own
            if found := page.evaluate(LOOK):
                bad[url] = found
            for width in (360, 1280):
                page.set_viewport_size({'width': width, 'height': 844})
                if found := page.evaluate(WIDE):
                    bad[f'{url} at {width}'] = found[:5]
            page.set_viewport_size({'width': 390, 'height': 844})
            page.screenshot(
                path=os.path.join(OUT, re.sub(r'\W+', '-', kind(url)).strip('-') + '.png')
                if url != '/'
                else f'{OUT}/map.png'
            )
            if depth < 3:
                todo += [(x, depth + 1) for x in page.evaluate(LINKS)]
        b.close()
    assert not bad, bad
    print(len(seen), 'kinds of pages')
    assert len(seen) > 20, seen


ROWS = """() => { const out = [];
  const seen = e => { const s = getComputedStyle(e), r = e.getBoundingClientRect(); return r.width > 1 && r.height > 1
    && s.visibility != 'hidden' && s.position != 'absolute' };
  const button = e => e.matches('details') ? e.querySelector('summary') : e.matches('form') ? [...e.querySelectorAll('button, a')].find(seen) || e : e;
  document.querySelectorAll('main .tools, main .actions, main .wizard-nav').forEach(row => {
    const all = [...row.children].filter(seen).map(button).filter(x => x && x.matches('button, .ghost, .go, summary') && seen(x));
    for (let i = 1; i < all.length; i++) {
      const a = all[i - 1].getBoundingClientRect(), b = all[i].getBoundingClientRect();
      const off = Math.abs((a.top + a.height / 2) - (b.top + b.height / 2));
      const said = x => x.textContent.trim().slice(0, 30);
      if (b.left >= a.right - 1 && off > 1.5) out.push(said(all[i - 1]) + ' | ' + said(all[i]) + ' | ' + off);
    } });
  return out }"""


def test_the_buttons_of_a_row_stand_on_one_line():
    """Not one of them a little higher or lower than the one beside it."""
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={'width': 1200, 'height': 900})
        page.goto(KASHIF + '/')
        pages = [
            '/',
            '/datasources',
            '/rules',
            '/threats',
            '/assessments',
            '/reports',
            '/more',
            '/settings',
            '/trash',
            '/runs',
        ]
        pages += [
            '/techniques',
            '/datasources/new',
            '/datasources/upload',
            '/threats/new',
            '/reports/new',
            '/sigma',
            '/coverage',
        ]
        for start in ('/datasources', '/threats', '/reports', '/assessments'):
            page.goto(KASHIF + start)
            links = page.evaluate(
                "[...document.querySelectorAll('main table a[href^=\"/\"]')].map(a => a.getAttribute('href'))"
            )
            pages += [x for x in links if not any(w in x for w in ('download', 'export', 'delete', '.xlsx', '.csv'))][
                :3
            ]
        wrong = {}
        for url in dict.fromkeys(pages):
            page.goto(KASHIF + url)
            if found := page.evaluate(ROWS):
                wrong[url] = found
        browser.close()
    assert not wrong, wrong
