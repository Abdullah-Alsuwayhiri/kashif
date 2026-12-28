"""Runs inside the browser image, for guide_pictures.sh: python guide_shots.py <address> <folder with pages.json>."""

import io
import json
import os
import sys

from PIL import Image
from playwright.sync_api import sync_playwright

WIDTH, EDGE, QUALITY = 960, 28, 72
address, folder = sys.argv[1:]
with open(os.path.join(folder, 'pages.json'), encoding='utf-8') as f:
    pages = json.load(f)
UNION = """(parts) => {
  const all = parts.map(s => { const e = document.querySelector(s); if (!e) throw 'not on the page: ' + s; return e.getBoundingClientRect(); });
  const l = Math.min(...all.map(r => r.left)), t = Math.min(...all.map(r => r.top));
  return [l, t + scrollY, Math.max(...all.map(r => r.right)) - l, Math.max(...all.map(r => r.bottom)) - t].map(Math.round);
}"""
SEEN = """localStorage.setItem('kashif-theme', '%s');
for (const k of ['logs', 'rules', 'questions', 'yesno', 'detection']) localStorage.setItem('kashif-help-' + k, '1');"""
out = {}
with sync_playwright() as p:
    browser = p.chromium.launch()
    for theme in ('light', 'dark'):
        ctx = browser.new_context(viewport={'width': WIDTH, 'height': 900}, reduced_motion='reduce')
        ctx.route('**/*', lambda r: r.continue_() if r.request.url.startswith(address) else r.abort())
        ctx.add_init_script(SEEN % theme)
        page = ctx.new_page()
        for name, x in pages.items():
            page.goto(address + x['url'], wait_until='networkidle')
            page.add_style_tag(content='header.top, .sticky-save, .upload-foot { position:static !important; }')
            if x['before']:
                page.evaluate(x['before'])
            page.evaluate('() => document.fonts.ready')
            top = page.evaluate(
                "() => Math.round(document.querySelector('main').getBoundingClientRect().top + scrollY)"
            )
            points = [page.evaluate(UNION, parts) for parts in x['points']]
            points = [[left, y - top, w, h] for left, y, w, h in points]
            high = max(max(y + h for _, y, _, h in points) + EDGE, 460)
            png = page.screenshot(full_page=True, clip={'x': 0, 'y': top, 'width': WIDTH, 'height': high})
            Image.open(io.BytesIO(png)).convert('RGB').save(
                os.path.join(folder, 'out', f'{name}-{theme}.webp'), quality=QUALITY, method=6
            )
            if theme == 'light':
                out[name] = {'w': WIDTH, 'h': high, 'page': x['page'], 'points': points}
    browser.close()
with open(os.path.join(folder, 'out', 'boxes.json'), 'w', encoding='utf-8') as f:
    json.dump(out, f, indent=1)
