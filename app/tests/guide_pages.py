"""The example pages of the first-time guide, with invented data: scripts/guide_pictures.sh takes the pictures from them, and
tests/test_guide.py checks that a page still is what its picture shows. The same steps work on a test client and on a running Kashif.

    python -m tests.guide_pages http://127.0.0.1:8017 pages.json     (fills an EMPTY data folder of a running Kashif)
"""

import hashlib
import json
import re
import sys
import time

RULES = """name,tool,techniques,score,ways
Encoded PowerShell command line,SIEM,T1059.001,3,
Office program starts a command shell,EDR,T1204.002,3,
Task made with schtasks,SIEM,T1053.005,2,
Failed logons for many users,SIEM,T1110.003,2,
"""
ANSWERED = """name,tool,techniques,score,ways
Encoded PowerShell command line,SIEM,T1059.001,3,PowerShell command execution; PowerShell in‑memory execution
Office program starts a command shell,EDR,T1204.002,3,Open malicious file/attachment
"""
# name -> (what the script does on the page before the picture, the parts that each point lights up)
SHOTS = {
    'logs': (
        """() => { const set = (e, v) => { e.value = v; e.dispatchEvent(new Event('input', {bubbles: true})); };
        set(document.querySelector('#dsform [name=name]'), 'head-office');
        document.querySelectorAll('.suggest [data-suggest-name]').forEach((b, i) => { if (i < 2) b.click(); });
        ['WinEventLog:Security', 'WinEventLog:Sysmon'].forEach(n => document.querySelector(`[name=preset][value="${n}"]`).click());
        set(document.getElementById('q'), 'exec');
        if (document.activeElement) document.activeElement.blur(); }""",
        [['#systems'], ['#presets'], ['#starting']],
    ),
    'rules': ('', [['.set-line'], ['#rules-upload'], ['#next-go']]),
    'yesno': ('', [['.rv-one .rv-mine'], ['.rv-one .rv-way1'], ['.rv-one .rv-yn']]),
    'questions': (
        "() => document.querySelector('.rv-way [name^=catch]').click()",
        [['.rv-head'], ['#rv-q'], ['.rv-way .rv-pick'], ['.rv-way .rv-more summary']],
    ),
    'detection': (
        '',
        [
            ['[data-score-help=detection]', '#det-table select.det'],
            ['#det-table .ways-d', '#det-table .ways-change'],
            ['#save-detection'],
        ],
    ),
}


def _ok(r, *codes):
    assert r.status_code in (codes or (200, 303)), (r.status_code, r.text[-800:])
    return r


def _upload(c, text, into):
    fields = {'into': '+new', 'new_name': into} if into != 'my-rules' else {}
    page = _ok(c.post('/rules/upload', files={'file': ('rules.csv', text.encode())}, data=fields)).text
    _ok(
        c.post(
            re.search(r'action="(/rules/upload/[0-9a-f]+\?[^"]+)"', page).group(1).replace('&amp;', '&'),
            follow_redirects=False,
        )
    )


def make(c) -> dict[str, str]:
    """Fill an empty data folder through the pages; returns {name of the guide: address of its example}."""
    form = {'name': 'head-office', 'quality': '2', 'sys-0-name': 'workstations', 'sys-0-platform': 'Windows'}
    logs = [
        'Process Creation',
        'Process Access',
        'Command Execution',
        'Script Execution',
        'User Account Authentication',
    ]
    _ok(c.post('/datasources/new', data={**form, 'ds': logs}, follow_redirects=False), 303)
    _upload(c, RULES, 'my-rules')
    _upload(c, ANSWERED, 'branch-office')
    form = {'group_name': 'Paper Fox', 'technique': ['T1059.001', 'T1204.002', 'T1110.003']}
    r = _ok(c.post('/assess/new/build', data=form, follow_redirects=False), 303)
    aid = r.headers['location'].split('/')[2]
    _ok(c.post(f'/assess/{aid}/logs', data={'file': 'head-office'}, follow_redirects=False), 303)
    _ok(c.post(f'/assess/{aid}/rules', data={'set': 'branch-office'}, follow_redirects=False), 303)
    step3 = f'/assess/{aid}/detection'
    for _ in range(120):  # DeTT&CT is making the visibility
        if (r := c.get(step3, follow_redirects=False)).status_code not in (302, 303):
            break
        time.sleep(0.5)
    _ok(r, 200)
    return {
        'logs': '/datasources/new',
        'rules': '/rules?set=my-rules',
        'yesno': '/rules/review?set=my-rules',
        'questions': '/rules/review?set=my-rules&t=T1053.005&step=ways',
        'detection': step3,
    }


def _rules_of(css: str, page: str) -> str:
    """The rules of the stylesheet that can touch this page: all their classes and ids are in it."""
    words = {w for v in re.findall(r'(?:class|id)="([^"]*)"', page) for w in v.split()}
    out = []
    for head, body in re.findall(r'([^{}]+)\{([^{}]*)\}', re.sub(r'/\*.*?\*/', '', css, flags=re.S)):
        if any(set(re.findall(r'[.#]([A-Za-z][\w-]*)', s)) <= words for s in head.split(',')):
            out.append(' '.join(f'{head}{{{body}}}'.split()))
    return '\n'.join(out)


def fingerprint(page: str, css: str) -> str:
    """The same as long as the page looks the same: its content without dates, ids and the guide's own window, and its styles."""
    main = page[page.index('<main') : page.index('</main>')]
    main = re.sub(r'<dialog class="gd[ "].*?</dialog>\s*<script[^>]*></script>', '', main, flags=re.S)
    css = re.sub(r'[^{}]*\.gd\b[^{}]*\{[^{}]*\}|[^{}]*\.gd-(?!open)[^{}]*\{[^{}]*\}', '', css)
    for pattern in (
        r'a-\d{8}-\d{6}',
        r'\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?',
        r'\?v=[0-9a-f]+',
        r'\b[0-9a-f]{10,40}\b',
        r'(?<=rev=)[0-9a-f]+',
        r'(?<=name="base" value=")[0-9a-f]+',
    ):
        main = re.sub(pattern, '~', main)
    return hashlib.sha256((' '.join(main.split()) + _rules_of(css, main)).encode()).hexdigest()[:16]


if __name__ == '__main__':
    import httpx

    from kashif.services.guide import FOLDER

    with httpx.Client(base_url=sys.argv[1], timeout=120) as http, open(f'{FOLDER}/../style.css', encoding='utf-8') as f:
        style, urls = f.read(), make(http)
        out = {
            n: {'url': u, 'page': fingerprint(http.get(u).text, style), 'before': SHOTS[n][0], 'points': SHOTS[n][1]}
            for n, u in urls.items()
        }
    with open(sys.argv[2], 'w', encoding='utf-8') as f:
        json.dump(out, f)
