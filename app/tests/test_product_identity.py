"""Product identity: Tool names only for experts, one accent + palettes, icons only where they help,
real counts on Home, list landing pages, MITRE ATT&CK® naming once per page."""

import html
import re

import pytest

from kashif.engine import runs as runsmod
from kashif.web import common

FORBIDDEN = re.compile(r'DeTT&CT|DeTTECT|Navigator|\bYAML\b|\blayers?\b|group files?|technique files?|dettect', re.I)
ALLOWED = ['Export layer (JSON)', 'Open in Navigator', 'DeTT&CT threat file (YAML)']  # the short names of these buttons
EMOJI = re.compile('[\U0001f300-\U0001faff☀-⛿⭐▶✀-✒✔-➿]')


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def visible_parts(page):
    """Titles, subtitles, headings, menus, waiting screens and footer – minus the power-user details."""
    t = re.sub(r'<details class="tech[^"]*".*?</details>', '', page, flags=re.S)
    t = re.sub(r'<section[^>]*id="about".*?</section>', '', t, flags=re.S)
    t = re.sub(r'<(script|style)\b.*?</\1>', '', t, flags=re.S)
    parts = re.findall(
        r'<title>.*?</title>|<h[1-3][^>]*>.*?</h[1-3]>|<p class="does".*?</p>|<nav.*?</nav>|<footer.*?</footer>'
        r'|<ol class="prog-steps".*?</ol>|<summary[^>]*>.*?</summary>|<button[^>]*>.*?</button>'
        r'|<a class="btn[^"]*"[^>]*>.*?</a>|<label[^>]*>.*?</label>|<p class="(?:muted|lead|small)[^"]*">.*?</p>',
        t,
        flags=re.S,
    )
    out = html.unescape(re.sub(r'<[^>]+>', ' ', ' '.join(parts)))
    for a in ALLOWED:
        out = out.replace(a, '')
    return re.sub(r'\s+', ' ', out)


def crawl(client):
    r = client.post('/sample/load', follow_redirects=False)
    aid = r.headers['location'].split('/')[2]
    client.post(f'/assess/{aid}/detection', data={}, follow_redirects=True)
    pages = [
        '/',
        '/datasources',
        '/datasources/new',
        '/datasources/upload',
        '/datasources/edit',
        '/rules',
        '/rules/add',
        '/rules/upload',
        '/assess',
        '/assess/new/attack',
        '/assess/new/saved',
        '/assess/new/upload',
        '/assess/new/build',
        f'/assess/{aid}/threat',
        f'/assess/{aid}/logs',
        f'/assess/{aid}/detection',
        f'/assess/{aid}/results',
        '/coverage',
        '/reports',
        '/reports/new',
        '/sigma',
        '/settings',
        '/threats',
        '/techniques',
        '/runs',
        '/trash',
        '/expert/export',
    ]
    from kashif.services import samples as smp

    pages += [f'/datasources/{smp.DS}', f'/threats/{smp.THREAT}', f'/techniques/{smp.DS}.{smp.RULES}']
    return aid, pages


def test_a2_no_tool_names_on_normal_screens(client, data_dir, sync_runs):
    aid, pages = crawl(client)
    bad = {}
    for url in pages:
        r = client.get(url)
        assert r.status_code == 200, url
        hits = sorted({m.group(0) for m in FORBIDDEN.finditer(visible_parts(r.text))})
        if hits:
            v = visible_parts(r.text)
            bad[url] = [v[max(0, m.start() - 60) : m.end() + 30] for m in FORBIDDEN.finditer(v)]
    import json

    print(json.dumps(bad, indent=1))
    assert bad == {}


def test_a2_waiting_screen_steps_are_plain():
    for k, v in runsmod.PLAIN_STEPS.items():
        assert not FORBIDDEN.search(v if isinstance(v, str) else ' '.join(map(str, v))), (k, v)


def test_a1_no_emoji_and_icons_only_on_home_cards(client, data_dir, sync_runs):
    aid, pages = crawl(client)
    for url in pages:
        t = client.get(url).text
        assert not EMOJI.search(re.sub(r'<details class="tech.*?</details>', '', t, flags=re.S)), url
        n = t.count('class="icon"')
        assert n <= (6 if url == '/' else 2), (url, n)  # home: 4 cards + theme switch (2 states)


def test_a1_footer_is_version_and_edition_only(client):
    t = client.get('/').text
    foot = t[t.index('<footer') : t.index('</footer>')]
    assert re.search(
        r'Kashif \d+\.\d+\.\d+(-\w+)? · (Lite|Full) edition · Built by Abdullah Alsuwayhiri',
        re.sub(r'<[^>]+>', '', html.unescape(foot)),
    )
    assert not FORBIDDEN.search(foot) and 'ATT&amp;CK' not in foot


def test_a3_expert_tools_menu(client, monkeypatch):
    monkeypatch.setenv('KASHIF_FEATURES', '')
    t = html.unescape(client.get('/').text)
    nav = t[t.index('<nav') : t.index('</nav>')]
    assert 'Advanced' not in nav and 'Expert tools' in nav
    menu = nav[nav.index('Expert tools') :]
    labels = [re.sub(r'\s+', ' ', x).strip() for x in re.findall(r'<a [^>]*>(.*?)</a>', menu, flags=re.S)]
    assert labels == ['Threat scenarios', 'Detection scores', 'Runs', 'Export layer (JSON)', 'Trash']
    monkeypatch.setenv('KASHIF_FEATURES', 'pdf,navigator,editor')
    t = html.unescape(client.get('/').text)
    menu = t[t.index('Expert tools') : t.index('</nav>')]
    assert 'Open in Navigator' in menu


def test_a5_home_counts_real_items_only(client, data_dir, sync_runs):
    client.post('/sample/load')
    t = html.unescape(client.get('/').text)
    bar = re.sub(
        r'\s+', ' ', re.sub(r'<[^>]+>', ' ', t[t.index('id="env-bar"') : t.index('</p>', t.index('id="env-bar"'))])
    )
    assert '0 detection rules' in bar and 'no log sources of your own yet' in bar
    assert re.search(r'Sample: 1 log-source set, \d+ sample rules', bar)


def test_a8_mitre_attack_named_once_with_mark(client, data_dir, sync_runs):
    aid, pages = crawl(client)
    for url in (f'/assess/{aid}/results', '/coverage', '/sigma', '/assess/new/build'):
        t = html.unescape(client.get(url).text)
        assert t.count('MITRE ATT&CK®') == 1, url
    about = html.unescape(client.get('/settings').text)
    assert 'id="about"' in about and 'MITRE ATT&CK®' in about and 'endorse' in about
