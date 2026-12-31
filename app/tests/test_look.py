"""The look of the new pages: one block of colours, readable in both themes; parts that show a score in one value or one per machine group."""

import glob
import hashlib
import itertools
import os
import re

import pytest

import kashif
from kashif.services import words
from kashif.web import parts as parts_page
from kashif.web.common import templates
from tests.shown import said

ROOT = os.path.dirname(kashif.__file__)
STATIC = os.path.join(ROOT, 'static')
NEW = sorted(
    os.path.relpath(f, ROOT)
    for pattern in ('templates/*.html', 'static/*.js', 'static/*.css', 'web/*.py', 'services/*.py')
    for f in glob.glob(os.path.join(ROOT, pattern))
)
COLOUR = re.compile(
    r'#[0-9a-fA-F]{8}\b|#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3,4}\b(?![\w-])|\b(?:rgba?|hsla?|oklch|lab)\(|(?<=[:\s])(?:white|black|red|green|blue|gray|grey|orange|amber|purple)(?=\s*[;}])'
)


def read(path):
    with open(os.path.join(ROOT, path), encoding='utf-8') as f:
        return f.read()


def split():
    """(the block of colours, everything else of kashif.css)"""
    css = read('static/kashif.css')
    a, rest = css.split('/* ---- colours: begin */')
    block, b = rest.split('/* ---- colours: end */')
    return block, a + b


def themes():
    light, dark = split()[0].split('@media not print')
    find = lambda text: dict(re.findall(r'--([a-z0-9]+):(#[0-9a-f]{6});', text))
    return {'light': find(light), 'dark': find(dark)}


def contrast(a, b):
    def light(c):
        parts = [int(c[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = (x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    x, y = sorted((light(a), light(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


def matrix_colours(theme='light'):
    """{(kind, level): (ground, text)} of DeTT&CT's matrices, from the rules of kashif.css."""
    css, c = split()[1], themes()[theme]

    def value(text):
        if m := re.fullmatch(r'color-mix\(in srgb, var\(--(\w+)\) (\d+)%, var\(--(\w+)\)\)', text):
            part = int(m[2]) / 100
            two = [[int(c[n][i : i + 2], 16) for i in (1, 3, 5)] for n in (m[1], m[3])]
            return '#' + ''.join(f'{round(a * part + b * (1 - part)):02x}' for a, b in zip(*two, strict=True))
        return c[re.fullmatch(r'var\(--(\w+)\)', text)[1]]

    found = {}
    for heads, fill in re.findall(r'((?:\.k [^{},]+,? ?)+) \{ fill:([^;]+); \}', css):
        for kind, what, lv in re.findall(r'\.k-([tvd]) \.([li])([0-5n])\b', heads):
            found[kind, what, lv] = value(fill)
    return {(k, lv): (ground, found[k, 'i', lv]) for (k, what, lv), ground in found.items() if what == 'l'}


@pytest.mark.parametrize('theme', ['light', 'dark'])
def test_the_steps_of_a_matrix_are_distinct(theme):
    m = matrix_colours(theme)
    for kind, steps in (('t', '12345'), ('v', '1235'), ('d', '12345')):
        for a, b in itertools.pairwise(steps):
            assert contrast(m[kind, a][0], m[kind, b][0]) >= 1.15, (theme, kind, a, b)


TEXT = [
    *(('ink', g) for g in ('page', 'surf', 'stale')),
    *(('mid', g) for g in ('page', 'surf')),
    *(('warn', g) for g in ('page', 'surf', 'stale')),
    *(('btni', 'btn'), ('piti', 'pit'), ('piti', 'hc')),
    *((f'v{i}i', f'v{i}') for i in (1, 2, 3, 4)),
    *((f'g{i}i', f'g{i}') for i in (1, 2, 3)),
]
SHAPES = [
    *((x, g) for x in ('focus', 'mid', 'warn', 'vedge', 'dedge', 'v4') for g in ('page', 'surf')),
    *(('hatch', 'pit'), ('ink', 'surf'), ('btn', 'page')),
]


@pytest.mark.parametrize('theme', ['light', 'dark'])
def test_every_pair_of_colours_can_be_read(theme):
    c = themes()[theme]
    low = [(a, b, round(contrast(c[a], c[b]), 2)) for a, b in TEXT if contrast(c[a], c[b]) < 4.5]
    low += [(a, b, round(contrast(c[a], c[b]), 2)) for a, b in SHAPES if contrast(c[a], c[b]) < 3]
    assert not low, low


def test_every_blue_and_every_filled_box_has_an_edge_or_enough_contrast_of_its_own():
    css = split()[1]
    for theme, c in themes().items():
        for v in ('v1', 'v2', 'v3', 'v4'):
            edge = re.search(
                rf'\.k \.{v} {{ background:var\(--{v}\); box-shadow:inset 0 0 0 1px var\(--vedge\); }}', css
            )
            assert edge or min(contrast(c[v], c['page']), contrast(c[v], c['surf'])) >= 3, (theme, v)
    assert '.k .pips i.on { box-shadow:inset 0 0 0 1.5px var(--dedge); }' in css


def test_both_themes_have_every_colour_and_every_colour_is_used():
    t = themes()
    assert set(t['light']) == set(t['dark']) and len(t['light']) == 35
    rest = split()[1]
    assert {n for n in t['light'] if f'var(--{n})' not in rest} == set()
    assert set(re.findall(r'var\(--([a-z0-9]+)\)', rest)) <= set(t['light'])


def test_no_colour_value_outside_the_block():
    assert COLOUR.search('a { color:#fff }') and COLOUR.search('a { color: white }')
    for f in set(NEW) - {
        'services/myrules.py',
        'services/ways_excel.py',
        'services/logs_excel.py',
        'services/rules_excel.py',
    }:  # they write Excel files
        text = split()[1] if f == 'static/kashif.css' else read(f)
        text = re.sub(r'href="#[^"]*"|\(\'#\w+\'', '', text)
        assert not (found := COLOUR.findall(text)), (f, found)


def test_the_theme_button_is_on_every_page(client):
    for url in ['/', '/datasources/new', '/reports', '/settings']:
        t = client.get(url).text
        assert 'id="theme-toggle"' in t and '/static/theme.js' in t, url
        head = t.split('</head>')[0]  # applied before paint: the theme chosen here, else the one of the system
        assert "localStorage.getItem('kashif-theme')" in head and 'prefers-color-scheme: dark' in head, url
        assert '<meta name="darkreader-lock">' in head, url


def test_every_file_picker_uses_the_apps_own_words():
    """No bare file input in a template; the macro keeps the native control for the keyboard and drag and drop."""
    folder = os.path.join(ROOT, 'templates')
    pages = {f: read(f'templates/{f}') for f in os.listdir(folder) if f.endswith('.html')}
    assert [f for f, t in pages.items() if 'type="file"' in t] == ['_guide.html']
    assert sum(t.count('{{ g.file(') for t in pages.values()) == 9


def test_the_font_files_are_the_ones_notice_names():
    with open(os.path.join(ROOT, '..', '..', 'NOTICE'), encoding='utf-8') as f:
        notice = f.read()
    for w in (400, 600, 800):
        name = f'schibsted-grotesk-{w}.woff2'
        with open(os.path.join(STATIC, 'fonts', name), 'rb') as f:
            assert f'{name} {hashlib.sha256(f.read()).hexdigest()}' in notice
    assert 'SIL OPEN FONT LICENSE' in read('static/fonts/OFL-SchibstedGrotesk.txt')


def test_the_page_with_every_part(client):
    page = client.get('/parts')
    assert page.status_code == 200
    macros = set(re.findall(r'{% macro ([a-z]\w*)\(', read('templates/_parts.html')))
    used = set(re.findall(r'\bp\.(\w+)\(', read('templates/parts.html')))
    inside = {'pips', 'way_boxes', 'only_score'}  # parts of other parts
    waiting = {
        'n',
        'num',
        'undo',
        'look',
        'figures',
        'part',
        'q',
    }  # they need a real number, a real item in the Trash, a real technique
    used |= set(re.findall(r'{% call\(\w+\) p\.(\w+)\(', read('templates/parts.html')))
    assert macros - used - inside - waiting == set()
    assert page.text.count('data-theme="light" id=') == page.text.count('data-theme="dark" id=') == 2
    assert 'style.css' not in page.text


@pytest.fixture
def cell():
    p = templates.env.get_template('_parts.html').module
    return lambda name, value: said(str(getattr(p, name)(value)))


def test_a_cell_shows_one_value_or_one_per_machine_group(cell, client):
    assert cell('visibility', 3) == '3 Good' and cell('visibility', 0) == '0 None'
    groups = cell('visibility', parts_page.EACH['visibility'])
    assert groups == 'workstations4 Excellentservers1 Minimalkioskswords'.replace('words', words.NO_LOG)
    assert cell('detection', None) == cell('detection', -1) == 'no score'
    assert cell('detection', 0).startswith('0 ') and cell('detection', 5) == '5 Excellent'
    assert cell('rule_score', {'score': -1, 'rules': []}) == 'no score'
    assert cell('rule_score', None) == 'no rule'
    assert cell('ways', {'covered': 2, 'all': 4, 'open': 0, 'answered': True}) == '2 of 42/4'
    assert cell('ways', {'covered': 0, 'all': 4, 'open': 4, 'answered': False}) == 'not reviewed'


def test_a_name_with_signs_is_shown_as_text(cell):
    bad = '<img src=x onerror=1>'
    p = templates.env.get_template('_parts.html').module
    for html in (
        p.technique('T1', bad),
        p.tag(bad),
        p.formula(bad, bad, bad),
        p.table([bad], [[bad]]),
        p.switch(bad, [('/', bad, True)]),
    ):
        assert '<img' not in str(html)
