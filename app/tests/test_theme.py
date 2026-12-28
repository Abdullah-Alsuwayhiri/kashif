"""Light + dark themes: one stylesheet with CSS variables; text contrast meets WCAG AA in both themes."""

import os
import re

import pytest

CSS = os.path.join(os.path.dirname(__file__), '..', 'kashif', 'static', 'style.css')

# (text variable, background variable, minimum ratio). 4.5 = WCAG AA normal text.
PAIRS = [
    ('fg', 'bg', 4.5),
    ('muted', 'bg', 4.5),
    ('fg', 'surface', 4.5),
    *[(x, 'card', 4.5) for x in ('fg', 'muted', 'link', 'ok-fg', 'err-fg', 'warn-fg')],
    ('fg', 'btn', 4.5),
    ('muted', 'surface', 4.5),
    ('fg', 'surface-2', 4.5),
    ('link', 'bg', 4.5),
    ('link', 'surface', 4.5),
    ('ok-fg', 'ok-bg', 4.5),
    ('err-fg', 'err-bg', 4.5),
    ('warn-fg', 'warn-bg', 4.5),  # status boxes, CORE tick
    ('ok-fg', 'bg', 4.5),  # "✓ Every CORE file matches"
    ('accent-fg', 'accent', 4.5),  # primary buttons
    ('row-off-fg', 'row-off', 4.5),  # grey (removed / empty) rows
    ('fg', 'input-bg', 4.5),
    ('fg', 'code-bg', 4.5),
    ('faint', 'bg', 3.0),
    *[(f'{k}{i}-ink', f'{k}{i}', 4.5) for k in 'vdt' for i in range(6)],
    ('dn-ink', 'dn', 4.5),  # every matrix step
    ('accent', 'accent-soft', 4.5),  # home card icons
    ('link', 'code-bg', 4.5),
    ('ok-fg', 'code-bg', 4.5),
    ('warn-fg', 'code-bg', 4.5),
    ('muted', 'code-bg', 4.5),  # disabled names (WCAG: exempt; we keep 3:1)
]


def theme_vars(css, selector_regex):
    m = re.search(selector_regex + r'\s*\{(.*?)\}', css, re.S)
    assert m, selector_regex
    return dict(re.findall(r'--([\w-]+)\s*:\s*(#[0-9a-fA-F]{6})', m.group(1)))


def luminance(hex_):
    rgb = [int(hex_[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a, b):
    la, lb = sorted((luminance(a), luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


@pytest.fixture(scope='module')
def themes():
    css = open(CSS).read()
    light = theme_vars(css, r':root, \[data-theme="light"\]')
    dark = theme_vars(css, r'\[data-theme="dark"\]')
    return {'light': light, 'dark': dark}


def test_both_themes_define_the_same_variables(themes):
    assert set(themes['light']) == set(themes['dark'])


@pytest.mark.parametrize('theme', ['light', 'dark'])
@pytest.mark.parametrize('fg,bg,minimum', PAIRS)
def test_contrast(themes, theme, fg, bg, minimum):
    v = themes[theme]
    ratio = contrast(v[fg], v[bg])
    assert ratio >= minimum, f'{theme}: {fg} on {bg} = {ratio:.2f} (< {minimum})'


def test_no_hard_coded_colours_outside_theme_blocks():
    css = open(CSS).read()
    body = re.sub(r'(:root, \[data-theme="light"\]|\[data-theme="dark"\])\s*\{.*?\}', '', css, flags=re.S)
    # only property values (after ':'), so selectors such as #add-ds-q are not mistaken for colours
    assert re.findall(r':[^;{}]*?(#[0-9a-fA-F]{3,8})\b(?!-)', body) == []


def test_toggle_on_every_page(client):
    client.post('/datasources/new', data={'name': 'th', 'sys-0-name': 'ws', 'ds': ['Process Creation']})
    for url in ['/', '/datasources/new', '/datasources/th', '/datasources/th/fill']:
        t = client.get(url).text
        assert 'id="theme-toggle"' in t and '/static/theme.js' in t, url
        assert "localStorage.getItem('kashif-theme')" in t, url  # applied before paint
        assert '<html lang="en" data-theme="light">' in t, url  # default light


@pytest.mark.parametrize('theme', ['light', 'dark'])
def test_matrix_steps_are_distinct(themes, theme):
    """Each palette step must be visibly different from the next (level 0 vs 1 too, also on dark backgrounds)."""
    v = themes[theme]
    for k in 'vdt':
        for i in range(5):
            assert contrast(v[f'{k}{i}'], v[f'{k}{i + 1}']) >= 1.15, (theme, k, i)
    assert contrast(v['v0'], v['bg']) >= 1.05 and contrast(v['v1'], v['bg']) >= 1.3


def test_print_palette_matches_light_theme(themes):
    from kashif.services.matrix import PALETTE

    for k, fills in PALETTE.items():
        assert [f.lower() for f in fills] == [themes['light'][f'{k}{i}'] for i in range(6)], k


def test_every_file_picker_uses_the_apps_own_words():
    """No bare file input in a template; the macro keeps the native control for the keyboard and drag and drop."""
    folder = os.path.join(os.path.dirname(__file__), '..', 'kashif', 'templates')
    pages = {f: open(os.path.join(folder, f)).read() for f in os.listdir(folder) if f.endswith('.html')}
    assert [f for f, t in pages.items() if 'type="file"' in t] == ['_guide.html']
    assert sum(t.count('{{ g.file(') for t in pages.values()) == 8


def test_a_card_and_a_button_stand_out_in_the_dark_theme(themes):
    """They were hardly different from the page: card 1.0, line 1.5."""
    d = themes['dark']
    assert contrast(d['card'], d['bg']) >= 1.15
    assert contrast(d['line'], d['bg']) >= 1.9 and contrast(d['line'], d['card']) >= 1.6
    assert (
        contrast(d['btn-line'], d['card']) >= 3 and contrast(d['btn-line'], d['surface']) >= 3
    )  # WCAG: the edge of a control


def test_no_card_has_the_colour_of_the_page():
    css = open(CSS).read()
    for name in ('fieldset, .card', 'a.choice, button.choice', '.kpi', '.next-panel'):
        assert 'background:var(--card)' in ''.join(re.findall(re.escape(name) + r' \{[^}]*\}', css)), name
