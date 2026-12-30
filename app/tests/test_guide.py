"""The first-time guide: its texts are short, its pictures are small and there, and no picture shows an older page."""

import os
import re

import pytest

from kashif.services import guide
from kashif.web import common

from . import guide_pages

THEMES = ('light', 'dark')


def test_texts_are_short_and_have_at_most_four_points():
    for name, g in guide.GUIDES.items():
        assert 1 <= len(g['points']) <= 4 and len(g['why']) <= 140, name
        assert len(guide.boxes()[name]['points']) == len(g['points']) == len(guide_pages.SHOTS[name][1]), name


def test_every_point_is_inside_its_picture():
    for name, b in guide.boxes().items():
        for left, top, w, h in b['points']:
            assert left >= 0 and top >= 0 and w > 0 and h > 0 and left + w <= b['w'] and top + h <= b['h'], name


def test_the_pictures_are_there_in_both_themes_and_small():
    sizes = {n: os.path.getsize(os.path.join(guide.FOLDER, n)) for n in os.listdir(guide.FOLDER) if n.endswith('.webp')}
    assert set(sizes) == {f'{name}-{t}.webp' for name in guide.GUIDES for t in THEMES}
    assert max(sizes.values()) < 120_000 and sum(sizes.values()) < 700_000


def test_pictures_show_the_pages_as_they_are_now(client, monkeypatch):
    """A page changed? Run scripts/guide_pictures.sh, look at the new pictures, and commit them with the change."""
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    with open(os.path.join(guide.FOLDER, '..', 'kashif.css'), encoding='utf-8') as f:
        css = f.read()
    old = []
    for name, url in guide_pages.make(client).items():
        page = client.get(url).text
        if guide_pages.fingerprint(page, css) != guide.boxes()[name]['page']:
            old.append(name)
        assert f'data-guide="{name}"' in page and f'data-guide-of="{name}"' in page, name
        window = re.search(r'<dialog class="gd".*?</dialog>', page, re.S).group()
        assert not re.search(r'(?:src|href)="(?!/static/)', window), 'nothing from another place'
        for text in (guide.GUIDES[name]['why'], *guide.GUIDES[name]['points']):
            assert text in window, text
    assert not old, f'these pages changed after their picture was taken: {old}. Run scripts/guide_pictures.sh'


@pytest.mark.parametrize(
    'change, same',
    [
        (lambda p, c: (p.replace('2026-01-02', '2027-05-06'), c), True),  # another day
        (lambda p, c: (p.replace('?v=abc123', '?v=def456'), c), True),
        (lambda p, c: (p, c + '.elsewhere { color:red; }'), True),  # a style that this page does not use
        (lambda p, c: (p.replace('Upload', 'Send'), c), False),
        (lambda p, c: (p, c.replace('blue', 'red')), False),
    ],
)
def test_what_counts_as_a_changed_page(change, same):
    page = '<main id="main"><p class="btn">Upload</p> 2026-01-02 <img src="/static/a.svg?v=abc123"></main>'
    css = '.btn { color:blue; }'
    assert (guide_pages.fingerprint(*change(page, css)) == guide_pages.fingerprint(page, css)) is same


def test_the_log_sources_guide_is_offered_on_the_list_and_says_what_its_picture_shows(client, monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    guide_pages.make(client)
    page = client.get('/datasources').text
    assert 'data-guide="logs"' in page and 'data-guide-of="logs"' in page
    assert 'Picture: “New log sources”' in page
    # a set has its own words behind "Explain this page", not the picture of another page
    page = client.get('/datasources/head-office').text
    assert 'Explain this page' in page and '<dt>Not reviewed</dt>' in page and 'Picture: “' not in page
    assert 'Picture: “' not in client.get('/datasources/new').text


def test_every_question_mark_is_a_real_button():
    """The mouse, the keyboard and a finger: static/guide.js opens its window. A short text stands on the page itself."""
    folder, n = os.path.join(os.path.dirname(guide.FOLDER), '..', 'templates'), 0
    for name in os.listdir(folder):
        with open(os.path.join(folder, name), encoding='utf-8') as f:
            for tag in re.findall(r'<[^<>]*class="tip\b[^>]*>', f.read()):
                n += 1
                if tag.startswith('<summary') and name == '_parts.html':
                    continue  # the browser opens it, with every key and without a script
                assert tag.startswith('<button type="button"'), (name, tag)
                assert 'data-score-help' in tag, (name, tag)
    assert n >= 1


def test_the_help_with_the_detection_score_is_in_one_place(client):
    common.save_rules([{'name': 'One', 'techniques': ['T1059.001'], 'score': 2}], 'x')
    for url in ('/rules', '/rules/add'):
        page = client.get(url).text
        assert page.count('id="score-detection"') == 1 and 'data-score-help="detection"' in page, url
        assert (
            'det-guide' not in page
            and 'How do I choose&#39; below' not in page
            and "How do I choose' below" not in page
        )
        window = page[page.index('id="score-detection"') :]
        assert all(x in window for x in guide.SCORES['detection']['examples'].values()), 'the examples of the old help'
