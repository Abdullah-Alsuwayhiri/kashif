"""The detection table of the report: short in the body, everything in the appendix, and the same numbers in both. Invented data."""

import html
import re

import pytest

from kashif.services import report as rpt
from kashif.web import common
from tests.test_numbers import IDS, _wait, assessed, two_groups  # noqa: F401
from tests.test_review import answer
from tests.test_rule_sets import rule
from tests.test_ways import names

T = 'T1053.005'
LONG = 'Suspicious_parent_child_process_relation_' * 5
WORDS = re.compile(r'<[^>]+>')


def plain(text):
    return ' '.join(html.unescape(WORDS.sub(' ', text)).replace('\u00ad', '').split())


def rows(page, section):
    part = re.search(rf'<section id="{section}">.*?</section>', page, re.S)[0]
    return [
        [plain(c) for c in re.findall(r'<td>(.*?)</td>', r, re.S)] for r in re.findall(r'<tr>(.*?)</tr>', part, re.S)
    ][1:]


@pytest.fixture
def both(client):
    two_groups()
    common.save_rules([rule(LONG, T, 2), rule('Second', T, 3), rule('Dump', 'T1003.001', 4)], 'x')
    answer(client, T, LONG, *names(T)[:2]) if len(names(T)) > 1 else None
    aid, _, res = assessed(client, IDS)
    r = client.post(f'/assess/{aid}/report', follow_redirects=False)
    page = client.get(re.sub(r'\?.*', '', r.headers['location']) + '/export.html').text
    return res, page, rows(page, 'r-detection'), rows(page, 'r-detection-details')


def test_the_body_is_simple(both):
    res, page, body, _ = both
    head = re.findall(r'<th>(.*?)</th>', re.search(r'<section id="r-detection">.*?</section>', page, re.S)[0])
    assert head == ['Technique', 'Detection', 'Rule', 'Ways covered'] and len(body) == len(res['techniques'])
    assert 'One attack can be done in several ways. The last column says how many of them your rules catch.' in page
    assert 'href="#r-detection-details"' in page and page.count('id="r-detection-details"') == 1
    for row in body:
        assert all(row) and not {'–', '-', '-1'} & set(row) and 'overed' not in row[2] and 'epeat' not in row[2], row
        assert re.fullmatch(r'\d+ of \d+|Not checked yet|None counted|MITRE lists none', row[3]), row
    assert {'No rule', 'SIEM: Dump'} <= {r[2] for r in body} and 'Not checked yet' in {r[3] for r in body}


def test_body_appendix_and_result_have_the_same_numbers(both):
    res, _, body, details = both
    for x, short, full in zip(res['techniques'], body, details, strict=True):
        assert short[0] == full[0] == f'{x["id"]} {x["name"]}'
        score, name = re.match(
            r'(-?\d) · (None|Forensics / context|Basic|Fair|Good|Very good|Excellent)', full[1]
        ).groups()
        assert int(score) == x['detection'] and short[1] == name
        assert full[2].startswith(short[2]) and all(b in short[2] for b in x['basis'])
        if w := x.get('ways'):
            assert short[3] == f'{w["covered"]} of {w["applicable"]}' and f'{short[3]} way' in full[1]
            assert all(one['way'] in full[2] for one in w['list']), 'every way is named, with why it is not counted'
        elif not x.get('no_ways'):
            assert short[3] == 'Not checked yet' and 'Ways: Not checked yet' in full[2]


def test_the_appendix_has_the_scale_and_no_old_words_are_left(both):
    _, page, _, _ = both
    short = plain(re.search(r'<section id="r-detection">.*?</section>', page, re.S)[0])
    assert 'For the technical team: Detection details' in short and 'The score with its number' not in short
    assert '<a href="#r-detection-details">Detection details</a>, at the end' in page
    details = plain(re.search(r'<section id="r-detection-details">.*?</section>', page, re.S)[0])
    assert details.startswith('Appendix: Detection details for the technical team Detection is scored -1 to 5')
    assert 'from the ' in details and page.count('Detection is scored -1 to 5') == 1
    for old in ('no detection rule exists', 'Ways: not reviewed', 'known ways first'):
        assert old not in page


@pytest.mark.parametrize('n', [1, 2])
def test_gap_rows_that_an_older_version_wrote_get_the_new_words_and_own_text_stays(both, n):
    res = both[0]
    now = rpt.suggested_gaps(res)
    old = [dict(zip(('gap', 'recommendation', 'techniques'), rpt._words_before(g), strict=True)) for g in now]
    assert old != now and rpt._follow_generator(old, res) == now
    mine = {**old[0], 'gap': 'Data is collected but no detection rule exists. My own note.'}
    assert rpt._follow_generator([mine] * n, res) == [mine] * n


def test_the_short_cells_say_what_is_true_in_every_case():
    cell = common.templates.env.from_string(
        "{% import '_macros.html' as m %}{{ m.rule_cell(x) }} | {{ m.ways_cell(x) }}"
    ).render
    x = {'basis': [], 'detection': -1}
    some = {'rules': ['SIEM: A'], 'groups': ['servers'], 'all': False}
    out = {'covered': 0, 'applicable': 0, 'not_counted': 2, 'list': [{'way': 'a'}, {'way': 'b'}]}
    assert cell(x=x) == 'No rule | Not checked yet'
    assert cell(x={**x, 'detection': 3, 'no_ways': True}) == 'Set by hand, no rule named | MITRE lists none'
    assert cell(x={**x, 'limited': some, 'ways': out}) == 'SIEM: A (only on servers) | None counted'
    assert cell(x={**x, 'limited': {**some, 'all': True}}) == 'SIEM: A (not in the score yet) | Not checked yet'
    old_run = {'covered': 1, 'applicable': 3, 'text': 'Covered: a.'}
    assert cell(x={**x, 'basis': ['A', 'B'], 'ways': old_run}) == 'A; B | 1 of 3'
