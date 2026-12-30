"""The detection table of the report: short in the body, everything in the appendix, and the same numbers in both. Invented data."""

import html
import re

import pytest

from kashif.services import report as rpt
from kashif.web import common
from tests.shown import every, shown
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
        [plain(c) for c in re.findall(r'<td[^>]*>(.*?)</td>', r, re.S)]
        for r in re.findall(r'<tr>(.*?)</tr>', part, re.S)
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


def test_body_appendix_and_result_have_the_same_numbers(both):
    res, page, _, _ = both
    cell = lambda name, x, where: shown(page, name, x['id'], where)
    body, full = 'r-detection', 'r-detection-details'
    for x in res['techniques']:
        name = cell('detection_name', x, full)
        score = '-1' if name == 'None' else cell('detection', x, full)  # -1 is never shown: the word says it
        assert name in {'None', 'Forensics / context', 'Basic', 'Fair', 'Good', 'Very good', 'Excellent'}
        assert int(score) == x['detection'] and cell('detection_name', x, body) == name
        rule_, based = cell('detection_rule', x, body), cell('detection_based_on', x, full)
        assert based.startswith(rule_) and all(b in rule_ for b in x['basis'])
        if w := x.get('ways'):
            assert cell('ways', x, body) == cell('ways', x, full) == f'{w["covered"]} of {w["applicable"]}'
            assert all(one['way'] in based for one in w['list']), 'every way is named, with why it is not counted'
    assert [t for k, t, _ in every(page, body) if k == 'ways'] == [x['id'] for x in res['techniques']]


def test_the_body_is_simple(both):
    res, page, body, _ = both
    head = re.findall(r'<th>(.*?)</th>', re.search(r'<section id="r-detection">.*?</section>', page, re.S)[0])
    assert head == ['Technique', 'Score', 'Rule', 'Ways'] and len(body) == len(res['techniques'])
    assert 'href="#r-detection-details"' in page and page.count('id="r-detection-details"') == 1
    for row in body:
        assert all(row) and not {'–', '-', '-1'} & set(row) and 'overed' not in row[2] and 'epeat' not in row[2], row
        assert re.fullmatch(r'\d+ of \d+|Not reviewed|None counted|None listed', row[3]), row
    assert {'No rule', 'SIEM: Dump'} <= {r[2] for r in body} and 'Not reviewed' in {r[3] for r in body}


def test_a_technique_without_an_answer_says_so_in_both_tables(both):
    res, _, body, details = both
    for x, short, full in zip(res['techniques'], body, details, strict=True):
        assert short[0] == full[0] == f'{x["id"]} {x["name"]}'
        assert re.match(r'(None|\d · (Forensics / context|Basic|Fair|Good|Very good|Excellent))', full[2])
        if x.get('ways'):
            assert f'{short[3]} way' in full[2]
        elif not x.get('no_ways'):
            assert short[3] == 'Not reviewed' and 'Ways: not reviewed' in full[3]


def test_the_appendix_has_the_scale_and_no_old_words_are_left(both):
    _, page, _, _ = both
    short = plain(re.search(r'<section id="r-detection">.*?</section>', page, re.S)[0])
    assert 'Details: Appendix' in short
    assert 'Details: <a href="#r-detection-details">Appendix</a>' in page
    details = plain(re.search(r'<section id="r-detection-details">.*?</section>', page, re.S)[0])
    assert details.startswith('Appendix: Scores and ways Score: none, 0 logged for forensics only')
    assert 'from the ' in details and page.count('Score: none, 0 logged') == 1
    for old in ('no detection rule exists', 'Not answered', 'known ways first'):
        assert old not in page


@pytest.mark.parametrize('n', [1, 2])
def test_gap_rows_that_an_older_version_wrote_get_the_new_words_and_own_text_stays(both, n):
    res = both[0]
    now = rpt.suggested_gaps(res)
    then = rpt.suggested_gaps(res, rpt.THEN)
    old = [dict(zip(('gap', 'recommendation', 'techniques'), rpt._words_before(g), strict=True)) for g in then]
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
    assert cell(x=x) == 'No rule | Not reviewed'
    assert cell(x={**x, 'detection': 3, 'no_ways': True}) == 'By hand | None listed'
    assert cell(x={**x, 'limited': some, 'ways': out}) == 'SIEM: A (servers only) | None counted'
    assert cell(x={**x, 'limited': {**some, 'all': True}}) == 'SIEM: A (not in the score yet) | Not reviewed'
    old_run = {'covered': 1, 'applicable': 3, 'text': 'Covered: a.'}
    assert cell(x={**x, 'basis': ['A', 'B'], 'ways': old_run}) == 'A; B | 1 of 3'
