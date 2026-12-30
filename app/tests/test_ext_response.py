"""The answer of a plugin is checked field by field, and Kashif writes the numbers (services/ext/response.py). Invented data and answers."""

import copy
import csv
import io
import re

import pytest

from kashif.services import rulesets
from kashif.services.ext import data, response
from kashif.web import common
from tests import ext_env as env
from tests.conftest import CORE
from tests.shown import said
from tests.test_ext_environment import run
from tests.test_no_internet import LOADS
from tests.test_numbers import SRV, SYSMON, WS, _wait, assessed, logs, rule  # noqa: F401 (_wait is a fixture)
from tests.test_techview import map_run

PAIR = env.PARAMS['environment']
BAD = '<script src="https://evil.example/x.js"></script><img src=x onerror=1>'


def answer(*blocks, **more):
    sections = [{'id': 'a', 'title': 'A part', 'blocks': list(blocks)}]
    return {'interface': '1.0', 'title': 'T', 'sections': sections, 'proposals': [], 'downloads': []} | more


def table(kind='text', cells=('x',), **more):
    return {
        **{'type': 'table', 'id': 't', 'columns': [{'key': 'c', 'title': 'C', 'kind': kind}]},
        'rows': [{'c': x} for x in cells],
        **more,
    }


def check(doc, parts=None):
    return response.check(doc, CORE, env.parts() if parts is None else parts, PAIR)


def problems(doc, parts=None):
    with pytest.raises(response.Unusable) as e:
        check(doc, parts)
    return e.value.problems


def drawn(made, **ctx):
    tpl = common.templates.get_template('_plugin_doc.html')
    return tpl.render(answer=made, report_css='', about='', meta={'name': 'Toy', 'version': '1.0.0'}, **ctx)


class Url:
    technique = staticmethod(lambda tid: f'/t/{tid}')
    log = staticmethod(lambda name: '/l')
    rule = staticmethod(lambda r: '/r')
    look = staticmethod(lambda where, v: '/x')
    button = staticmethod(lambda action: '')


def on_page(made):
    blocks = common.templates.get_template('_plugin_blocks.html').module
    return str(blocks.sections(made, Url, False, '/files/'))


def cell(made, i=0):
    return made['sections'][0]['blocks'][0]['rows'][i]['c']


def test_kashif_writes_the_numbers():
    value = lambda kind, ref: cell(check(answer(table(kind, [ref]))))
    assert value('technique', 'T1059.001') == {'id': 'T1059.001', 'name': 'PowerShell'}
    assert value('visibility', 'T1059.001') == 4 and value('visibility', 'T1486') == 0
    assert value('visibility', 'T1003.001') == [['workstations', 4], ['servers', 3]]
    assert value('visibility', 'T1021.002') == [['workstations', 3], ['servers', None]]  # no log there: not a 0
    assert value('attack_groups', 'T1071') == 50 and value('sigma_count', 'T1082')['n'] == 1
    assert value('ways', 'T1053.005') == {'answered': True, 'covered': 1, 'all': 2}
    assert value('ways', 'T1105')['answered'] is False
    assert [x for _, x in value('quality', {'log': 'Module Load', 'group': 'workstations'})] == [4, 4, 1, 4, 2]
    assert {x for _, x in value('quality', {'log': 'File Creation', 'group': 'workstations'})} == {
        None
    }  # nobody reviewed it


def test_a_rule_score_and_another_saved_score_are_both_shown():
    """T1053.005: the rule has 2, somebody saved 3. T1003.001: only the workstations have both."""
    columns = [
        ('t', 'Technique', 'technique'),
        ('r', 'Your rule’s score', 'rule_score'),
        ('d', 'Detection score', 'detection'),
    ]
    t = {'type': 'table', 'id': 't', 'columns': [{'key': k, 'title': x, 'kind': y} for k, x, y in columns]}
    t['rows'] = [dict.fromkeys('trd', x) for x in ('T1053.005', 'T1003.001', 'T1105')]
    page = drawn(check(answer(t)))
    rows = [
        re.findall(r'(?s)<td[^>]* data-head="([^"]*)"><div>(.*?)</div></td>', r)
        for r in re.findall(r'(?s)<tr>(.*?)</tr>', page)
    ]
    seen = [{h: said(x) for h, x in r} for r in rows if r]
    assert '2 Fair' in seen[0]['Your rule’s score'] and '3 Good' in seen[0]['Detection score']
    assert re.search(r'workstations.*4 Very good.*servers.*no rule', seen[1]['Your rule’s score'])
    assert re.search(r'workstations.*4 Very good.*servers.*no score', seen[1]['Detection score'])
    assert seen[2]['Detection score'] == 'no score' and '3 Good' in seen[2]['Your rule’s score']


def test_the_page_shows_what_kashifs_own_page_shows(client):
    """Every technique of a real map, against the page with every technique in a table."""
    logs([WS, SRV], {n: ['workstations', 'servers'] if n in SYSMON[:2] else ['workstations'] for n in SYSMON})
    rulesets.save(common.S(), [rule('PS', 'T1059.001', 3), rule('Dump', 'T1003.001', 2, 'workstations')], 'x')
    run_ = map_run(client, 'logs')
    s, pair = common.S(), {'log_sources': 'logs', 'rules': 'my-rules'}
    parts = data.build(s, ['scores', 'reference.attack'], data.pair(s, 'logs', 'my-rules'))
    ids = [t['id'] for t in parts['scores']['pairs'][0]['techniques']]
    keys = {'v': 'visibility', 'r': 'rule_score', 'g': 'attack_groups'}
    t = {'type': 'table', 'id': 't', 'columns': [{'key': k, 'title': k, 'kind': x} for k, x in keys.items()]}
    t['rows'] = [dict.fromkeys(keys, x) for x in ids]
    mine = on_page(response.check(answer(t), CORE, parts, pair))
    own = client.get(f'/coverage/result/{run_.id}').text
    cells = lambda html, head: [
        said(x) for x in re.findall(rf'(?s)<td[^>]* data-head="{head}"><div>(.*?)</div></td>', html)
    ]
    order = re.findall(r'<tr id="(T[\d.]+)"', own)
    # the visibility stands in one column for each machine group; the page with every technique has the groups in one cell
    pages = {g: dict(zip(ids, cells(mine, g), strict=True)) for g in ('workstations', 'servers')}
    got = {k: dict(zip(ids, cells(mine, k), strict=True)) for k in ('r', 'g')}
    want = {k: dict(zip(order, cells(own, head), strict=True)) for k, head in (('v', 'Visibility'), ('g', 'Groups'))}
    assert set(order) == set(ids) and got['g'] == want['g']
    groups = {t['id']: t['groups'] for t in parts['scores']['pairs'][0]['techniques']}
    for tid in ids:
        scores = {g['group']: g['visibility']['score'] or 0 for g in groups[tid]}
        for g, page in pages.items():
            if g not in scores:
                assert page[tid] == 'Not applicable', (tid, g)
            elif scores[g]:
                assert page[tid].startswith(f'{scores[g]} ') and page[tid] in want['v'][tid], (tid, g)
            else:
                assert page[tid] in ('no logs', '0 None'), (tid, g)
        if not any(g['from_rules'] for g in groups[tid]):
            assert got['r'][tid] == 'no rule', tid  # not the sign of an empty cell
    score = dict(zip(order, cells(own, 'Rule'), strict=True))
    assert '3 Good' in got['r']['T1059.001'] and '3 Good' in score['T1059.001']
    assert re.search('2 Fair.*no rule', got['r']['T1003.001']) and re.search('2 Fair.*no rule', score['T1003.001'])


@pytest.mark.parametrize('kind', response.NEEDS)
def test_a_number_from_the_plugin_is_refused(kind):
    (words,) = problems(
        answer(table(kind, [{'log': 'File Creation', 'group': 'workstations'} if kind == 'quality' else 'T1105', 5]))
    )
    assert words.startswith('table “t”, row 2, column “c”: ')
    # the data for it was not given to this plugin
    parts = {k: v for k, v in env.parts().items() if k != response.NEEDS[kind]}
    (words,) = problems(answer(table(kind, ['T1105'])), parts)
    assert f'needs “{response.NEEDS[kind]}”, and its manifest does not ask for that' in words


FAULTS = {
    'a technique that is none': (answer(table('technique', ['T9999'])), '“T9999” is not a technique'),
    'a technique that cannot happen here': (answer(table('visibility', ['T1548'])), 'the data has no scores for T1548'),
    'a log that is none': (answer(table('log_source', [{'log': 'Magic'}])), '“Magic” is not a log'),
    'a rule that is none': (answer(table('rule', [{'tool': 'SIEM', 'name': 'x'}])), 'has to be in the data'),
    'a machine group that is none': (answer(table('machine_groups', ['moon'])), '“moon” is not a machine group'),
    'a tag with an unknown level': (
        answer(table('tag', [['green', 'x']])),
        'the level is one of ok, info, warning, bad',
    ),
    'a broken count': (answer(table('count', [1.5])), 'a whole number is needed'),
    'an unknown kind': (answer(table('percent')), 'unknown kind “percent”'),
    'a long cell': (answer(table(cells=['x' * 2001])), 'longer than 2,000 characters'),
    'too many blocks': (answer(*[{'type': 'text', 'text': 'x'}] * 201), 'more than 200 blocks'),
    'too many rows': (answer(table(cells=['x'] * 5001)), 'more than 20 columns or 5,000 rows'),
    'too many columns': (
        answer(table(columns=[{'key': f'c{i}', 'title': '', 'kind': 'text'} for i in range(21)], rows=[])),
        'more than 20 columns or 5,000 rows',
    ),
    'a long text': (answer({'type': 'text', 'text': 'x' * 20_001}), 'longer than 20,000 characters'),
    'a key too many': (answer({'type': 'text', 'text': 'x', 'html': '<b>'}), 'unknown key “html”'),
    'a cell without a column': (answer(table(rows=[{'z': 'x'}])), 'unknown key “z”'),
    'no rows on paper': (answer(table(print_rows=0)), '“print_rows” has to be a whole number'),
    'an unknown block': (
        answer({'type': 'html', 'text': 'x'}),
        'has to have a “type”: text, note, list, figure, table',
    ),
    'a proposal': (answer(proposals=[{}]), '“proposals”. This comes in a later version'),
    'another interface': (answer(interface='2.0'), 'written for interface “2.0”'),
    'no sections': (answer(sections=[]), 'at least one section'),
    'a list': ([], 'the answer has to be an object'),
    'a missing key': ({'title': 'x'}, 'the answer has no “interface”'),
    'a figure that counts nothing': (
        answer({'type': 'figure', 'label': 'x', 'count_rows_of': 'z'}),
        'there is no such table',
    ),
    'a figure without its source': (answer({'type': 'figure', 'label': 'x', 'value': 1}), 'has no “source”'),
    'a figure in percent': (
        answer({'type': 'figure', 'label': '% seen', 'value': 90, 'source': 'x'}),
        'Percent is not possible',
    ),
    'a figure that is a text': (
        answer({'type': 'figure', 'label': 'x', 'value': '90%', 'source': 'x'}),
        'a whole number',
    ),
    'two tables with one id': (answer(table(), table()), 'an id of its own'),
    'a download of nothing': (answer(downloads=[{'name': 'x', 'format': 'csv', 'table': 'z'}]), 'the id of a table'),
    'a download in another form': (
        answer(table(), downloads=[{'name': 'x', 'format': 'exe', 'table': 't'}]),
        'the format csv',
    ),
}


@pytest.mark.parametrize('fault', FAULTS)
def test_what_does_not_fit_is_refused_with_a_sentence(fault):
    doc, says = FAULTS[fault]
    assert any(says in x for x in problems(copy.deepcopy(doc))), problems(copy.deepcopy(doc))


def test_the_first_three_problems_are_named():
    assert len(problems(answer(table('technique', ['a', 'b', 'c', 'd'])))) == 3


def test_a_figure_can_count_the_rows():
    made = check(answer({'type': 'figure', 'label': 'rows', 'count_rows_of': 't'}, table(cells=['a', 'b'])))
    assert made['sections'][0]['blocks'][0]['value'] == 2 and re.search(
        r'<dt>rows</dt><dd[^>]*>2</dd>', drawn(made)
    ), drawn(made)[:900]


def test_everything_a_plugin_writes_is_text():
    """Script and picture tags in every text field, on the page and on paper."""
    note = {'type': 'note', 'level': 'info', 'text': BAD}
    figure = {'type': 'figure', 'label': BAD, 'value': 1, 'source': BAD}
    tables = [
        table(id='t1', cells=[BAD], columns=[{'key': 'c', 'title': BAD, 'kind': 'text'}]),
        table('tag', [['info', BAD]], id='t2'),
    ]
    doc = answer({'type': 'text', 'text': BAD}, note, {'type': 'list', 'items': [BAD]}, figure, *tables, title=BAD)
    doc['sections'][0]['title'] = BAD
    made = check(doc)
    for page in (drawn(made), on_page(made)):
        assert (
            '<script src' not in page
            and '<img' not in page
            and page.count('&lt;script src=') >= 9
            and not LOADS.search(page)
        )
    parts = env.parts()
    parts['rules']['sets'][0]['rules'][0]['name'] = BAD
    got = response.check(answer(table('rule', [{'tool': 'SIEM', 'name': BAD}])), CORE, parts, PAIR)
    assert '<img' not in on_page(got)


def test_a_technique_in_a_text_is_a_link_on_the_page_only():
    made = check(answer({'type': 'text', 'text': 'See T1059.001, not T9999.'}))
    assert 'See <a href="/t/T1059.001">T1059.001</a>, not T9999.' in on_page(made) and '<a ' not in drawn(made)


def test_a_file_has_the_values_and_no_formula():
    t = table(id='t')
    t['columns'] = [
        {'key': k, 'title': k, 'kind': x} for k, x in (('t', 'technique'), ('v', 'visibility'), ('w', 'text'))
    ]
    t['rows'] = [{'t': 'T1003.001', 'v': 'T1003.001', 'w': '=1+1'}, {'t': 'T1486', 'v': 'T1486', 'w': None}]
    rows = list(csv.reader(io.StringIO(response.as_csv(CORE, response.table_of(check(answer(t)), 't')))))
    assert rows == [
        ['ID', 't', 'v', 'w'],
        ['T1003.001', 'LSASS Memory', 'workstations: 4 Excellent; servers: 3 Good', "'=1+1"],
        ['T1486', 'Data Encrypted for Impact', '0 None', ''],
    ]


def test_on_paper_no_column_is_lost_and_what_is_left_out_is_counted():
    kinds = {'t': 'technique', 'v': 'visibility', 'g': 'attack_groups', 'w': 'ways', 'x': 'text', 'l': 'tag'}
    t = table(columns=[{'key': k, 'title': f'Head {k}', 'kind': x} for k, x in kinds.items()], print_rows=2)
    t['rows'] = [
        dict.fromkeys('tvgw', x) | {'x': f'words {x}', 'l': [['info', 'a tag']]}
        for x in ('T1486', 'T1105', 'T1053.005')
    ]
    made = check(answer(t))
    paper, page = said(drawn(made)), said(on_page(made))
    assert (
        'Head x: words T1105' in paper
        and 'Head l: ' in paper
        and paper.count('a tag') == 2
        and 'words T1053.005' not in paper
    )
    assert 'Not printed: 1 row' in paper
    assert page.count('a tag') == 3 and 'Not printed' not in page


def test_the_environment_report_passes_and_its_file_needs_no_kashif(tmp_path):
    made = check(run(tmp_path, env.parts()))
    page, paper = on_page(made), drawn(made)
    assert 'Download table (CSV)' in page and page.count('<details class="part">') > 5
    assert (
        'in Kashif' not in paper
        and not re.search(r'<a (?!href="#)', paper)
        and 'id="part-all"' not in paper  # a table that is only a download
        and 'id="t-dark"' in paper  # closed, and there without Kashif
    )
    assert '/sigma?t=T1082' in page
