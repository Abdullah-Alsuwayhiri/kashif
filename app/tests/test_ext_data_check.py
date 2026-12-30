"""The data check. The expected rows are worked out by hand from the invented environment of tests/ext_env.py."""

import re

import pytest

from kashif.config import load_settings
from kashif.services.ext import permission, response, runner
from kashif.storage import items
from kashif.web import common
from tests import ext_env as env
from tests import lab
from tests.shown import said
from tests.test_no_internet import LOADS

NAME = 'data-check'
WS, SRV = 'workstations', 'servers'
FORM = {'logs': 'lab-logs', 'rules': 'lab-rules'}


def run(parts):
    plugin = permission.overview(load_settings()).entries[NAME].plugin
    parts = {k: v for k, v in parts.items() if k in plugin.manifest.reads}
    answer = runner.run(plugin, {'environment': env.PARAMS['environment']}, parts).doc
    return response.check(answer, common.S().core, parts, env.PARAMS['environment'])


def lines(answer):
    """[(item | problem, the link beside it)]: the one list. The one figure is the number of its rows."""
    blocks = [b for s in answer['sections'] for b in s['blocks']]
    tables = [b for b in blocks if b['type'] == 'table']
    assert len(tables) <= 1 and not [b for b in blocks if b['type'] == 'list']
    rows = [r for b in tables for r in b['rows']]
    assert [(b['label'], b['value']) for b in blocks if b['type'] == 'figure'] == [('To check', len(rows))]
    return [(f'{r["item"]} | {r["what"]}', r['look']) for r in rows]


def words(answer):
    return [b['text'] for s in answer['sections'] for b in s['blocks'] if 'text' in b]


about = lambda answer, words_: [x for x, _ in lines(answer) if words_ in x]


@pytest.fixture
def parts(data_dir):
    return env.parts()


def test_a_rule_and_no_saved_score(parts):
    """Every technique with a rule on one of its groups, without T1053.005 and T1003.001: somebody saved those two. The rule for T1057 runs
    on kiosks only, and there are none."""
    got = about(run(parts), 'no saved score')
    want = [
        *('T1018', 'T1021.002', 'T1047', 'T1055', 'T1059.001', 'T1059.003'),
        *('T1070', 'T1105', 'T1112', 'T1204.002', 'T1486'),
    ]
    assert [re.search(r'\((T[\d.]+)\)', x)[1] for x in got] == want
    assert 'Ingress Tool Transfer (T1105) | Rule on workstations, servers, no saved score (counts as 0)' in got
    assert 'Rule on workstations, no' in next(x for x in got if 'T1070' in x)  # a rule on one group only


def test_two_scores_that_differ(parts):
    """T1053.005: the rule has 2, 3 was saved. T1003.001: 4 and 4."""
    ((what, look),) = [x for x in lines(run(parts)) if ', saved score ' in x[0]]
    assert what == 'Scheduled Task (T1053.005) | Score of the rule 2, saved score 3 on workstations'
    assert look[0] == 'scores' and look[1]['id'] == 'T1053.005'


def test_a_high_score_with_few_ways(parts):
    """Rules with 4 or 5: LSASS on workstations (T1003.001) and Mass encryption (T1486). 1 of 3 is fewer than half, 2 of 4 is not."""
    assert not about(run(parts), ', but ways ')  # nobody answered the ways of these two
    base = parts['ways']['sets'][0]['techniques'][0]
    one = lambda tid, covered, counted: base | {'id': tid, 'covered': covered, 'counted': counted}
    parts['ways']['sets'][0]['techniques'] = [one('T1003.001', 0, 1), one('T1486', 2, 4), one('T1105', 0, 5)]
    ((what, look),) = [x for x in lines(run(parts)) if ', but ways ' in x[0]]
    assert what == 'LSASS on workstations | Score 4, but ways 0 of 1: LSASS Memory (T1003.001)'
    assert look == ['rule', {'tool': 'SIEM', 'name': 'LSASS on workstations'}]
    # with a second rule for the technique the ways are the ones of both
    second = {
        'tool': 'SIEM',
        'name': 'Two',
        'techniques': ['T1003.001'],
        'score': 2,
        'machine_groups': ['all'],
        'note': '',
    }
    parts['rules']['sets'][0]['rules'].append(second)
    assert 'ways 0 of 1 with all rules' in about(run(parts), ', but ways ')[0]


def test_a_rule_that_cannot_start(parts):
    """T1486 has no log on both groups; the rule for T1057 is for kiosks, and there are none. The rule for T1021.002 is for workstations,
    where a log shows it, so the missing log on the servers does not matter. T1548 is in no list of what can happen here."""
    zero = {'tool': 'SIEM', 'name': 'Zero', 'techniques': ['T1548'], 'score': 2, 'machine_groups': ['all'], 'note': ''}
    parts['rules']['sets'][0]['rules'].append(zero)
    parts['reference.attack']['techniques'].append(
        parts['reference.attack']['techniques'][0] | {'id': 'T1548', 'name': 'Abuse Elevation Control Mechanism'}
    )
    assert [x for x, _ in lines(run(parts))][:3] == [
        'Mass encryption | Rule without logs on workstations, servers: Data Encrypted for Impact (T1486)',
        'Process list on kiosks | No such machine group: kiosks',
        'Zero | Abuse Elevation Control Mechanism (T1548): no such machine group',
    ]


def test_a_rule_that_records_only(parts):
    assert about(run(parts), 'Score 0') == ['PowerShell is written down | Score 0: records only']


def test_a_five_nobody_reviewed(parts):
    """File Creation is the only log nobody reviewed, and it has 1 everywhere. A 5 in a reviewed log is right."""
    assert not about(run(parts), 'Quality 5')
    for e in parts['log_sources']['sets'][0]['logs']:
        if e['log'] in ('File Creation', 'Module Load'):
            e['quality']['timeliness']['score'] = e['quality']['retention']['score'] = 5
    ((what, look),) = [x for x in lines(run(parts)) if 'Quality 5' in x[0]]
    assert what == 'File Creation on workstations | Quality 5, not reviewed' and look[0] == 'log_source'


def test_one_list_and_nothing_else(parts):
    made = parts['scores']['pairs'][0]['made']
    assert len(lines(run(parts))) == 2 + 1 + 11 + 1 and words(run(parts)) == []
    made |= {'from': 'map', 'rules_changed_since': True}  # on a map nobody could save a score: that is no line
    got = run(parts)
    assert len(lines(got)) == 2 + 1 + 1
    assert words(got) == ['Outdated: rules changed after the scores were saved']
    parts['rules']['sets'][0]['rules'] = []
    for t in parts['scores']['pairs'][0]['techniques']:
        for g in t['groups']:
            g['from_rules'] = None
    assert len(words(run(parts))) == 1 and not lines(run(parts))
    made['rules_changed_since'] = False
    assert words(run(parts)) == [] and lines(run(parts)) == []
    parts['scores']['pairs'] = []
    with pytest.raises(runner.Stopped, match='Not calculated: ') as e:
        run(parts)
    assert e.value.kind == 'said_no'


def test_the_walk(client):
    """In the lab every score was taken from the rules, and every rule has its log: nothing disagrees. Then a rule changes."""
    lab.build(client)
    assert '/other-reports/data-check' in client.get('/reports/new').text
    r = client.post(f'/other-reports/{NAME}', data=FORM)
    assert r.status_code == 200 and re.search(r'<h1>Data check</h1>\s*<div class="formula', r.text)
    assert re.search(r'To check</dt><dd[^>]*>0<', r.text) and 'id="t-all"' not in r.text

    from kashif.services import rulesets

    rules = rulesets.read(common.S(), 'lab-rules')
    for x in rules:
        x['score'] = {'PowerShell in-memory': 5, 'SMB admin share': 0}.get(x['name'], x['score'])
    rulesets.save(common.S(), rules, 'x', name='lab-rules')
    assert 'id="changed-since"' in client.get(str(r.url)).text
    again = client.post(f'/other-reports/{NAME}', data=FORM)
    part = said(again.text[again.text.index('id="t-all"') :])
    assert 'SMB admin shareScore 0: records only' in part
    assert re.search(r'T1021\.002\)Score of the rule 0, saved score 2', part), part
    assert re.search(r'T1059\.001\)Score of the rule 5, saved score 3', part), part
    assert re.search(r'href="/assess/a-[\d-]+/detection#d-T[\d.]+">Open: Saved scores</a>', again.text)
    for link in re.findall(
        r'href="(/(?:rules|datasources|sigma|coverage|assess)[^"]*)"',
        again.text[again.text.index('class="plugin-page"') :],
    ):
        assert client.get(link.replace('&amp;', '&')).status_code == 200, link
    assert client.get(re.search(r'href="([^"]+/data-check\.csv)"', again.text)[1]).text.count(
        '\n'
    ) == 1 + again.text.count('>Open: ')
    paper = client.get(f'{again.url}/print').text
    assert 'id="t-all"' in paper and not LOADS.search(paper)
    name = str(again.url).rsplit('/', 1)[1]
    client.post(f'/items/results/{name}/delete')
    assert client.get(str(again.url)).status_code == 404 and items.trash_list(common.S())
