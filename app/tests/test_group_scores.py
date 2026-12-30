"""Two rules on one technique, one per machine group: each group has a detection entry of its own, and the number is DeTT&CT's average.
A group without a rule keeps the old way, because DeTT&CT leaves a -1 out of its average. Invented data."""

import json
import os
import subprocess
import sys

import yaml

from kashif.services import myrules, rulesets
from kashif.services import techfiles as tf
from kashif.services import wizard as wz
from kashif.web import common
from tests.conftest import CORE, DETTECT
from tests.formparse import as_dict, form_fields
from tests.shown import shown
from tests.test_numbers import _wait, assessed, by_id, rule, two_groups, ways_of  # noqa: F401 (_wait is a fixture)

T = 'T1003.001'
WS_RULE, SRV_RULE = rule('Dump on PCs', T, 4, 'workstations'), rule('Dump on servers', T, 2, 'servers')


def entries(aid):
    doc = yaml.safe_load(common.tfstore().read(wz.get(common.S(), aid)['techniques']))
    t = next(t for t in doc['techniques'] if t['technique_id'] == T)
    return {', '.join(d['applicable_to']): d for d in t['detection']}


def now(entry):
    return tf.current(entry)['score']


def step3(client, aid):
    page = client.get(f'/assess/{aid}/detection').text
    return page, as_dict(form_fields(page, 'tech-form'))


def by_plain_dettect(text, tmp_path):
    """The score of the technique that DeTT&CT itself gives this file; its health check finds nothing."""
    (tmp_path / 't.yaml').write_text(text)
    (tmp_path / 'output').mkdir()
    stix = os.path.join(CORE, 'attack', 'stix-18.1')
    go = lambda *a: subprocess.run(
        [sys.executable, os.path.join(DETTECT, 'dettect.py'), 'd', '-ft', 't.yaml', *a],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert '[!]' not in go('--health')
    go('-l', '-of', 'plain', '--local-stix-path', stix)
    layer = json.loads((tmp_path / 'output' / 'plain.json').read_text())
    return next(t['score'] for t in layer['techniques'] if t['techniqueID'] == T)


def test_rules_that_reach_every_group_together_give_one_score_per_group(client, tmp_path):
    two_groups()
    rulesets.save(common.S(), [WS_RULE, SRV_RULE], 'x', ways=ways_of(T, 'Dump on PCs', 'Dump on servers'))
    aid, run, res = assessed(client, ids=[T])
    x, e = by_id(res)[T], entries(aid)
    assert {g: now(d) for g, d in e.items()} == {'workstations': 4, 'servers': 2}
    assert e['servers']['location'] == ['SIEM: Dump on servers']
    assert x['detection'] == 3 and x['score_from'] == 'rules' and 'limited' not in x
    assert x['ways']['covered'] == x['ways']['applicable']
    page = client.get(f'/assess/{aid}/results').text
    assert shown(page, 'detection_groups', T) == '(workstations 4, servers 2)' and shown(page, 'detection', T) == '3'
    assert by_plain_dettect(common.tfstore().read(wz.get(common.S(), aid)['techniques']), tmp_path) == 3
    page, data = step3(client, aid)  # and the page shows both the next time
    assert shown(page, 'detection', T) == '3' and [data[f't-0-d-{n}-score'] for n in (0, 1)] == ['4', '2']
    down = client.get(f'/techniques/{wz.get(common.S(), aid)["techniques"]}/download')
    assert down.status_code == 200 and down.text.count('applicable_to: [servers]') + down.text.count('- servers') >= 1


def test_the_pages_name_the_groups_and_do_not_say_set_by_hand(client):
    two_groups()
    rulesets.save(common.S(), [WS_RULE, SRV_RULE], 'x')
    aid, _, _ = assessed(client, ids=[T])
    page = client.get(f'/assess/{aid}/results').text
    assert 'set by hand' not in page.split('id="tech-table"')[-1].split('</table>')[0]
    page, _ = step3(client, aid)
    assert 'All machines together' in page
    editor = client.get(f'/techniques/{wz.get(common.S(), aid)["techniques"]}').text
    assert f'aria-label="Detection {T} servers"' in editor


def test_a_group_without_a_rule_keeps_one_score_and_says_so(client):
    two_groups()
    rulesets.save(common.S(), [WS_RULE], 'x')
    aid, run, res = assessed(client, ids=[T])
    x = by_id(res)[T]
    assert list(entries(aid)) == ['all'] and x['detection'] == -1 and x['limited']['groups'] == ['workstations']


def test_a_rule_for_all_machines_needs_no_score_per_group():
    here = ['workstations', 'servers']
    assert myrules.by_group([WS_RULE, SRV_RULE, rule('Everywhere', T, 1)], T, here) == []
    assert myrules.by_group([WS_RULE, rule('Nothing', T, -1, 'servers')], T, here) == []
    assert [g['score'] for g in myrules.by_group([WS_RULE, SRV_RULE, rule('More', T, 3, 'SERVERS')], T, here)] == [4, 3]


def test_a_score_set_by_hand_wins_until_the_user_takes_the_rules(client):
    two_groups()
    rulesets.save(common.S(), [rule('Other', 'T1059.001', 2)], 'x')
    aid, run, res = assessed(client, ids=[T])
    _, data = step3(client, aid)
    client.post(f'/assess/{aid}/detection', data={**data, 't-0-d-0-score': '1', 't-0-d-0-note': 'seen by hand'})
    rulesets.save(common.S(), [WS_RULE, SRV_RULE], 'x')
    page, data = step3(client, aid)
    assert data['t-0-d-0-score'] == '1' and 'Use one score for each group' in page
    client.post(
        f'/assess/{aid}/detection',
        data={k: v for k, v in data.items() if not k.endswith('-group')} | {'t-0-d-0-score': '1'},
    )
    assert {g: now(d) for g, d in entries(aid).items()} == {'all': 1}
    # the button puts the other fields in the form
    split = {'t-0-id': T, 'base': common.tfstore().head(wz.get(common.S(), aid)['techniques']), 'file': data['file']}
    for n, (g, s) in enumerate((('workstations', '4'), ('servers', '2'))):
        split |= {f't-0-d-{n}-group': g, f't-0-d-{n}-score': s, f't-0-d-{n}-location': 'SIEM: Dump'}
    r = client.post(f'/assess/{aid}/detection', data=split, follow_redirects=False)
    assert r.status_code == 303, r.text[-2000:]
    e = entries(aid)
    assert {g: now(d) for g, d in e.items()} == {'workstations': 4, 'servers': 2}
    for d in e.values():  # the score set by hand stays in the history of both
        assert 'seen by hand' in [x.get('comment') for x in d['score_logbook']]


def test_when_a_group_loses_its_rule_one_score_for_all_is_offered_back(client):
    two_groups()
    rulesets.save(common.S(), [WS_RULE, SRV_RULE], 'x')
    aid, run, res = assessed(client, ids=[T])
    rulesets.save(common.S(), [WS_RULE], 'x')
    page, data = step3(client, aid)
    assert 'Machine groups without a rule' in page and data['t-0-d-1-score'] == '2'  # nothing changes by itself
    one = {k: v for k, v in data.items() if '-d-' not in k} | {'t-0-d-0-group': 'all', 't-0-d-0-score': '-1'}
    client.post(f'/assess/{aid}/detection', data=one)
    e = entries(aid)
    assert list(e) == ['all'] and now(e['all']) == -1 and len(e['all']['score_logbook']) >= 3
    assert any('[servers]' in str(x['comment']) for x in e['all']['score_logbook'])
