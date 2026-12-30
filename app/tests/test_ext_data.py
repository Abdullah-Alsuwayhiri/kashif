"""The data document for plugins (services/ext/data.py): DeTT&CT's scores as they are in its file, the rules' scores as step 3 shows them,
DeTT&CT's own lists of logs, and nothing that was not asked for. Invented data."""

import json
import os
import re
import shutil
import subprocess
import sys
import time

import pytest
import yaml

from kashif.engine import runs as runsmod
from kashif.engine.attack import attack
from kashif.services import datasources as dsf
from kashif.services import rulesets, wizard
from kashif.services.ext import data
from kashif.storage.store import Store
from kashif.web import common
from tests import lab
from tests.conftest import CORE, DETTECT
from tests.formparse import as_dict, form_fields
from tests.test_numbers import (  # noqa: F401 (_wait is a fixture)
    SRV,
    SYSMON,
    WS,
    _wait,
    assessed,
    by_id,
    logs,
    rule,
    ways_of,
)
from tests.test_techview import folder_hash, map_run, text

MARKER = 'marker-of-an-invented-search'


@pytest.fixture
def read_only(data_dir, monkeypatch):
    """Runs a function and proves that it left the data folder and its git history byte for byte as they were, and that it started no
    program but git, which reads the history."""
    started = subprocess.Popen

    class OnlyGit(started):
        def __init__(self, args, *a, **k):
            assert args[0] == 'git' and {'log', 'show', 'rev-parse'} & set(args), args
            super().__init__(args, *a, **k)

    def go(what):
        before = folder_hash(data_dir)
        with monkeypatch.context() as m:
            m.setattr(subprocess, 'Popen', OnlyGit)
            out = what()
        assert folder_hash(data_dir) == before
        return out

    return go


def one_pair(rules='my-rules', name='logs'):
    s = common.S()
    return data.build(s, ['scores'], data.pair(s, name, rules))['scores']['pairs'][0]


def group(pair, tid, name):
    return next(g for g in by_id(pair)[tid]['groups'] if g['group'] == name)


def plain_dettect(tmp_path, name):
    """{(technique, machine group): score} of DeTT&CT itself for this log-source file, without Kashif."""
    (tmp_path / 'output').mkdir()
    (tmp_path / 'logs.yaml').write_text(Store(common.S()).read(name))
    tool = [sys.executable, os.path.join(DETTECT, 'dettect.py'), 'ds', '-fd', 'logs.yaml', '-y', '--local-stix-path']
    subprocess.run([*tool, os.path.join(CORE, 'attack', 'stix-18.1')], cwd=tmp_path, capture_output=True, check=True)
    made = next(p for p in (tmp_path / 'output').iterdir() if p.suffix == '.yaml')
    return scores_in(made.read_text())


def scores_in(technique_file):
    out = {}
    for t in yaml.safe_load(technique_file)['techniques']:
        for v in t['visibility']:
            for g in v['applicable_to']:
                out[t['technique_id'], g] = v['score_logbook'][0]['score']
    return out


def test_the_lab_has_dettects_scores(client, read_only, tmp_path):
    aid, page = lab.build(client)
    assert lab.numbers(page) == lab.NUMBERS
    s = common.S()
    pair = data.pair(s, 'lab-logs', 'lab-rules')
    assert pair.source == 'assessment'
    doc = read_only(lambda: data.build(s, data.PARTS, pair))
    assert list(doc) == list(data.PARTS) and all(d['data'] == '1.0' for d in doc.values())
    json.dumps(doc)
    p = doc['scores']['pairs'][0]
    made = p['made']
    assert made['from'] == 'assessment' and not made['log_sources_changed_since'] and not made['rules_changed_since']
    in_file = scores_in(common.tfstore().read(rulesets.technique_file('lab-logs', 'lab-rules')))
    plain = plain_dettect(tmp_path, 'lab-logs')
    windows = {t for t, x in attack(CORE).techniques.items() if 'Windows' in x['platforms']}
    assert set(by_id(p)) == windows and p['cannot_happen'] == len(attack(CORE).techniques) - len(windows)
    for t in p['techniques']:
        assert [g['group'] for g in t['groups']] == ['workstations']
        got = t['groups'][0]['visibility']
        for source in (in_file, plain):
            assert got == {
                'score': source.get((t['id'], 'workstations'), source.get((t['id'], 'all'))),
                'by_hand': False,
            }, t['id']
    found = lambda tid: group(p, tid, 'workstations')
    assert {t: found(t)['detection']['score'] for t in lab.THREAT if found(t)['detection'].get('score', -1) >= 0} == {
        'T1053.005': 2,
        'T1059.001': 3,
        'T1003.001': 4,
        'T1021.002': 2,
    }
    # a log that nobody reviewed says so on each of its five questions
    entries = doc['log_sources']['sets'][0]['logs']
    assert len(entries) == 42 and {q['reviewed'] for e in entries for q in e['quality'].values()} == {False}
    assert {q['score'] for e in entries for q in e['quality'].values()} == {3}
    # the ways as the rules page counts them
    ways = {t['id']: t for t in doc['ways']['sets'][0]['techniques']}
    assert (sum(t['covered'] for t in ways.values()), sum(t['counted'] for t in ways.values())) == (5, 14)
    assert 'T1566.001' not in ways
    att = by_id(doc['reference.attack'])
    assert att['T1059.001']['groups'] == attack(CORE).group_use['T1059.001'] == len(att['T1059.001']['group_names'])
    assert [s['id'] for s in doc['reference.sigma']['sources']] == ['sigma']
    assert len(doc['reference.sigma']['sources'][0]['rules']) > 3000


def test_a_rule_outside_every_threat_has_no_saved_score(client, read_only):
    logs([WS], {n: ['workstations'] for n in SYSMON})
    rulesets.save(common.S(), [rule('In a threat', 'T1003.001', 4), rule('In none', 'T1105', 2)], 'x')
    assessed(client, ['T1003.001'])
    p = read_only(one_pair)
    outside = group(p, 'T1105', 'workstations')
    assert outside['detection'] == {'saved': False}
    assert outside['from_rules'] == {'score': 2, 'rules': [['SIEM', 'In none']]}
    assert group(p, 'T1003.001', 'workstations')['detection'] == {'saved': True, 'score': 4, 'by_hand': False}


def test_from_rules_is_what_the_page_of_step_3_shows(client, read_only):
    """One rule; several with different scores; one per machine group; one that reaches one of two groups; one with the score 0."""
    logs([WS, SRV], {n: ['workstations', 'servers'] for n in SYSMON})
    one, several, per_group, some, zero = 'T1566.001', 'T1059.001', 'T1003.001', 'T1053.005', 'T1105'
    rulesets.save(
        common.S(),
        [
            rule('Mail', one, 3),
            *(rule('PS', several, 2), rule('PS better', several, 4)),
            *(rule('Dump on PCs', per_group, 4, 'workstations'), rule('Dump on servers', per_group, 1, 'servers')),
            rule('Task on PCs', some, 2, 'workstations'),
            rule('Records', zero, 0),
        ],
        'x',
    )
    aid, _, _ = assessed(client, [one, several, per_group, some, zero])
    page = client.get(f'/assess/{aid}/detection').text
    fields = as_dict(form_fields(page, 'tech-form'))
    p = read_only(one_pair)
    score = lambda tid: [(group(p, tid, g)['from_rules'] or {}).get('score') for g in ('workstations', 'servers')]
    assert [score(t) for t in (one, several, per_group, some, zero)] == [[3, 3], [4, 4], [4, 1], [2, None], [0, 0]]

    def shown(tid):
        """The scores the page has chosen for this technique, one for each part of it."""
        at = next(k[: -len('id')] for k, v in fields.items() if re.fullmatch(r't-\d+-id', k) and v == tid)
        return [int(v) for k, v in fields.items() if re.fullmatch(rf'{at}d-\d+-score', k)]

    assert shown(one) == [3] and shown(several) == [4]
    assert sorted(shown(per_group)) == [1, 4] and shown(zero) == [0]
    # a rule that misses a machine group gives no score for all of them; the page names it
    assert shown(some) == [-1] and 'Task on PCs' in page


def test_logs_are_dettects_own_list_for_each_machine_group(client, read_only):
    logs([WS, SRV], {n: ['workstations', 'servers'] if n == SYSMON[0] else ['workstations'] for n in SYSMON})
    assessed(client, ['T1059.001'])
    s, fs = common.S(), common.tfstore()
    run = wizard.generated_from(fs, 'logs')[2]
    layer = json.loads(text(os.path.join(runsmod.Run(s, run).dir, 'output', 'datasources-layer.json')))
    want = {}
    for t in layer['techniques']:  # read here a second time, on its own: one block for each machine group
        block = {}
        for m in [*t['metadata'], {'divider': True}]:
            if 'name' in m:
                block[m['name']] = m['value']
            elif block.get('Applicable to'):
                split = lambda k, b=block: {
                    x.strip().replace(' [DeTT&CT data source]', '') for x in b.get(k, '').split(',') if x.strip(' -')
                }
                need = split('ATT&CK data sources') | split('DeTT&CT data sources')
                for g in split('Applicable to'):
                    want[t['techniqueID'], g] = (sorted(need), sorted(split('Available data sources') & need))
                block = {}
    p = read_only(one_pair)
    assert want
    for t in p['techniques']:
        for g in t['groups']:
            needed, collected = want.get((t['id'], g['group'])) or want.get((t['id'], 'all')) or ([], [])
            assert g['logs'] == {'known': True, 'needed': needed, 'collected': collected}, (t['id'], g['group'])
    ps = [group(p, 'T1059.001', g)['logs'] for g in ('workstations', 'servers')]
    assert set(ps[1]['collected']) < set(ps[0]['collected']) and ps[0]['needed'] == ps[1]['needed']
    # the run is gone: not known, and nothing takes the place of the lists
    shutil.rmtree(runsmod.Run(s, run).dir)
    gone = one_pair()
    assert {json.dumps(g['logs']) for t in gone['techniques'] for g in t['groups']} == {'{"known": false}'}
    assert [t['visibility'] for t in gone['techniques']] == [t['visibility'] for t in p['techniques']]


def test_only_what_can_happen_on_exactly_its_groups(client):
    linux = {'name': 'kiosks', 'platforms': ['Linux']}
    logs([WS, linux], {n: ['workstations', 'kiosks'] for n in SYSMON})
    map_run(client, 'logs')
    p, att = one_pair(), attack(CORE).techniques
    assert p['made']['from'] == 'map' and not p['made']['log_sources_changed_since']
    fits = {
        t: [g for g, x in (('workstations', 'Windows'), ('kiosks', 'Linux')) if x in i['platforms']]
        for t, i in att.items()
    }
    assert {t['id']: [g['group'] for g in t['groups']] for t in p['techniques']} == {t: g for t, g in fits.items() if g}
    assert p['cannot_happen'] == sum(not g for g in fits.values())
    assert not any(g['detection']['saved'] for t in p['techniques'] for g in t['groups'])


def test_the_place_of_the_scores_and_what_changed_since(client):
    s = common.S()
    logs([WS], {n: ['workstations'] for n in SYSMON})
    assert data.pair(s, 'logs', 'my-rules').source == '' and data.pair(s, 'gone', 'my-rules').source == ''
    assert data.build(s, ['scores'], data.pair(s, 'logs', 'my-rules')) == {'scores': {'data': '1.0', 'pairs': []}}
    map_run(client, 'logs')
    assert data.pair(s, 'logs', 'my-rules').source == 'map'
    rulesets.save(s, [rule('Dump', 'T1003.001', 4)], 'x')
    assessed(client, ['T1003.001'])
    assert data.pair(s, 'logs', 'my-rules').source == 'assessment'
    since = lambda: [one_pair()['made'][f'{k}_changed_since'] for k in ('log_sources', 'rules')]
    assert since() == [False, False]
    time.sleep(1.1)  # git keeps whole seconds
    rulesets.save(s, [rule('Dump', 'T1003.001', 2)], 'x')
    assert since() == [False, True]
    doc = dsf.load(common.store().read('logs'))
    doc['data_sources'] = doc['data_sources'][:-1]
    common.store().save_version('logs', dsf.dump(doc), 'one less')
    assert since() == [True, True]


def test_quality_says_for_each_question_whether_somebody_reviewed_it(client):
    st = common.store()
    logs([WS, SRV], {'Process Creation': ['all'], 'File Creation': ['servers'], 'File Access': ['servers']}, quality=2)
    doc = dsf.load(st.read('logs'))
    by = {d['data_source_name']: d['data_source'][0] for d in doc['data_sources']}
    by['File Creation']['data_quality']['timeliness'] = 5  # somebody changed one: then somebody looked at the log
    by['File Access'].update(data_quality=dict.fromkeys(dsf.DQ_DIMENSIONS, 0), comment='')
    st.save_version('logs', dsf.dump(doc), 'x')
    got = data.build(common.S(), ['log_sources'])['log_sources']['sets'][0]
    rows = {(e['log'], e['group']): e for e in got['logs']}
    assert set(rows) == {('Process Creation', 'workstations'), ('Process Creation', 'servers')} | {
        ('File Creation', 'servers'),
        ('File Access', 'servers'),
    }
    q = lambda *k: {tuple(x.values()) for x in rows[k]['quality'].values()}
    assert q('Process Creation', 'servers') == {(2, False)} and q('File Creation', 'servers') == {(2, True), (5, True)}
    assert [rows[k]['collected'] for k in rows] == [k[0] != 'File Access' for k in rows]
    assert got['machine_groups'] == [WS | {}, SRV | {}]


def test_the_search_text_is_there_only_when_it_is_asked_for(client):
    s = common.S()
    logs([WS], {n: ['workstations'] for n in SYSMON})
    map_run(client, 'logs')
    rulesets.save(s, [{**rule('Dump', 'T1003.001', 4), 'looks_for': MARKER}], 'x', ways=ways_of('T1003.001', 'Dump'))
    others = [p for p in data.PARTS if p != data.SEARCH_TEXT]
    assert MARKER not in json.dumps(data.build(s, others))
    assert 'search_text' not in json.dumps(data.build(s, others)['rules'])
    assert json.dumps(data.build(s, [data.SEARCH_TEXT])).count(MARKER) == 1
    assert data.build(s, ['rules', data.SEARCH_TEXT])['rules']['sets'][0]['rules'][0]['search_text'] == MARKER


def test_absent_is_not_empty_and_only_the_chosen_pair_is_given(client):
    s = common.S()
    assert data.build(s, []) == {} and data.build(s, ['log_sources']) == {'log_sources': {'data': '1.0', 'sets': []}}
    assert data.build(s, ['rules'])['rules']['sets'] == [{'name': 'my-rules', 'version': '', 'rules': []}]
    logs([WS], {n: ['workstations'] for n in SYSMON})
    logs([SRV], {n: ['servers'] for n in SYSMON}, name='secret-place')
    rulesets.save(s, [rule('A', 'T1003.001', 4)], 'x')
    rulesets.save(s, [rule('Other team', 'T1003.001', 4)], 'x', 'other')
    every = [p for p in data.PARTS if not p.startswith('reference')]
    assert [(p.logs, p.rules) for p in data.pairs(s)] == [
        (a, b) for a in ('logs', 'secret-place') for b in ('my-rules', 'other')
    ]
    given = json.dumps(data.build(s, every, data.pair(s, 'logs', 'my-rules')))
    assert 'secret-place' not in given and 'servers' not in given and 'Other team' not in given
    with pytest.raises(ValueError, match='threats'):
        data.build(s, ['threats'])
    assert not set(data.RESERVED) & set(data.PARTS)


def test_a_large_environment_takes_seconds(client, read_only):
    """10 machine groups, 200 rules on 130 techniques. Measured on the machine this was written on: see docs/PLUGIN_DATA.md."""
    groups = [{'name': f'group-{i}', 'platforms': ['Windows', 'Linux'][: 1 + i % 2]} for i in range(10)]
    logs(groups, {n: [g['name'] for g in groups[: 1 + i % 10]] for i, n in enumerate(lab.SOURCES)})
    ids = sorted(attack(CORE).techniques)[:130]
    rulesets.save(
        common.S(),
        [rule(f'Rule {i}', ids[i % 130], i % 6, *(['all'] if i % 3 else ['group-1'])) for i in range(200)],
        'x',
    )
    map_run(client, 'logs')
    s = common.S()
    data.build(s, ['reference.attack', 'reference.sigma'])  # the program has read these since its start
    start = time.monotonic()
    doc = read_only(lambda: data.build(s, data.PARTS, data.pair(s, 'logs', 'my-rules')))
    took, size = time.monotonic() - start, len(json.dumps(doc))
    print(f'\nbuilt in {took:.2f} s, {size / 1e6:.1f} MB')
    assert took < 20
