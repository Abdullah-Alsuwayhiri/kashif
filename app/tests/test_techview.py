"""services/techview.py reads what is there: DeTT&CT's own scores, the rules' scores as step 3 fills them in, DeTT&CT's lists of logs.
It writes nothing and starts nothing. Invented data."""

import hashlib
import json
import os
import subprocess

import pytest
import yaml

from kashif.engine import runs as runsmod
from kashif.engine.attack import attack
from kashif.services import coverage as cov
from kashif.services import datasources as dsf
from kashif.services import machines, rulesets, states, techview
from kashif.services import wizard as wz
from kashif.web import common
from tests import lab
from tests.conftest import CORE
from tests.test_numbers import SRV, SYSMON, WS, _wait, assessed, logs, rule  # noqa: F401 (_wait is a fixture)

KIOSKS = {'name': 'kiosks', 'platforms': ['Linux']}


def folder_hash(root):
    out = {}
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            with open(p, 'rb') as fh:
                out[os.path.relpath(p, root)] = hashlib.sha256(fh.read()).hexdigest()
    return out


@pytest.fixture
def read_only(data_dir, monkeypatch):
    """Runs a function and proves that it started no process and left the data folder as it was."""

    def go(what):
        before = folder_hash(data_dir)
        with monkeypatch.context() as m:
            m.setattr(subprocess, 'Popen', lambda *a, **k: pytest.fail('a process was started'))
            out = what()
        assert folder_hash(data_dir) == before
        return out

    return go


def text(path):
    with open(path) as f:
        return f.read()


def map_run(client, name):
    r = client.post('/coverage', data={'file': name}, follow_redirects=False)
    return runsmod.Run(common.S(), r.headers['location'].rsplit('/', 1)[1])


def by_id(view):
    return {t['id']: t for t in view['techniques']}


def of_run(run, name, rules=None, layer=True):
    out = os.path.join(run.dir, 'output')
    doc = dsf.load(text(os.path.join(run.dir, 'inputs', f'{name}.yaml')))
    return techview.view(
        CORE,
        text(os.path.join(out, 'techniques.yaml')),
        machines.of(doc),
        os.path.join(out, 'datasources-layer.json') if layer else '',
        rules,
    )


def three_groups():
    """Workstations with every log for Windows, servers with three of them, and a Linux group without any."""
    every = [n for n in lab.SOURCES if n not in SYSMON[:3]]
    logs(
        [WS, SRV, KIOSKS],
        {**{n: ['workstations'] for n in every}, **{n: ['workstations', 'servers'] for n in SYSMON[:3]}},
    )


def test_the_map_s_view_has_dettects_scores_and_lists(client, read_only):
    three_groups()
    run = map_run(client, 'logs')
    view = read_only(lambda: of_run(run, 'logs'))
    got, att = by_id(view), attack(CORE)
    assert view['machine_groups'] == ['workstations', 'servers', 'kiosks']
    windows_linux = {t for t, x in att.techniques.items() if {'Windows', 'Linux'} & set(x['platforms'])}
    assert set(got) == windows_linux and view['cannot_happen'] == len(att.techniques) - len(windows_linux) > 0
    # every score is the one in the technique file, the one for all together the one of DeTT&CT's own visibility layer
    out = os.path.join(run.dir, 'output')
    in_file = {t['technique_id']: t for t in yaml.safe_load(text(os.path.join(out, 'techniques.yaml')))['techniques']}
    layer = cov.layer_scores(os.path.join(out, 'visibility-layer.json'))
    for tid, t in got.items():
        scores = {
            g: v['score_logbook'][0]['score'] for v in in_file[tid]['visibility'] for g in v['applicable_to']
        }  # a new file: one entry in each logbook
        want = {g['group']: scores.get(g['group'], scores.get('all')) for g in t['groups']}
        assert {g['group']: g['visibility'] for g in t['groups']} == {
            g: {'score': s, 'by_hand': False} for g, s in want.items()
        }, tid
        assert (t['visibility'] or 0) == layer.get(tid, 0), tid
        assert t['detection'] is None and not any(g['detection']['saved'] or g['from_rules'] for g in t['groups'])
    # the logs: DeTT&CT's own lists, and per group exactly the needed ones that the log-source file has for that group
    lists = cov.layer_sources(os.path.join(out, 'datasources-layer.json'))
    clean = lambda names: {n.replace(cov.DETTECT_SUFFIX, '') for n in names}
    for tid, t in got.items():
        need, have = map(clean, lists[tid])
        for g in t['groups']:
            has = {'workstations': set(lab.SOURCES) | set(SYSMON[:3]), 'servers': set(SYSMON[:3]), 'kiosks': set()}
            # DeTT&CT lists what each group needs by its platforms
            needed = set(g['logs']['needed'])
            assert needed <= need and set(g['logs']['collected']) == needed & has[g['group']], (tid, g['group'])
        assert {x for g in t['groups'] for x in g['logs']['needed']} == need, tid
        assert {x for g in t['groups'] for x in g['logs']['collected']} == have & need
    without = read_only(lambda: of_run(run, 'logs', layer=False))
    assert {json.dumps(g['logs']) for t in without['techniques'] for g in t['groups']} == {'{"known": false}'}
    # a technique for Windows only is not listed for the Linux group
    assert [g['group'] for g in got['T1003.001']['groups']] == ['workstations', 'servers']
    n = states.count(states.of_view(view, []).values())
    assert (
        n['techniques'] == len(got)
        and n['some'] > 0
        and n['dark'] > 0
        and n['watch'] == n['no_rule'] - n['you_see'] == 0
    )


def test_dettects_data_source_layer_has_a_block_per_machine_group(client):
    """Two groups with different logs. Kashif, and a plugin later, may read the needed and collected logs of each group from it."""
    logs([WS, SRV], {**{n: ['workstations'] for n in SYSMON}, SYSMON[0]: ['workstations', 'servers']})
    path = os.path.join(map_run(client, 'logs').dir, 'output', 'datasources-layer.json')
    layer = json.loads(text(path))
    one = next(t for t in layer['techniques'] if t['techniqueID'] == 'T1059.001')
    names = [m['name'] for m in one['metadata'] if 'name' in m]
    assert names.count('Applicable to') == names.count('Available data sources') == 2
    per_group = techview.layer_logs(path)['T1059.001']
    assert set(per_group) == {'workstations', 'servers'} and per_group['workstations'][1] > per_group['servers'][1]


def test_from_rules_is_what_step_3_fills_in(client, read_only):
    logs([WS, SRV], {n: ['workstations', 'servers'] for n in SYSMON})
    one, several, parts, some = 'T1566.001', 'T1059.001', 'T1003.001', 'T1053.005'
    rules = [
        rule('Mail', one, 3),
        *(rule('PS', several, 2), rule('PS better', several, 4)),
        *(rule('Dump on PCs', parts, 4, 'workstations'), rule('Dump on servers', parts, 0, 'servers')),
        rule('Task on PCs', some, 2, 'workstations'),
        rule('In no threat', 'T1105', 2),
        rule('Says none', 'T1204.002', -1),
    ]
    rulesets.save(common.S(), rules, 'x')
    aid, run, res = assessed(client, [one, several, parts, some])
    s, doc = common.S(), wz.get(common.S(), aid)
    groups = machines.of(dsf.load(common.store().read('logs')))
    view = read_only(lambda: techview.view(CORE, common.tfstore().read(doc['techniques']), groups, '', rules))
    got = {t: {g['group']: g for g in x['groups']} for t, x in by_id(view).items()}
    score = lambda tid: [(got[tid][g]['from_rules'] or {}).get('score') for g in ('workstations', 'servers')]
    step3 = {r['id']: r for r in wz.detection_rows(s, doc, attack(CORE))}
    for tid in (one, several, parts):
        shown = {g.casefold(): p for p in step3[tid]['parts'] for g in p['to']}
        for i, g in enumerate(('workstations', 'servers')):
            p = shown.get(g) or shown['all']
            assert score(tid)[i] == p['score'], tid
            labels = [': '.join(x) for x in got[tid][g]['from_rules']['rules']]
            assert labels == p['location'], tid
    assert score(several) == [4, 4] and score(parts) == [4, 0]
    # a rule for some machines only: step 3 leaves it out of the one score for all, and names it
    assert score(some) == [2, None] and 'Task on PCs' in ' '.join(step3[some]['other_rules'])
    # a rule without a score: step 3 has none to fill in, and Home says "No score on the rule"
    assert got['T1204.002']['workstations']['from_rules'] == {'score': -1, 'rules': [['SIEM', 'Says none']]}
    # nobody saved a detection score for a technique outside every threat
    assert got['T1105']['servers']['detection'] == {'saved': False} and score('T1105') == [2, 2]
    assert got[several]['servers']['detection'] == {'saved': True, 'score': 4, 'by_hand': False}
    # the results of the assessment, technique by technique
    views = by_id(view)
    assert {t['id']: t['visibility'] for t in res['techniques']} == {
        t: views[t]['visibility'] or 0 for t in (one, several, parts, some)
    } | {}
    state = states.of_view(view, rules, saved=True)
    assert state[some].rule == states.UNSAVED and state[parts].rule == states.WATCH and state[parts].some_groups
    assert state['T1105'].rule in (states.UNSAVED, states.CANNOT)


def test_the_lab_in_the_new_words(client, read_only):
    """Worked out by hand: visibility 3, 4, 3, 4, 4, 4 of the six techniques; the scores 2, 3, 4, 2 of four rules; none for T1486 and
    T1566.001."""
    aid, page = lab.build(client)
    assert lab.numbers(page) == lab.NUMBERS == {'avg_visibility': '92%', 'avg_detection': '37%', 'ways_all': '5 of 14'}
    s, doc = common.S(), wz.get(common.S(), aid)
    rules = common.my_rules('lab-rules')
    groups = machines.of(dsf.load(common.store().read('lab-logs')))
    layer = os.path.join(runsmod.Run(s, doc['run']).dir, 'output', 'datasources-layer.json')
    view = read_only(lambda: techview.view(CORE, common.tfstore().read(doc['techniques']), groups, layer, rules))
    mine = {t: x for t, x in by_id(view).items() if t in lab.THREAT}
    assert {t: x['visibility'] for t, x in mine.items()} == {
        'T1566.001': 3,
        'T1053.005': 4,
        'T1059.001': 3,
        'T1003.001': 4,
        'T1021.002': 4,
        'T1486': 4,
    }
    state = {t: x for t, x in states.of_view(view, rules, saved=True).items() if t in lab.THREAT}
    watch = {'T1053.005', 'T1059.001', 'T1003.001', 'T1021.002'}
    assert {t for t, x in state.items() if x.rule == states.WATCH} == watch
    assert {t for t, x in state.items() if x.rule == states.NO_RULE} == {'T1486', 'T1566.001'}
    want = {'techniques': 6, 'dark': 0, 'some': 0, 'seen': 6, 'you_see': 6, 'well': 6, 'little': 0}
    assert states.count(state.values()) == {
        **want,
        **{'watch': 4, 'records': 0, 'cannot': 0, 'unsaved': 0, 'no_rule': 2},
        **{'with_rule': 4, 'part': 0, 'no_score': 0},
    }
