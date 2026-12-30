"""Assessment run. Regression: same input files -> same layers as the manual DeTT&CT chain
(golden files by tests/golden/make_assessment_golden.sh, which does not use Kashif)."""

import html
import json
import os
import subprocess

import pytest
from ruamel.yaml import YAML

from kashif.engine import runs as runsmod
from kashif.engine.attack import attack
from kashif.services import assessment as asm
from kashif.services.matrix import level
from kashif.web import common
from tests.conftest import CORE, FIXTURES
from tests.test_look import contrast, matrix_colours

GOLD = os.path.join(FIXTURES, 'golden', 'assessment')


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def put(client, data_dir, folder, name, path):
    client.get('/datasources')
    d = data_dir / folder
    d.mkdir(exist_ok=True)
    (d / f'{name}.yaml').write_text(open(path).read())
    g = ['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-C', str(data_dir)]
    subprocess.run(g + ['add', '.'], check=True)
    subprocess.run(g + ['commit', '-q', '-m', f'install {folder}/{name}'], check=True)


def setup_golden_inputs(client, data_dir):
    put(client, data_dir, 'datasources', 'email-sample', f'{GOLD}/inputs/ds.yaml')
    put(client, data_dir, 'threats', 'email-groups', f'{GOLD}/inputs/groups.yaml')
    put(client, data_dir, 'techniques', 'email-det', f'{GOLD}/inputs/techniques.yaml')


def run(client, **form):
    data = {'mode': 'scenario', 'scenario': 'email-groups', 'ds': 'email-sample', 'tech': 'email-det', **form}
    r = client.post('/assess', data=data, follow_redirects=False)
    assert r.status_code == 303, html.unescape(r.text)[-1500:]
    rid = r.headers['location'].rsplit('/', 1)[1]
    return rid, runsmod.Run(common.S(), rid)


def test_layers_equal_manual_chain(client, data_dir, sync_runs):
    setup_golden_inputs(client, data_dir)
    rid, r = run(client)
    assert r.meta()['status'] == 'done', r.meta().get('error')
    for n in asm.LAYERS:
        mine = json.load(open(os.path.join(r.dir, 'output', f'{n}.json')))
        gold = json.load(open(os.path.join(GOLD, 'output', f'{n}.json')))
        # the manual run names its inputs inputs/groups.yaml / inputs/techniques.yaml; Kashif keeps the stored names
        dump = (
            lambda layer: json.dumps(layer, sort_keys=True)
            .replace('threat-email-groups', 'groups')
            .replace('technique-email-det', 'techniques')
            .replace('email-sample', 'ds')
        )
        assert dump(mine) == dump(gold), n
        nav = json.load(open(os.path.join(r.dir, 'output', 'navigator', f'{n}.json')))
        assert nav['versions']['attack'] == '18'


def test_commands_and_summary_from_dettect_outputs(client, data_dir, sync_runs):
    setup_golden_inputs(client, data_dir)
    rid, r = run(client)
    stix = os.path.join(CORE, 'attack', 'stix-18.1')
    cmds = [c['command'] for c in r.commands() if c['type'] == 'dettect']
    assert (
        f'python dettect.py g -g inputs/threat-email-groups.yaml -o inputs/technique-email-det.yaml -t detection --local-stix-path {stix} -of threat-detection'
        in cmds
    )
    assert 'python dettect.py d -ft inputs/technique-email-det.yaml --health' in cmds
    res = json.load(open(os.path.join(r.dir, 'output', 'assessment.json')))
    threat = {
        t['techniqueID']: t['score']
        for t in json.load(open(os.path.join(r.dir, 'output', 'threat.json')))['techniques']
        if isinstance(t.get('score'), int) and t['score'] > 0
    }
    assert {t['id']: t['groups'] for t in res['techniques']} == threat
    assert len(threat) == 10 and threat['T1566.001'] == 3
    # worked out by hand from inputs/techniques.yaml, not with Kashif's formula. Visibility: DeTT&CT takes the average of
    # workstations and servers and rounds a half to the even number (4 and 1: 2.5 is 2; 2 and 1: 1.5 is 2). Detection: one score for all
    by_hand = {
        'T1053.005': (2, -1),
        'T1059.001': (2, 3),
        'T1071.001': (3, 1),
        'T1105': (3, 2),
        'T1204.001': (3, 2),
        'T1204.002': (2, 3),
        'T1547.001': (2, 2),
        'T1566.001': (2, 2),
        'T1566.002': (2, 2),
        'T1567.002': (2, 1),
    }
    assert {t['id']: (t['visibility'], t['detection']) for t in res['techniques']} == by_hand
    assert res['totals']['visibility_pct'] == 58  # 23 of 40 points
    assert res['totals']['detection_pct'] == 36  # 18 of 50 points; -1 counts as 0
    tdoc = YAML(typ='safe').load(open(f'{GOLD}/inputs/techniques.yaml'))
    by = {t['technique_id']: t for t in tdoc['techniques']}
    for t in res['techniques']:
        assert t['basis'] == [x for x in by[t['id']]['detection'][0]['location'] if x]
    assert next(g['name'] for g in res['groups']) == 'FIN7 (MITRE G0046) - email slice'


def test_result_page(client, data_dir, sync_runs, monkeypatch):
    monkeypatch.setenv('KASHIF_FEATURES', 'navigator')  # Full edition: Navigator links in the power-user details
    setup_golden_inputs(client, data_dir)
    rid, _ = run(client)
    t = html.unescape(client.get(f'/runs/{rid}').text)
    assert t.count('class="matrix-svg') == 3
    for title in ('Threat profile', 'Visibility', 'Detection'):
        assert f'<text class="tx" x="10" y="26" font-size="16" font-weight="600">{title}</text>' in t
    assert 'Spearphishing Attachment' in t and 'Create report' in t
    assert t.count('#layerURL=') >= 3  # one per matrix (Full edition)
    assert 'Commands (' in t


def test_attack_groups_and_all_modes(client, data_dir, sync_runs):
    assert asm.threat_args({'kind': 'attack', 'groups': ['G0049', 'G0092'], 'campaigns': ['C0001']}) == [
        '-g',
        'G0049',
        '-g',
        'G0092',
        '-c',
        'C0001',
    ]
    assert asm.threat_args({'kind': 'all'}) == []
    assert asm.threat_args({'kind': 'scenario', 'path': 'inputs/x.yaml'}) == ['-g', 'inputs/x.yaml']
    setup_golden_inputs(client, data_dir)
    rid, r = run(client, mode='attack', actor=['G0049'])
    assert r.meta()['status'] == 'done', r.meta().get('error')
    res = json.load(open(os.path.join(r.dir, 'output', 'assessment.json')))
    assert {t['id'] for t in res['techniques']} == set(attack(CORE).groups['G0049']['techniques'])
    assert res['groups'][0]['name'] == 'OilRig'


def test_form_validation(client, data_dir):
    client.get('/datasources')
    r = client.post('/assess', data={'mode': 'attack', 'ds': '', 'tech': ''})
    t = html.unescape(r.text)
    assert r.status_code == 422 and 'Pick a data-source file.' in t and 'Tick at least one ATT&CK group' in t


def test_matrix_cells_readable():
    colours = matrix_colours()
    for kind, top in (('t', 4), ('t', 9), ('v', 4), ('d', 5)):
        for v in range(-1, top + 1):
            lv = level(kind, v, top)
            fill, text = colours[kind, str(lv)]
            assert contrast(fill, text) >= 4.5, (kind, v, fill, text)
    assert [level('v', v, 4) for v in range(5)] == [0, 1, 2, 3, 5]
    assert [level('d', v, 5) for v in range(-1, 6)] == ['n', 0, 1, 2, 3, 4, 5]
    assert [level('t', v, 4) for v in range(1, 5)] == [2, 3, 4, 5]
