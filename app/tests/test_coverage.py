"""Coverage. Regression: Kashif's outputs equal the manual DeTT&CT chain (golden files made by
tests/golden/make_coverage_golden.sh, which does not use Kashif) on the same input file."""

import json
import os
import re
import subprocess
from urllib.parse import unquote

import pytest

from kashif.engine import runs as runsmod
from kashif.web import common
from tests.conftest import CORE, FIXTURES, SAMPLES

GOLD = os.path.join(FIXTURES, 'golden', 'coverage')
SAMPLE = os.path.join(SAMPLES, 'sample-datasources-email.yaml')


def install(client, data_dir, name='email-sample', path=SAMPLE):
    client.get('/datasources')
    d = data_dir / 'datasources'
    (d / f'{name}.yaml').write_text(open(path).read())
    g = ['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-C', str(data_dir)]
    subprocess.run(g + ['add', '.'], check=True)
    subprocess.run(g + ['commit', '-q', '-m', 'install'], check=True)


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def mask_dates(text):
    return re.sub(r'date: .*', 'date: <DATE>', text)


def run_cov(client, system=''):
    r = client.post('/coverage', data={'file': 'email-sample', 'system': system}, follow_redirects=False)
    assert r.status_code == 303
    rid = r.headers['location'].rsplit('/', 1)[1]
    return rid, runsmod.Run(common.S(), rid)


@pytest.fixture(scope='module')
def module_tmp(tmp_path_factory):
    return tmp_path_factory.mktemp('cov')


@pytest.mark.parametrize('variant', ['all', 'workstations'])
def test_outputs_equal_manual_dettect_chain(client, data_dir, sync_runs, variant):
    install(client, data_dir)
    rid, run = run_cov(client, '' if variant == 'all' else variant)
    assert run.meta()['status'] == 'done', run.meta().get('error')
    g = os.path.join(GOLD, variant)
    out = os.path.join(run.dir, 'output')
    for n in ('datasources-layer', 'visibility-layer'):
        assert json.load(open(f'{out}/{n}.json')) == json.load(open(f'{g}/{n}.json')), n
        assert json.load(open(f'{out}/navigator/{n}.json')) == json.load(open(f'{g}/{n}-nav.json')), n
    assert mask_dates(open(f'{out}/techniques.yaml').read()) == mask_dates(open(f'{g}/techniques.yaml').read())


def test_run_folder_page_and_navigator(client, data_dir, sync_runs, monkeypatch):
    monkeypatch.setenv('KASHIF_FEATURES', 'navigator')  # Full edition: the Navigator link is shown
    install(client, data_dir)
    rid, run = run_cov(client, 'workstations')
    m = run.meta()
    # inputs: exact copy + sha + version
    assert open(os.path.join(run.dir, 'inputs', 'email-sample.yaml')).read() == open(SAMPLE).read()
    assert m['inputs'][0]['source'] == 'datasources/email-sample.yaml' and len(m['inputs'][0]['sha256']) == 64
    assert m['params'] == {'datasource_file': 'email-sample', 'system': 'workstations'}
    cmds = run.commands()
    dettect_cmds = [c['command'] for c in cmds if c['type'] == 'dettect']
    stix = os.path.join(CORE, 'attack', 'stix-18.1')
    assert dettect_cmds == [
        'python dettect.py ds -fd inputs/email-sample.yaml --health',
        f'python dettect.py ds -fd inputs/email-sample.yaml -a workstations -l --local-stix-path {stix} -of datasources-layer',
        f'python dettect.py ds -fd inputs/email-sample.yaml -a workstations -y -ya --local-stix-path {stix} -of techniques',
        f'python dettect.py v -ft output/techniques.yaml -l --local-stix-path {stix} -of visibility-layer',
    ]
    assert all(c['returncode'] == 0 for c in cmds if c['type'] == 'dettect')
    assert all('--local-stix-path' in c for c in dettect_cmds[1:])
    sh = open(os.path.join(run.dir, 'commands.sh')).read()
    assert 'export PYTHONHASHSEED=0' in sh and dettect_cmds[2] in sh
    # result page
    t = client.get(f'/runs/{rid}').text
    assert 'What you can see, per attack technique' in t and 'Commands executed' in t
    for c in dettect_cmds:
        assert c in t.replace('&amp;', '&')
    nav = re.search(r'id="open-nav-vis"', t) and re.search(r'href="([^"]+)"[^>]*id="open-nav-vis"', t).group(1)
    assert nav.startswith('http://testserver:4200/#layerURL=')
    raw_url = unquote(nav.split('#layerURL=')[1])
    assert raw_url == f'http://testserver/runs/{rid}/raw/output/navigator/visibility-layer.json'
    r = client.get(raw_url.replace('http://testserver', ''), headers={'Origin': 'http://testserver:4200'})
    assert r.headers['access-control-allow-origin'] == 'http://testserver:4200'  # the Navigator, not any site
    other = client.get(raw_url.replace('http://testserver', ''), headers={'Origin': 'https://evil.example'})
    assert 'access-control-allow-origin' not in other.headers
    assert r.json()['versions']['attack'] == '18'
    # downloads
    assert client.get(f'/runs/{rid}/download/output/techniques.yaml').status_code == 200
    assert client.get(f'/runs/{rid}/raw/../../datasources/email-sample.yaml').status_code == 404


def test_summary_numbers_come_from_dettect_outputs(client, data_dir, sync_runs):
    install(client, data_dir)
    rid, run = run_cov(client, 'workstations')
    res = json.load(open(os.path.join(run.dir, 'output', 'coverage.json')))
    # every technique score is the one in DeTT&CT's own visibility layer (it leaves out a technique with score 0)
    layer = json.load(open(os.path.join(run.dir, 'output', 'visibility-layer.json')))
    dettect_scores = {t['techniqueID']: t['score'] for t in layer['techniques'] if isinstance(t.get('score'), int)}
    assert dettect_scores and set(dettect_scores) <= set(res['scores'])
    for tid, s in res['scores'].items():
        assert s == dettect_scores.get(tid, 0), tid
    tot = res['totals']
    assert tot['techniques_all'] == len(res['scores'])
    assert tot['visible_all'] == sum(1 for v in res['scores'].values() if v > 0)
    assert sum(x['count'] for x in res['legend']) == tot['techniques']
    assert [x['name'] for x in res['legend']] == ['None', 'Minimal', 'Medium', 'Good', 'Excellent']
    assert len(res['matrix']) == 14 and res['matrix'][2]['tactic'] == 'Initial Access'
    phishing = next(c for c in res['matrix'][2]['cells'] if c['id'] == 'T1566')
    assert {s['id'] for s in phishing['subs']} >= {'T1566.001', 'T1566.002'}
    # gaps: visibility 0, most-used first; missing = needed - available (DeTT&CT data-source layer)
    groups = [g['groups'] for g in res['gaps']]
    assert groups == sorted(groups, reverse=True)
    assert all(res['scores'][g['id']] == 0 and g['missing'] for g in res['gaps'])
    assert res['add_most'] and res['add_most'][0]['techniques'] >= res['add_most'][-1]['techniques']


def test_coverage_page_lists_runs_and_validates(client, data_dir, sync_runs):
    install(client, data_dir)
    t = client.get('/coverage').text
    assert 'data-systems="workstations|servers"' in t
    assert client.post('/coverage', data={'file': 'email-sample', 'system': 'nope'}).status_code == 400
    assert client.post('/coverage', data={'file': 'missing'}).status_code == 404
    rid, _ = run_cov(client)
    t = client.get('/coverage').text
    assert f'/coverage/result/{rid}' in t and 'techniques visible' in t
    assert f'/runs/{rid}' in client.get('/runs').text


def test_failed_run_is_shown(client, data_dir, sync_runs, monkeypatch):
    install(client, data_dir)
    monkeypatch.setattr(runsmod.Run, 'dettect', lambda self, label, args: (1, '[!] simulated failure'))
    rid, run = run_cov(client)
    assert run.meta()['status'] == 'failed'
    t = client.get(f'/runs/{rid}').text
    assert 'The run failed' in t and 'simulated failure' in t


def test_file_viewer_highlights_read_only(client, data_dir, sync_runs):
    install(client, data_dir)
    rid, run = run_cov(client)
    t = client.get(f'/runs/{rid}/view/output/techniques.yaml').text
    assert 'id="file-code"' in t and 'class="nt"' in t and f'/runs/{rid}/download/output/techniques.yaml' in t
    assert '<form' not in t.split('id="file-code"')[1]  # read-only
    j = client.get(f'/runs/{rid}/view/output/navigator/visibility-layer.json').text
    assert '&quot;attack&quot;' in j or '"attack"' in j
    assert client.get(f'/runs/{rid}/view/commands.sh').status_code == 200
    assert client.get(f'/runs/{rid}/view/../run.yaml').status_code == 404


def test_the_commands_of_a_run_can_be_repeated_by_hand(client, data_dir, sync_runs):
    """commands.sh as it is, with plain dettect.py: the same files as the run has, and the run itself is not touched."""
    import subprocess
    import sys

    from tests.conftest import DETTECT

    install(client, data_dir)
    _, run = run_cov(client, 'workstations')
    before = {f['rel']: f['size'] for f in run.files()}
    env = {k: v for k, v in os.environ.items() if k not in ('PYTHONHASHSEED', 'TZ')}
    env |= {'DETTECT_HOME': DETTECT, 'PATH': os.path.dirname(sys.executable) + os.pathsep + env['PATH']}
    p = subprocess.run(['bash', os.path.join(run.dir, 'commands.sh')], cwd='/', env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stdout[-1500:] + p.stderr[-1500:]
    out = re.search(r'The files are in (.+)$', p.stdout.strip()).group(1)
    read = lambda folder, name: json.load(open(os.path.join(folder, name)))
    for name in ('datasources-layer.json', 'visibility-layer.json'):
        assert read(out, name) == read(os.path.join(run.dir, 'output'), name), name
    assert {f['rel']: f['size'] for f in run.files()} == before
    p = subprocess.run(
        ['bash', os.path.join(run.dir, 'commands.sh')],
        env={**env, 'DETTECT_HOME': '/nowhere'},
        capture_output=True,
        text=True,
    )
    assert p.returncode == 2 and 'Set DETTECT_HOME' in p.stderr
