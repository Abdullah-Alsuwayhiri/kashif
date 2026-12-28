"""Wizard regressions and speed (ATT&CK loaded once, outputs reused by checksum).

Wizard step 2 uses DeTT&CT's data-source layer (same lookup as the Results page). Fixture: a copy of the
    testing2 log sources (a hand-made test file, no real data) against ATT&CK G0130 Ajax Security Team.
B:  dettect_fast.py gives the same output files as plain `python dettect.py`; steps run in parallel; a step with the
    same command and input checksums reuses the earlier outputs; step times are recorded.
"""

import html
import io
import json
import os
import subprocess
import sys
import tempfile

import pytest

from kashif import main
from kashif.engine import runs as runsmod
from kashif.services import wizard as wz
from kashif.web import common
from tests.conftest import CORE, DETTECT, FIXTURES, SAMPLES

T2 = os.path.join(FIXTURES, 'logsources', 'testing2.yaml')
SCORED = os.path.join(DETTECT, 'sample-data', 'techniques-administration-endpoints.yaml')  # DeTT&CT's own example
FAST = os.path.join(os.path.dirname(main.__file__), 'engine', 'dettect_fast.py')


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def text(r):
    return html.unescape(r.text)


def ajax_assessment(client):
    r = client.post(
        '/datasources/upload', files={'file': ('testing2.yaml', open(T2, 'rb').read())}, follow_redirects=False
    )
    assert r.status_code == 303, text(r)[-800:]
    r = client.post('/assess/new/attack', data={'actor': ['G0130']}, follow_redirects=False)
    aid = r.headers['location'].split('/')[2]
    client.post(f'/assess/{aid}/logs', data={'file': 'testing2'})
    return aid


def step2_rows(page):
    import re

    rows = {}
    for _tr in re.findall(r'<tr>\s*<td><code>(T[\d.]+)</code>.*?</tr>', page, re.S):
        pass
    body = page[page.index('id="vis-table"') :]
    for m in re.finditer(
        r'<code>(T[\d.]+)</code>.*?<td class="small">(.*?)</td>\s*<td class="small">(.*?)</td>', body, re.S
    ):
        rows[m.group(1)] = (re.sub(r'<[^>]+>', '', m.group(2)).strip(), re.sub(r'<[^>]+>', '', m.group(3)).strip())
    return rows


def test_a1_step2_seen_by_and_missing_match_results(client, data_dir, sync_runs):
    aid = ajax_assessment(client)
    rows = step2_rows(text(client.get(f'/assess/{aid}/logs')))
    assert rows['T1204.002'][0] == 'Process Creation'
    assert rows['T1056.001'][0] == 'Process Creation'  # ATT&CK 18 maps keylogging through its analytics
    assert 'ATT&CK lists no log sources' not in rows['T1204.002'][1]
    # same mapping as Results
    from tests.formparse import as_dict, form_fields

    d = client.get(f'/assess/{aid}/detection')
    client.post(f'/assess/{aid}/detection', data=as_dict(form_fields(d.text, 'tech-form')))
    run = runsmod.Run(common.S(), wz.get(common.S(), aid)['run'])
    res = json.load(open(os.path.join(run.dir, 'output', 'assessment.json')))
    for t in res['techniques']:
        want = ', '.join(x.replace(' (DeTT&CT)', '') for x in t['missing']) or '–'
        assert rows[t['id']][1] == want, (t['id'], rows[t['id']], want)
        assert rows[t['id']][0] == (', '.join(x.replace(' (DeTT&CT)', '') for x in t['available']) or '–'), t['id']


def test_a1_old_assessment_without_layer_gets_one(client, data_dir, sync_runs):
    aid = ajax_assessment(client)
    doc = wz.get(common.S(), aid)
    os.remove(os.path.join(runsmod.runs_root(common.S()), doc['techgen_run'], 'output', 'datasources-layer.json'))
    r = client.get(f'/assess/{aid}/logs', follow_redirects=False)
    assert r.status_code == 303  # a new step-2 run makes the layer
    assert step2_rows(text(client.get(f'/assess/{aid}/logs')))['T1204.002'][0] == 'Process Creation'


def test_a2_grammar_singular():
    t = common.templates.get_template('wz_results.html')
    src = open(t.filename).read()
    assert "attack technique{{ 's' if t.techniques != 1 }}" in src and "way{{ 's' if x.open != 1 }} open" in src


def _run_plain_and_fast(args, cache):
    outs = []
    env = {**os.environ, 'PYTHONHASHSEED': '0', 'DeTTECT_DOCKER_CONTAINER': '1'}
    for argv in ([sys.executable, os.path.join(DETTECT, 'dettect.py')], [sys.executable, FAST, DETTECT, cache]):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, 'output'))
        os.makedirs(os.path.join(d, 'cache'))
        p = subprocess.run(argv + args, cwd=d, capture_output=True, text=True, env=env, timeout=900)
        assert p.returncode == 0, p.stdout + p.stderr
        made = os.path.join(d, 'output')
        files = {f: open(os.path.join(made, f), 'rb').read() for f in os.listdir(made)}
        outs.append(files | {'what it said': p.stdout.encode()})
    return outs


@pytest.mark.parametrize(
    'args',
    [
        ['g', '-g', 'G0130', '-of', 'threat'],
        ['ds', '-fd', T2, '-l', '-of', 'dsl'],
        ['ds', '-fd', os.path.join(SAMPLES, 'sample-datasources-email.yaml'), '-y'],
        ['d', '-ft', SCORED, '-l', '-of', 'det'],
        ['v', '-ft', SCORED, '-l', '-of', 'vis'],
        ['d', '-ft', SCORED, '--health'],
    ],
)
def test_b_fast_launcher_same_files_as_plain_dettect(args, tmp_path):
    stix = os.path.join(CORE, 'attack', 'stix-18.1')
    cache = os.environ.get('KASHIF_ATTACK_CACHE') or str(tmp_path / 'cache')
    plain, fast = _run_plain_and_fast(args + ['--local-stix-path', stix], cache)
    import re

    mask = lambda o: {
        k: re.sub(rb'date: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?', b'date: <now>', v) for k, v in o.items()
    }
    assert plain and mask(plain) == mask(fast)  # `ds -y` stamps the current time on auto scores


def test_g3_a_file_is_parsed_once_per_command_and_every_reader_has_its_own_copy(tmp_path, monkeypatch):
    """Reading the same file four times was nine tenths of a command, and saving the scores starts five commands."""
    from ruamel.yaml import YAML

    from kashif.engine import dettect_fast

    parse, parsed = YAML.load, []

    def counted(self, stream):
        parsed.append(1)
        return parse(self, stream)

    monkeypatch.setattr(YAML, 'load', counted)
    dettect_fast.read_yaml_once()
    path = tmp_path / 'x.yaml'
    text = "a: 'one'  # why\nb:\n- {c: 1, d: 2020-01-02}\n"
    path.write_text(text)

    def read():
        with open(path) as f:
            return YAML().load(f)

    first, second = read(), read()
    first['b'][0]['c'] = 5
    out = io.StringIO()
    YAML().dump(second, out)
    assert len(parsed) == 1 and second['b'][0]['c'] == read()['b'][0]['c'] == 1
    plain = io.StringIO()
    YAML().dump(parse(YAML(), text), plain)
    assert out.getvalue() == plain.getvalue()  # comments and quotes too
    path.write_text('a: 2\n')
    assert read() == {'a': 2} and len(parsed) == 2  # another content is another file
    path.write_text('a: [\n')
    for _ in range(2):
        with pytest.raises(Exception, match='x.yaml'):
            read()


def test_b_reuse_parallel_order_and_timings(client, data_dir, sync_runs):
    aid = ajax_assessment(client)
    from tests.formparse import as_dict, form_fields

    d = client.get(f'/assess/{aid}/detection')
    client.post(f'/assess/{aid}/detection', data=as_dict(form_fields(d.text, 'tech-form')))
    first = runsmod.Run(common.S(), wz.get(common.S(), aid)['run'])
    assert first.meta()['status'] == 'done'
    labels = [c['label'] for c in first.commands() if c['type'] == 'dettect']
    assert labels == list(__import__('kashif.services.assessment', fromlist=['PLAN']).PLAN)  # logged in plan order
    # run again with the same inputs: every DeTT&CT step reused, same outputs
    client.post(f'/assess/{aid}/results')
    second = runsmod.Run(common.S(), wz.get(common.S(), aid)['run'])
    assert second.id != first.id and second.meta()['status'] == 'done'
    cmds = [c for c in second.commands() if c['type'] == 'dettect']
    assert all(c.get('reused_from') in (first.id, wz.get(common.S(), aid)['techgen_run']) for c in cmds), [
        c.get('reused_from') for c in cmds
    ]
    for n in (
        'threat',
        'threat-visibility',
        'threat-detection',
        'datasources-layer',
        'visibility-layer',
        'detection-layer',
    ):
        assert (
            open(os.path.join(first.dir, 'output', f'{n}.json')).read()
            == open(os.path.join(second.dir, 'output', f'{n}.json')).read()
        )
    assert 'reused from run' in open(os.path.join(second.dir, 'commands.sh')).read()
    t = runsmod.timings(common.S())
    assert t['Threat profile (number of groups per technique)']


def test_b_reuse_checks_every_file_argument(client, data_dir, sync_runs):
    """Regression: a command reading a file made earlier in the run (v -ft output/techniques.yaml) must not reuse
    the output of another run whose file was different."""
    from kashif.engine import runs as R

    r1 = R.Run.create(common.S(), 'coverage', 'a', {})
    r2 = R.Run.create(common.S(), 'coverage', 'b', {})
    for r, content in ((r1, 'x: 1\n'), (r2, 'x: 2\n')):
        with open(os.path.join(r.dir, 'output', 'techniques.yaml'), 'w') as f:
            f.write(content)
    k1 = r1._reuse_key(['v', '-ft', 'output/techniques.yaml', '-l'])
    k2 = r2._reuse_key(['v', '-ft', 'output/techniques.yaml', '-l'])
    assert k1 and k2 and k1 != k2
    assert r1._reuse_key(['v', '-ft', 'output/missing.yaml']) is None
