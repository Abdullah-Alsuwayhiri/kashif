"""Steps that run at the same time: each one owns only its own files, and equals the official command line.

Where DeTT&CT 2.2.0 decides a file name: file_output.py, write_file -> get_non_existing_filename (layers) and
data_source_mapping.py, generate_technique_administration_file -> the same function (technique files). It looks at
what is in output/ and takes NAME_1 when NAME exists. health.py keeps state files in cache/. Both are relative to the
working folder, so Kashif gives every command a folder of its own (runs.Run._work_folder).

A step credited with a neighbour's file put that file in the step cache under its own key. A later run then got the
neighbour's OLD file back (another threat's techniques, or the layer of other log sources), and DeTT&CT wrote the right
one as "_1"."""

import concurrent.futures as cf
import datetime as dt
import glob
import json
import os
import re
import subprocess
import sys
import time

import pytest

from kashif.engine import runs
from kashif.web import common
from tests.conftest import DETTECT, FIXTURES, SAMPLES

LOGS = {
    'one': os.path.join(FIXTURES, 'logsources', 'testing2.yaml'),
    'two': os.path.join(SAMPLES, 'sample-datasources-email.yaml'),
}


@pytest.fixture
def slow(monkeypatch):
    """slow(command, file): `command` returns only when its neighbour's `file` is on disk (the unlucky timing)."""
    real = subprocess.run

    def set_slow(command: str, neighbour: str) -> None:
        def run(argv, *a, **kw):
            res = real(argv, *a, **kw)
            if argv[4:5] == [command]:
                rid = os.path.relpath(kw['cwd'], runs.runs_root(common.S())).split(os.sep)[0]
                here, end = os.path.join(runs.runs_root(common.S()), rid), time.time() + 60
                while not glob.glob(f'{here}/**/output/{neighbour}*', recursive=True) and time.time() < end:
                    time.sleep(0.05)
            return res

        monkeypatch.setattr(runs.subprocess, 'run', run)

    return set_slow


def _run(logs: str, group: str = 'G0130') -> runs.Run:
    s = common.S()
    run = runs.Run.create(s, 'assessment', logs, {})
    fd = run.add_input('logs.yaml', open(LOGS[logs]).read(), LOGS[logs])
    stix = ['--local-stix-path', s.stix_path]
    done = run.dettect_parallel(
        [
            ('Threat profile', ['g', '-g', group, *stix, '-of', 'threat']),
            ('Data-source layer', ['ds', '-fd', fd, '-l', *stix, '-of', 'datasources-layer']),
        ]
    )
    assert [rc for rc, _ in done] == [0, 0]
    assert [c['files'] for c in run.commands()] == [['threat.json'], ['datasources-layer.json']]
    assert sorted(f for f in os.listdir(os.path.join(run.dir, 'output')) if f.endswith('.json')) == [
        'datasources-layer.json',
        'threat.json',
    ]
    return run


def _official(tmp_path, args: list[str], name: str) -> dict:
    """The layer the official command line writes."""
    cwd = tmp_path / f'cli-{len(os.listdir(tmp_path))}-{name}'
    (cwd / 'output').mkdir(parents=True)
    subprocess.run(
        [sys.executable, os.path.join(DETTECT, 'dettect.py'), *args]
        + ['--local-stix-path', common.S().stix_path, '-of', name],
        cwd=cwd,
        check=True,
        capture_output=True,
        env={**os.environ, **runs.ENV_FIXED},
    )
    return json.load(open(cwd / 'output' / f'{name}.json'))


def _layer(run: runs.Run, name: str) -> dict:
    return json.load(open(os.path.join(run.dir, 'output', f'{name}.json')))


def test_same_threat_with_other_log_sources_gets_its_own_layer(client, slow, tmp_path):
    slow('g', 'datasources-layer')
    first, second = _run('one'), _run('two')
    assert second.commands()[0]['reused_from'] == first.id  # the threat profile itself is still reused
    want = _official(tmp_path, ['ds', '-fd', LOGS['two'], '-l'], 'datasources-layer')
    assert _layer(second, 'datasources-layer') == want


def test_other_threat_on_the_same_log_sources_gets_its_own_techniques(client, slow, tmp_path):
    slow('ds', 'threat')
    first, second = _run('one', 'G0130'), _run('one', 'G0092')
    assert second.commands()[1]['reused_from'] == first.id
    assert _layer(second, 'threat') == _official(tmp_path, ['g', '-g', 'G0092'], 'threat')
    assert _layer(second, 'threat') != _layer(first, 'threat')


# every kind of command Kashif runs (services/{assessment,coverage,wizard,techfiles}.py), without the health checks
# The reference is each command alone in its own folder. dettect_fast.py = dettect.py with ATT&CK loaded once (the same
# output, see test_speed.py); PLAIN_DETTECT=1 uses dettect.py itself, which takes minutes for the group commands.
DETTECT_CMD = [sys.executable, os.path.join(DETTECT, 'dettect.py')]
if not os.environ.get('PLAIN_DETTECT'):
    DETTECT_CMD = [
        sys.executable,
        runs.FAST,
        DETTECT,
        os.environ.get('KASHIF_ATTACK_CACHE', '/tmp/kashif-attack-cache'),
    ]
GOLD = os.path.join(FIXTURES, 'golden', 'assessment', 'inputs')


def _commands(fd: str, ft: str, group: str) -> dict[str, list[str]]:
    return {
        'datasources-layer': ['ds', '-fd', fd, '-l'],
        'one-system-layer': ['ds', '-fd', fd, '-a', 'workstations', '-l'],
        'techniques': ['ds', '-fd', fd, '-y', '-ya'],
        'visibility-layer': ['v', '-ft', ft, '-l'],
        'detection-layer': ['d', '-ft', ft, '-l'],
        'threat': ['g', '-g', group],
        'threat-visibility': ['g', '-g', group, '-o', ft, '-t', 'visibility'],
        'threat-detection': ['g', '-g', group, '-o', ft, '-t', 'detection'],
    }


def _content(folder: str) -> dict[str, str]:
    """Files of an output folder; the time stamp DeTT&CT writes on automatic scores is taken out."""
    out = {}
    for f in sorted(os.listdir(folder)):
        if os.path.isfile(os.path.join(folder, f)):
            text = open(os.path.join(folder, f)).read()
            out[f] = re.sub(r'(date: )\d{4}-\d\d-\d\d.*', r'\1X', text) if f.endswith('.yaml') else text
    return out


def test_every_command_equals_the_command_line_in_two_runs_of_the_same_second(client, monkeypatch, tmp_path):
    s = common.S()
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    monkeypatch.setattr(runs, '_now', lambda: now)  # one clock value for both runs
    stix = ['--local-stix-path', s.stix_path]
    head, *entries = open(os.path.join(GOLD, 'techniques.yaml')).read().split('\n- technique_id: ')
    tech = {}
    for which, part in (('one', entries[:30]), ('two', entries[30:60])):  # small files: the layers are made faster
        tech[which] = str(tmp_path / f'tech-{which}.yaml')
        with open(tech[which], 'w') as f:
            f.write('\n- technique_id: '.join([head, *part]))
    assert len(entries) > 60
    made, cli = {}, {}
    for which, group in (('one', 'G0130'), ('two', 'G0092')):
        run = made[which] = runs.Run.create(s, 'assessment', 'same title', {})
        for name, src in (('logs.yaml', LOGS[which]), ('tech.yaml', tech[which])):
            run.add_input(name, open(src).read(), src)
        cli[which] = tmp_path / f'cli-{which}'
        for name, args in _commands(LOGS[which], tech[which], group).items():
            (cli[which] / name / 'output').mkdir(parents=True)
            made[which, name] = args
    assert made['one'].id != made['two'].id and made['two'].id == made['one'].id + '-2'

    def kashif(which: str, group: str) -> list:
        cmds = _commands('inputs/logs.yaml', 'inputs/tech.yaml', group)
        return made[which].dettect_parallel([(n, [*a, *stix, '-of', n]) for n, a in cmds.items()])

    def official(key: tuple[str, str]) -> dict[str, str]:
        cwd = cli[key[0]] / key[1]
        subprocess.run(
            [*DETTECT_CMD, *made[key], *stix, '-of', key[1]],
            cwd=cwd,
            check=True,
            capture_output=True,
            env={**os.environ, **runs.ENV_FIXED},
        )
        return _content(cwd / 'output')

    with cf.ThreadPoolExecutor(2) as ex:  # both runs at the same time
        both = [ex.submit(kashif, 'one', 'G0130'), ex.submit(kashif, 'two', 'G0092')]
        assert all(rc == 0 for f in both for rc, _ in f.result())
    keys = [k for k in made if isinstance(k, tuple)]
    with cf.ThreadPoolExecutor(3) as ex:
        want = dict(zip(keys, ex.map(official, keys), strict=True))
    for which in ('one', 'two'):
        expected = {f: t for k, files in want.items() if k[0] == which for f, t in files.items()}
        assert len(expected) == 8
        got = _content(os.path.join(made[which].dir, 'output'))
        assert sorted(got) == sorted(expected)
        assert [f for f in expected if got[f] != expected[f]] == []
        for c in made[which].commands():
            assert [os.path.splitext(f)[0] for f in c['files']] == [c['label']]
    assert _content(os.path.join(made['one'].dir, 'output')) != _content(os.path.join(made['two'].dir, 'output'))


def test_a_file_dettect_could_not_write_is_an_error_not_a_saved_success(client, monkeypatch):
    """DeTT&CT prints "[!] Error while writing layer file" and ends with exit code 0 (file_output.py, write_file)."""
    s = common.S()
    said = '[!] Error while writing layer file: [Errno 28] No space left on device\n'
    monkeypatch.setattr(runs.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a, 0, said, ''))
    run = runs.Run.create(s, 'coverage', 'full disk', {})
    with pytest.raises(RuntimeError, match='No space left'):
        run.dettect('Threat profile', ['g', '-g', 'G0130', '-of', 'threat'])
    assert not os.path.isdir(s.output_cache) or os.listdir(s.output_cache) == []


def test_commands_do_not_share_the_health_state_folder(client, monkeypatch):
    """health.py opens cache/last-modified_<file> without a lock; a neighbour's half-written one stops DeTT&CT."""
    seen = []

    def fake(argv, *a, **kw):
        seen.append((kw['cwd'], os.listdir(os.path.join(kw['cwd'], 'cache')), os.listdir(kw['cwd'] + '/output')))
        open(os.path.join(kw['cwd'], 'cache', 'last-modified_logs'), 'w').close()
        open(os.path.join(kw['cwd'], 'output', argv[-1] + '.json'), 'w').close()
        return subprocess.CompletedProcess(argv, 0, '', '')

    monkeypatch.setattr(runs.subprocess, 'run', fake)
    run = runs.Run.create(common.S(), 'coverage', 'state', {})
    run.dettect_parallel([(n, ['v', '-l', '-of', n]) for n in 'abcdef'])
    assert len({cwd for cwd, _, _ in seen}) == 6
    assert all(cache == [] and out == [] for _, cache, out in seen)


def test_the_waiting_page_survives_a_file_that_goes_away(client, monkeypatch):
    """The page lists the files of a run while the run writes them: a temporary file is not listed, and one that is gone
    between the listing and the look at its size is left out (it was an error page, "Error 500")."""
    run = runs.Run.create(common.S(), 'coverage', 'x', {})
    for name in ('run.yaml.tmp1234', 'commands.sh.tmp', 'gone.json', 'stays.json'):
        with open(os.path.join(run.dir, 'output', name), 'w') as f:
            f.write('{}')
    size = os.path.getsize

    def getsize(path):
        if str(path).endswith(('gone.json', '.tmp1234')):
            raise FileNotFoundError(path)
        return size(path)

    monkeypatch.setattr(os.path, 'getsize', getsize)
    assert [f['rel'] for f in run.files() if f['rel'].startswith('output')] == ['output/stays.json']
    assert client.get(f'/coverage/result/{run.id}').status_code == 200
