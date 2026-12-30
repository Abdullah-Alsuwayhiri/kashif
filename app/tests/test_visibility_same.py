"""After a normal start, the visibility of EVERY technique is DeTT&CT's own.

The start-up warm-up used to keep a wrong copy of ATT&CK: "Network Traffic Content" was missing for 41 techniques, so their automatic
visibility was one too low. The comparison in test_speed.py starts with an empty cache and did not see it."""

import concurrent.futures as cf
import glob
import hashlib
import json
import os
import pickle
import subprocess
import sys

import pytest
import yaml

from kashif.config import load_settings
from kashif.engine import runs, warm
from tests.conftest import CORE, DETTECT, FIXTURES, SAMPLES

STIX = os.path.join(CORE, 'attack', 'stix-18.1')
PLAIN = [sys.executable, os.path.join(DETTECT, 'dettect.py')]


def _file(folder, name, keep):
    """A log-source file with the data sources of DeTT&CT's list that keep(i, name) says, for two machine groups."""
    with open(os.path.join(DETTECT, 'data', 'dettect_data_sources.json')) as f:
        own = sorted({f'{d} [DeTT&CT data source]' for t in json.load(f) for d in t['dettect_data_sources']})
    with open(os.path.join(STIX, 'enterprise-attack', 'enterprise-attack.json')) as f:
        objs = json.load(f)['objects']
    comps = sorted({o['name'] for o in objs if o['type'] == 'x-mitre-data-component'})
    names = [n for i, n in enumerate(comps + [o for o in own if 'Network Traffic Content' not in o]) if keep(i, n)]
    quality = {
        k: 3 for k in ('device_completeness', 'data_field_completeness', 'timeliness', 'consistency', 'retention')
    }
    doc = {
        'version': 1.1,
        'file_type': 'data-source-administration',
        'name': name,
        'domain': 'enterprise-attack',
        'systems': [
            {'applicable_to': 'clients', 'platform': ['Windows', 'macOS']},
            {'applicable_to': 'servers', 'platform': ['all']},
        ],
        'data_sources': [
            {
                'data_source_name': n,
                'data_source': [
                    {
                        'applicable_to': ['clients'] if i % 3 else ['all'],
                        'date_registered': None,
                        'date_connected': None,
                        'products': ['x'],
                        'available_for_data_analytics': True,
                        'comment': '',
                        'data_quality': quality,
                    }
                ],
            }
            for i, n in enumerate(names)
        ],
    }
    p = folder / f'{name}.yaml'
    p.write_text(yaml.safe_dump(doc, sort_keys=False))
    return str(p)


@pytest.fixture(scope='module')
def files(tmp_path_factory):
    d = tmp_path_factory.mktemp('logs')
    return {
        'golden': os.path.join(FIXTURES, 'golden', 'email-coverage-example.yaml'),
        'sample': os.path.join(SAMPLES, 'sample-datasources-email.yaml'),
        'network': _file(d, 'network', lambda i, n: 'Network' in n),
        'every': _file(d, 'every', lambda i, n: True),
        'half': _file(d, 'half', lambda i, n: i % 2 or n == 'Network Traffic Content'),
    }


def visibility(folder, argv, file):
    """{(technique, machine group): automatic score} of all techniques (`ds -y -ya`: also those that no log source sees)."""
    os.makedirs(folder / 'output')
    os.makedirs(folder / 'cache')
    args = ['ds', '-fd', file, '-y', '-ya', '--local-stix-path', STIX]
    p = subprocess.run(
        argv + args, cwd=folder, capture_output=True, text=True, env={**os.environ, **runs.ENV_FIXED}, timeout=900
    )
    made = glob.glob(str(folder / 'output' / '*.yaml'))
    assert p.returncode == 0 and len(made) == 1, p.stdout + p.stderr
    with open(made[0]) as f:
        techniques = yaml.safe_load(f)['techniques']
    return {
        (t['technique_id'], a): v['score_logbook'][0]['score']
        for t in techniques
        for v in (t['visibility'] if isinstance(t['visibility'], list) else [t['visibility']])
        for a in v['applicable_to']
    }


def all_of(tmp, argv, files):
    """visibility() of every file, two at a time."""
    with cf.ThreadPoolExecutor(2) as ex:
        return dict(zip(files, ex.map(lambda k: visibility(tmp / k, argv, files[k]), files), strict=True))


@pytest.fixture(scope='module')
def plain(files, tmp_path_factory):
    return all_of(tmp_path_factory.mktemp('plain'), PLAIN, files)


def test_every_technique_has_the_visibility_of_plain_dettect(files, plain, data_dir, tmp_path, monkeypatch):
    cache = tmp_path / 'attack-cache'
    cache.mkdir(mode=0o700)
    monkeypatch.setenv('KASHIF_ATTACK_CACHE', str(cache))
    monkeypatch.delenv('KASHIF_NO_WARM', raising=False)
    # what an older version left there: the same names it used, with wrong data
    parts = [os.path.abspath(STIX)]
    for d in ('enterprise-attack', 'ics-attack', 'mobile-attack'):
        st = os.stat(os.path.join(STIX, d, f'{d}.json'))
        parts.append(f'{d}:{st.st_size}:{int(st.st_mtime)}')
    old = cache / (
        hashlib.sha256(f'mitre_all_techniques_enterprise|{"|".join(parts)}'.encode()).hexdigest()[:32] + '.pickle'
    )
    old.write_bytes(pickle.dumps([]))
    old.chmod(0o600)

    s = load_settings()
    fast = [sys.executable, runs.FAST, s.dettect_home, s.attack_cache]
    for start in ('after an update', 'second start'):  # the first one fills the cache, the second one finds it filled
        warm.start(s).join(900)
        assert len(list(cache.glob('*.pickle'))) > 5
        got = all_of(tmp_path / start, fast, files)
        for name, want in plain.items():
            wrong = {k: (v, got[name].get(k)) for k, v in want.items() if got[name].get(k) != v}
            assert not wrong and got[name].keys() == want.keys(), (start, name, len(wrong), sorted(wrong.items())[:5])
    techniques = {t for want in plain.values() for t, _ in want}
    scored = {t for want in plain.values() for (t, _), v in want.items() if v}
    print(f'{len(techniques)} techniques compared, {len(scored)} of them with a visibility above 0, 0 differ')
    with open(os.path.join(STIX, 'enterprise-attack', 'enterprise-attack.json')) as f:
        live = [
            o
            for o in json.load(f)['objects']
            if o['type'] == 'attack-pattern' and not o.get('revoked') and not o.get('x_mitre_deprecated')
        ]
    assert len(techniques) == len(live) > 600


def test_a_first_start_without_any_cache(files, plain, data_dir, tmp_path, monkeypatch):
    """No warm-up finished yet, no cache folder: the first command loads ATT&CK itself."""
    fast = [sys.executable, runs.FAST, DETTECT, str(tmp_path / 'none')]
    for name in ('golden', 'every'):
        assert visibility(tmp_path / name, fast, files[name]) == plain[name]


# ------------------------------------------------------------------ what an older version left in the data folder
def _older(settings, run_id):
    """Make a run look like one of an older version, whose visibility of T1071 was one too low."""
    run = runs.Run(settings, run_id)
    meta = run.meta()
    meta.pop('loader')
    run._write_meta(meta)
    return run


def test_visibility_that_an_older_version_made_is_calculated_again(client, data_dir, monkeypatch):
    from kashif.services import wizard as wz
    from kashif.web import common
    from tests.test_speed import ajax_assessment, text

    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    aid = ajax_assessment(client)
    s, fs = common.S(), common.tfstore()
    doc = wz.get(s, aid)
    file, first = doc['techniques'], doc['techgen_run']
    assert not wz.made_before(fs, file)
    assert client.get(f'/assess/{aid}/detection', follow_redirects=False).status_code == 200  # nothing to do
    client.post(f'/assess/{aid}/detection', data={'base': fs.head(file), 't-0-id': 'T1204.002', 't-0-d-0-score': '3'})
    run = wz.get(s, aid)['run']
    assert 'old-visibility' not in text(client.get(f'/assess/{aid}/results'))

    _older(s, first)
    _older(s, run)
    page = text(client.get(f'/assess/{aid}/results'))
    assert 'id="old-visibility"' in page and 'calculated by an older version' in page
    assert 'id="old-visibility"' in client.get(f'/techniques/{file}').text
    # opening steps 2 and 3 shows the old numbers and starts nothing; the button (or updating the results) works them out again, once.
    # Before that no score is saved on top of the old numbers. The score set by hand stays.
    for step in ('logs', 'detection'):
        r = client.get(f'/assess/{aid}/{step}', follow_redirects=False)
        assert r.status_code == 200 and 'id="old-visibility"' in r.text and f'/assess/{aid}/calculate' in r.text
    assert wz.get(s, aid)['techgen_run'] == first
    data = {'base': fs.head(file), 't-0-id': 'T1204.002', 't-0-d-0-score': '1'}
    r = client.post(f'/assess/{aid}/detection', data=data, follow_redirects=False)
    assert r.status_code == 422 and 'Press “Update” first' in text(r) and wz.get(s, aid)['run'] == run
    r = client.post(f'/assess/{aid}/calculate', follow_redirects=False)
    assert r.status_code == 303 and r.headers['location'] == f'/assess/{aid}/logs'
    page = text(client.get(f'/assess/{aid}/logs'))
    assert 'id="renewed"' in page and wz.get(s, aid)['techgen_run'] != first
    assert not wz.made_before(fs, file)
    page = client.get(f'/assess/{aid}/detection', follow_redirects=False)
    assert page.status_code == 200
    from kashif.services import techfiles as tf

    t = next(t for t in tf.load(fs.read(file))['techniques'] if t['technique_id'] == 'T1204.002')
    assert tf.current(t['detection'][0])['score'] == 3


def test_outputs_kept_from_an_older_version_are_not_used_again():
    """The checksum of a command is another one now, so <data>/cache/outputs is not read for it."""
    assert runs.REUSE_VERSION > 3
    assert runs.before_loader({}) and not runs.before_loader({'loader': 2})
