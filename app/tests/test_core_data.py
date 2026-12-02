"""Environment and reference (CORE) data with its manifest."""

import json
import os
import subprocess
import sys

import pytest

from kashif.engine import dettect
from kashif.engine.core import load_manifest, verify_core
from tests.conftest import CORE, DETTECT, SAMPLES


def test_manifest_all_files_verified():
    assert verify_core(CORE) == []


def test_sigma_tree_verified_file_by_file():
    assert verify_core(CORE, deep_sigma=True) == []


def test_manifest_pins_official_versions():
    m = load_manifest(CORE)
    src = {s['id']: s for s in m['sources']}
    assert src['attack-stix']['version'] == '16.1'
    assert src['attack-stix']['ref'] == 'v16.1'
    assert src['dettect']['version'] == '2.0.0'
    assert src['dettect']['commit'] == '07b3d3b1388cb46ea6f32f08383141b93df4eba5'
    assert src['sigma']['commit'].startswith('698f091')
    assert src['sigma']['rule_files'] > 3000
    for s in m['sources']:
        assert s['repo'].startswith('https://github.com/')
        assert len(s['commit']) == 40 and s['licence']


def test_attack_bundle_is_16_1():
    with open(os.path.join(CORE, 'attack/stix-16.1/enterprise-attack/enterprise-attack.json')) as f:
        objs = json.load(f)['objects']
    coll = [o for o in objs if o['type'] == 'x-mitre-collection']
    assert coll[0]['x_mitre_version'] == '16.1'


def test_core_is_read_only():
    with pytest.raises(OSError), open(os.path.join(CORE, 'manifest.yaml'), 'a') as f:
        f.write('x')
    with pytest.raises(OSError):
        open(os.path.join(CORE, 'new-file'), 'w')


def test_catalogue_is_106_attack_plus_4_dettect(cat):
    kinds = [e['kind'] for e in cat.entries.values()]
    assert kinds.count('ATT&CK data component') == 106
    assert sorted(n for n, e in cat.entries.items() if e['kind'] == 'DeTT&CT data source') == [
        'DHCP [DeTT&CT data source]',
        'Email [DeTT&CT data source]',
        'Internal DNS [DeTT&CT data source]',
        'Web [DeTT&CT data source]',
    ]
    assert cat.platforms == [
        'Containers',
        'IaaS',
        'Identity Provider',
        'Linux',
        'Network',
        'Office Suite',
        'PRE',
        'SaaS',
        'Windows',
        'macOS',
    ]


def test_dettect_names_equal_stix_16_1_data_components(cat):
    # every ATT&CK name has its parent data source from STIX 16.1 => same set of names
    missing = [n for n, e in cat.entries.items() if e['kind'] == 'ATT&CK data component' and not e['parent']]
    assert missing == []


def test_dettect_cli_runs():
    p = dettect.run(DETTECT, ['-h'])
    assert p.returncode == 0 and 'DeTT&CT' in p.stdout
    assert 'dettect.py 2.0.0' in dettect.version(DETTECT)


def test_dettect_offline_with_pinned_stix(tmp_path):
    """DeTT&CT reads ATT&CK 16.1 from CORE (--local-stix-path) and builds a layer from the sample."""
    sample = os.path.join(SAMPLES, 'sample-datasources-email.yaml')
    work = tmp_path / 'w'
    (work / 'cache').mkdir(parents=True)
    (work / 'output').mkdir()
    p = subprocess.run(
        [
            sys.executable,
            os.path.join(DETTECT, 'dettect.py'),
            'ds',
            '-fd',
            sample,
            '-l',
            '--local-stix-path',
            os.path.join(CORE, 'attack/stix-16.1'),
            '-of',
            'ds-layer',
        ],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert p.returncode == 0, p.stdout + p.stderr
    layer = json.load(open(work / 'output' / 'ds-layer.json'))
    ids = {t['techniqueID'] for t in layer['techniques']}
    assert {'T1566.001', 'T1566.002', 'T1204.001'} <= ids


def test_healthz(client):
    r = client.get('/healthz')
    assert r.status_code == 200 and r.text == 'ok'


def test_home_shows_core_status(client):
    r = client.get('/settings')  # the reference-data check lives in Settings
    assert r.status_code == 200
    assert 'match their recorded checksums' in r.text and '698f091' in r.text
