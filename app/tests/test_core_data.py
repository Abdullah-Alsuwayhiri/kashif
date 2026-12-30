"""Environment and reference (CORE) data with its manifest."""

import json
import os
import subprocess
import sys

from kashif.engine import dettect
from kashif.engine.core import load_manifest, verify_core
from tests.conftest import CORE, DETTECT, SAMPLES


def test_manifest_all_files_verified():
    assert verify_core(CORE) == []


def test_rule_folders_verified_file_by_file():
    assert verify_core(CORE, deep=True) == []


def test_manifest_pins_official_versions():
    m = load_manifest(CORE)
    src = {s['id']: s for s in m['sources']}
    assert src['attack-stix']['version'] == '18.1'
    assert src['attack-stix']['ref'] == 'v18.1'
    assert src['dettect']['version'] == '2.2.0'
    assert src['dettect']['commit'] == 'ada07a5f04d3a52f7dddf89867a15da73aed98a3'
    assert src['sigma']['commit'].startswith('0e3b749')
    assert src['sigma']['rule_files'] > 3000
    assert src['splunk']['commit'] == '8c50bcae820ab961c017fd9c65e0d037d0e050ab' and src['splunk']['ref'] == 'v5.26.0'
    assert src['splunk']['licence'] == 'Apache-2.0' and src['splunk']['rule_files'] >= 2000
    assert (
        src['ways']['commit'] == '9110b92961af6686955b666db4a8b720150ab4e4' and src['ways']['licence'] == 'Apache-2.0'
    )
    for s in m['sources']:
        assert s['repo'].startswith('https://github.com/')
        assert len(s['commit']) == 40 and s['licence']


def test_splunk_licence_text_is_in_the_notices():
    # never skipped: without the notices Kashif may not be passed on (the test image has the file too)
    notice = os.path.join(os.path.dirname(__file__), '..', '..', 'NOTICE')
    text = open(notice, encoding='utf-8').read()
    assert open(os.path.join(CORE, 'splunk', 'LICENSE'), encoding='utf-8').read() in text
    assert (
        'Copyright 2022 Splunk Inc.' in text
        and 'Copyright 2022 Splunk Inc.' in open(os.path.join(CORE, 'splunk', 'README.md'), encoding='utf-8').read()
    )


def test_ways_are_unmodified_and_in_the_notices():
    # never skipped: without the notices Kashif may not be passed on (the test image has the file too)
    notice = os.path.join(os.path.dirname(__file__), '..', '..', 'NOTICE')
    text = open(notice, encoding='utf-8').read()
    assert open(os.path.join(CORE, 'ways', 'LICENSE'), encoding='utf-8').read() in text
    assert '© 2023, 2024, 2025 MITRE' in text and '9110b92' in text


def test_attack_bundle_is_the_pinned_version():
    with open(os.path.join(CORE, 'attack/stix-18.1/enterprise-attack/enterprise-attack.json')) as f:
        objs = json.load(f)['objects']
    coll = [o for o in objs if o['type'] == 'x-mitre-collection']
    assert coll[0]['x_mitre_version'] == '18.1'


def test_core_is_read_only():
    """Looked at, not tried: as root a try would succeed and damage the reference data."""
    for path in (CORE, os.path.join(CORE, 'manifest.yaml'), os.path.join(CORE, 'dettect')):
        st = os.stat(path)
        mine = st.st_uid == os.getuid() != 0  # in the image the files belong to root, and Kashif does not run as root
        assert not st.st_mode & (0o222 if mine else 0o022), path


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
        'ESXi',
        'IaaS',
        'Identity Provider',
        'Linux',
        'Network Devices',
        'Office Suite',
        'PRE',
        'SaaS',
        'Windows',
        'macOS',
    ]


def test_dettect_names_equal_stix_data_components(cat):
    # every ATT&CK name is a data component of STIX 18.1 (it has the component's description); ATT&CK 18 no
    # longer links components to data sources, so the group comes from the name and a few have none
    comps = {n: e for n, e in cat.entries.items() if e['kind'] == 'ATT&CK data component'}
    assert all(e['description'] for e in comps.values())
    assert (
        comps['Process Creation']['parent'] == 'Process'
        and comps['Windows Registry Key Creation']['parent'] == 'Windows Registry'
    )
    assert sorted(n for n, e in comps.items() if not e['parent']) == [
        'Active DNS',
        'Domain Registration',
        'Host Status',
        'Malware Content',
        'Malware Metadata',
        'Network Connection Creation',
        'OS API Execution',
        'Passive DNS',
        'Response Content',
        'Response Metadata',
        'Social Media',
    ]


def test_dettect_cli_runs():
    p = dettect.run(DETTECT, ['-h'])
    assert p.returncode == 0 and 'DeTT&CT' in p.stdout
    assert 'dettect.py 2.2.0' in dettect.version(DETTECT)


def test_dettect_offline_with_pinned_stix(tmp_path):
    """DeTT&CT reads ATT&CK 18.1 from CORE (--local-stix-path) and builds a layer from the sample."""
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
            os.path.join(CORE, 'attack/stix-18.1'),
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
    assert 'Checksums of the reference files: correct' in r.text and '0e3b749' in r.text
