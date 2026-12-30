"""Threat scenarios – ATT&CK 18.1 groups/campaigns, import, builder (DeTT&CT group-administration files)."""

import html
import json
import os
import re
import subprocess
import sys
import tempfile

from kashif.engine.attack import attack
from kashif.services import threats as thr
from tests.conftest import CORE, DETTECT, SAMPLES

GROUPS_SAMPLE = os.path.join(SAMPLES, 'sample-groups-email.yaml')


def text(r):
    return html.unescape(r.text)


def dettect_group_layer(path):
    """Run `dettect.py g -g <file>` (the manual command) and return the technique IDs with a score."""
    with tempfile.TemporaryDirectory() as w:
        os.makedirs(f'{w}/cache'), os.makedirs(f'{w}/output')
        p = subprocess.run(
            [
                sys.executable,
                f'{DETTECT}/dettect.py',
                'g',
                '-g',
                path,
                '--local-stix-path',
                f'{CORE}/attack/stix-18.1',
                '-of',
                'g',
            ],
            cwd=w,
            capture_output=True,
            text=True,
            env={**os.environ, 'PYTHONHASHSEED': '0'},
        )
        assert p.returncode == 0, p.stdout + p.stderr
        layer = json.load(open(f'{w}/output/g.json'))
    return {t['techniqueID']: t['score'] for t in layer['techniques'] if t.get('score')}


def test_attack_catalogue_16_1():
    att = attack(CORE)
    assert att.version == '18.1'
    assert [t['name'] for t in att.tactics][:3] == ['Reconnaissance', 'Resource Development', 'Initial Access']
    oil = att.groups['G0049']
    assert oil['name'] == 'OilRig' and 'APT34' in oil['aliases'] and 'T1566.001' in oil['techniques']
    assert att.search('apt34')[0]['id'] == 'G0049'
    assert att.search('G0092')[0]['name'] == 'TA505'
    assert att.campaigns and all(c['id'].startswith('C') for c in att.campaigns.values())
    assert 'T1086' not in att.techniques  # revoked in 18.1 (PowerShell moved to T1059.001)


def test_threat_page_lists_attack_groups_searchable(client):
    t = text(client.get('/threats/new?from=attack'))
    assert 'data-q="g0049 oilrig' in t and 'id="actor-q"' in t
    assert 'No threats' in text(client.get('/threats')) and 'Custom threat' in text(client.get('/threats/new'))


def test_import_sample_group_file(client, data_dir):
    with open(GROUPS_SAMPLE, 'rb') as f:
        r = client.post(
            '/threats/import',
            files={'file': ('sample-groups-email.yaml', f.read())},
            data={'name': ''},
            follow_redirects=False,
        )
    assert r.status_code == 303 and r.headers['location'] == '/threats/sample-groups-email?saved=new'
    assert (data_dir / 'threats' / 'sample-groups-email.yaml').read_bytes() == open(GROUPS_SAMPLE, 'rb').read()
    v = text(client.get('/threats/sample-groups-email'))
    assert 'FIN7 (MITRE G0046) - email slice' in v and 'Spearphishing Attachment' in v
    assert 'sample-groups-email' in client.get('/threats').text


def test_import_errors_in_plain_words(client, data_dir):
    cases = [
        (b'version: 1.2\nfile_type: technique-administration\ntechniques: []\n', 'This is not a group file'),
        (
            b'version: 1\nfile_type: group-administration\ngroups:\n- group_name: X\n  technique_id: [T9999]\n',
            'T9999 does not exist in ATT&CK 18.1',
        ),
        (
            b'version: 1\nfile_type: group-administration\ngroups:\n- group_name: X\n  technique_id: [T1086]\n',
            'T1086 was replaced by T1059.001 (PowerShell).',
        ),
        (
            b'version: 1\nfile_type: group-administration\ngroups:\n- group_name: X\n  technique_id: [phishing]\n',
            "'phishing' is not a technique ID",
        ),
        (b'groups: [\n', 'not valid YAML'),
    ]
    for body, msg in cases:
        r = client.post('/threats/import', files={'file': ('x.yaml', body)}, data={'name': 'bad'})
        assert r.status_code == 422 and msg in text(r), msg
    assert not (data_dir / 'threats' / 'bad.yaml').exists()


def test_builder_saves_group_file_that_dettect_reads(client, data_dir):
    picked = ['T1566.001', 'T1566.002', 'T1204.001', 'T1071.001']
    r = client.post(
        '/threats/save',
        data={'name': 'phish', 'group_name': 'Email phishing', 'campaign': 'test', 'technique': picked, 'editing': '0'},
        follow_redirects=False,
    )
    assert r.status_code == 303
    p = data_dir / 'threats' / 'phish.yaml'
    doc = thr.load(p.read_text())
    assert doc['file_type'] == 'group-administration' and doc['version'] == 1
    assert doc['groups'][0]['technique_id'] == picked and doc['groups'][0]['enabled'] is True
    assert set(dettect_group_layer(str(p))) == set(picked)  # DeTT&CT's own group layer
    # edit -> new version
    page = client.get('/threats/phish?edit=1').text
    base = re.search(r'name="base" value="([0-9a-f]+)"', page).group(1)
    r = client.post(
        '/threats/save',
        data={
            'name': 'phish',
            'group_name': 'Email phishing',
            'campaign': 'test',
            'technique': picked + ['T1204.002'],
            'editing': '1',
            'base': base,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    v = client.get('/threats/phish').text
    assert len(re.findall(r'download\?rev=', v)) == 2
    # stale edit refused
    r = client.post(
        '/threats/save', data={'name': 'phish', 'group_name': 'x', 'technique': picked, 'editing': '1', 'base': base}
    )
    assert r.status_code == 422 and 'was changed in another window' in text(r)
    # duplicate name refused for a new scenario
    r = client.post('/threats/save', data={'name': 'phish', 'group_name': 'x', 'technique': picked, 'editing': '0'})
    assert r.status_code == 422 and 'The name “phish” is taken' in text(r)


def test_builder_validation(client):
    r = client.post('/threats/save', data={'name': 'x1', 'group_name': '', 'editing': '0'})
    t = text(r)
    assert r.status_code == 422 and 'No technique chosen' in t and 'Name is missing' in t


def test_builder_seeded_from_attack_groups(client):
    att = attack(CORE)
    t = client.get('/threats/new?groups=G0049,G0092').text
    checked = set(re.findall(r'name="technique" value="([^"]+)" checked', t))
    assert checked == set(att.groups['G0049']['techniques']) | set(att.groups['G0092']['techniques'])
    assert 'value="OilRig + TA505"' in t
