"""Technique files – generate (ds -y), import, editor (visibility override with reason, detection)."""

import html
import json
import os
import re
import subprocess
import sys

import pytest
from ruamel.yaml import YAML

from kashif.engine.attack import attack
from kashif.services import techfiles as tf
from kashif.services.coverage import latest
from kashif.web import common
from tests.conftest import CORE, DETTECT, SAMPLES
from tests.formparse import as_dict, form_fields, set_field
from tests.test_coverage import install

STIX = f'{CORE}/attack/stix-18.1'
NINE = [
    'T1566.001',
    'T1566.002',
    'T1204.001',
    'T1204.002',
    'T1059.001',
    'T1071.001',
    'T1105',
    'T1547.001',
    'T1567.002',
    'T1053.005',
]  # the sample threat's 10


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def t(r):
    return html.unescape(r.text)


def dettect(*args, cwd):
    os.makedirs(f'{cwd}/cache', exist_ok=True), os.makedirs(f'{cwd}/output', exist_ok=True)
    p = subprocess.run(
        [sys.executable, f'{DETTECT}/dettect.py', *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        env={**os.environ, 'PYTHONHASHSEED': '0'},
    )
    assert p.returncode == 0 and '[!]' not in p.stdout, p.stdout + p.stderr
    return p.stdout


def generate(client, data_dir, name='email-tech'):
    install(client, data_dir)
    r = client.post('/techniques/generate', data={'file': 'email-sample', 'name': name}, follow_redirects=False)
    assert r.status_code == 303
    return r.headers['location']


def import_groups(client):
    with open(os.path.join(SAMPLES, 'sample-groups-email.yaml'), 'rb') as f:
        r = client.post('/threats/import', files={'file': ('email-groups.yaml', f.read())}, follow_redirects=False)
    assert r.status_code == 303


def test_generate_equals_manual_ds_y(client, data_dir, sync_runs, tmp_path):
    loc = generate(client, data_dir)
    page = t(client.get(loc))
    assert 'Technique file email-tech created' in re.sub(r'<[^>]+>', '', page)
    assert 'python dettect.py ds -fd inputs/email-sample.yaml -y --local-stix-path' in page
    mine = (data_dir / 'techniques' / 'email-tech.yaml').read_text()
    # the manual command on the same input file
    w = str(tmp_path)
    open(f'{w}/ds.yaml', 'w').write(open(os.path.join(SAMPLES, 'sample-datasources-email.yaml')).read())
    dettect('ds', '-fd', 'ds.yaml', '-y', '--local-stix-path', STIX, cwd=w)
    manual = open(f'{w}/output/techniques-administration-harbor-pine-email-and-endpoint.yaml').read()
    mask = lambda s: re.sub(r'date: .*', 'date: <DATE>', s)
    assert mask(mine) == mask(manual)
    assert 'email-tech' in client.get('/techniques').text


def test_editor_scenario_rows_auto_and_override_with_reason(client, data_dir, sync_runs, tmp_path):
    generate(client, data_dir)
    import_groups(client)
    page = client.get('/techniques/email-tech?threat=email-groups').text
    f = form_fields(page, 'tech-form')
    ids = [v for k, v in f if re.match(r't-\d+-id$', k)]
    assert set(ids) == set(NINE)  # the scenario's techniques
    i = next(k.split('-')[1] for k, v in f if v == 'T1566.001' and k.endswith('-id'))
    assert dict(f)[f't-{i}-v-0-score'] == '3'  # DeTT&CT auto score
    # change without reason -> refused, nothing saved
    before = (data_dir / 'techniques' / 'email-tech.yaml').read_bytes()
    r = client.post('/techniques/email-tech', data=as_dict(set_field(f, f't-{i}-v-0-score', '2')))
    assert r.status_code == 422 and 'give a reason for changing visibility from 3 to 2 (automatic score 3)' in t(r)
    assert (data_dir / 'techniques' / 'email-tech.yaml').read_bytes() == before
    # with reason -> saved; auto and manual both visible
    f2 = set_field(set_field(f, f't-{i}-v-0-score', '2'), f't-{i}-v-0-reason', 'gateway data incomplete')
    r = client.post('/techniques/email-tech', data=as_dict(f2), follow_redirects=False)
    assert r.status_code == 303
    page = t(client.get(r.headers['location']))
    assert 'Saved as new version' in page and 'Reason now: gateway data incomplete' in page
    doc = YAML(typ='safe').load((data_dir / 'techniques' / 'email-tech.yaml').read_text())
    tech = next(x for x in doc['techniques'] if x['technique_id'] == 'T1566.001')
    log = tech['visibility'][0]['score_logbook']
    assert log[0]['score'] == 2 and log[0]['auto_generated'] is False and log[0]['comment'] == 'gateway data incomplete'
    assert log[1]['score'] == 3 and log[1]['auto_generated'] is True  # history kept
    row = tf.technique_rows(doc, attack(CORE), only=['T1566.001'])[0]
    # automatic: workstations 3, servers 2; DeTT&CT rounds the average of 2.5 to 2 (not the highest)
    assert [v['auto'] for v in row['visibility']] == [3, 2] and row['auto'] == 2 and row['vis'] == 2
    # DeTT&CT itself takes the override as the current score
    w = str(tmp_path)
    open(f'{w}/t.yaml', 'w').write((data_dir / 'techniques' / 'email-tech.yaml').read_text())
    dettect('v', '-ft', 't.yaml', '-l', '--local-stix-path', STIX, '-of', 'v', cwd=w)
    layer = json.load(open(f'{w}/output/v.json'))
    assert next(x['score'] for x in layer['techniques'] if x['techniqueID'] == 'T1566.001') == 2


def test_editor_detection_equals_fill_detection_script(client, data_dir, sync_runs, tmp_path):
    """Scores entered in the editor give the same detection objects as scripts/fill_detection.py (manual step)."""
    generate(client, data_dir)
    import_groups(client)
    # manual: fill_detection.py on the same generated file
    src = str(data_dir / 'techniques' / 'email-tech.yaml')
    dst = str(tmp_path / 'det.yaml')
    p = subprocess.run(
        [sys.executable, os.path.join(os.path.dirname(__file__), 'oracles', 'fill_detection.py'), src, dst],
        capture_output=True,
        text=True,
    )
    assert p.returncode == 0, p.stdout + p.stderr
    manual = YAML(typ='safe').load(open(dst))
    want = {x['technique_id']: x['detection'][0] for x in manual['techniques'] if x['technique_id'] in NINE}
    # Kashif editor: type the same values
    f = form_fields(client.get('/techniques/email-tech?threat=email-groups').text, 'tech-form')
    for k, v in list(f):
        m = re.match(r't-(\d+)-id$', k)
        if m and v in want:
            i, d = m.group(1), want[v]
            f = set_field(f, f't-{i}-d-0-score', str(d['score_logbook'][0]['score']))
            f = set_field(f, f't-{i}-d-0-note', d['score_logbook'][0]['comment'])
            f = set_field(f, f't-{i}-d-0-location', '\n'.join(d['location']))
            f = set_field(f, f't-{i}-d-0-comment', d['comment'])
    r = client.post('/techniques/email-tech', data=as_dict(f), follow_redirects=False)
    assert r.status_code == 303, t(r)[-2000:]
    mine = YAML(typ='safe').load((data_dir / 'techniques' / 'email-tech.yaml').read_text())
    got = {x['technique_id']: x['detection'][0] for x in mine['techniques'] if x['technique_id'] in NINE}
    for tid, d in want.items():
        g = got[tid]
        assert (
            g['applicable_to'] == d['applicable_to'] and g['location'] == d['location'] and g['comment'] == d['comment']
        )
        lg, ld = latest(g['score_logbook']), latest(d['score_logbook'])
        assert (lg['score'], lg['comment']) == (ld['score'], ld['comment']), tid
    # the DeTT&CT detection layer gives the same scores for both files
    for name, path in (('mine', str(data_dir / 'techniques' / 'email-tech.yaml')), ('manual', dst)):
        w = str(tmp_path / name)
        os.makedirs(w)
        open(f'{w}/t.yaml', 'w').write(open(path).read())
        dettect('d', '-ft', 't.yaml', '-l', '--local-stix-path', STIX, '-of', 'd', cwd=w)
    a = {x['techniqueID']: x.get('score') for x in json.load(open(tmp_path / 'mine/output/d.json'))['techniques']}
    b = {x['techniqueID']: x.get('score') for x in json.load(open(tmp_path / 'manual/output/d.json'))['techniques']}
    assert a == b


def test_technique_not_in_file_is_added_when_scored(client, data_dir, sync_runs):
    generate(client, data_dir)
    # a technique the sample log sources give no visibility on, so `ds -y` left it out of the file
    have = {
        x['technique_id']
        for x in YAML(typ='safe').load((data_dir / 'techniques' / 'email-tech.yaml').read_text())['techniques']
    }
    att = attack(CORE)
    tid = next(
        t for t in sorted(att.techniques) if t not in have and 'PRE' not in att.techniques[t].get('platforms', [])
    )
    r = client.post(
        '/threats/save',
        data={'name': 'defacement', 'group_name': 'X', 'technique': [tid], 'editing': '0'},
        follow_redirects=False,
    )
    assert r.status_code == 303
    page = client.get('/techniques/email-tech?threat=defacement').text
    assert 'not in the file yet' in page
    f = set_field(form_fields(page, 'tech-form'), 't-0-d-0-score', '1')
    r = client.post('/techniques/email-tech', data=as_dict(f), follow_redirects=False)
    assert r.status_code == 303, t(r)[-1500:]
    doc = YAML(typ='safe').load((data_dir / 'techniques' / 'email-tech.yaml').read_text())
    x = next(x for x in doc['techniques'] if x['technique_id'] == tid)
    assert (
        x['technique_name'] == att.techniques[tid]['name'] and latest(x['detection'][0]['score_logbook'])['score'] == 1
    )


def test_no_edit_save_changes_nothing_and_stale_refused(client, data_dir, sync_runs):
    generate(client, data_dir)
    import_groups(client)
    before = (data_dir / 'techniques' / 'email-tech.yaml').read_bytes()
    page = client.get('/techniques/email-tech?threat=email-groups').text
    f = form_fields(page, 'tech-form')
    r = client.post('/techniques/email-tech', data=as_dict(f), follow_redirects=False)
    assert (
        'saved=same' in r.headers['location'] and (data_dir / 'techniques' / 'email-tech.yaml').read_bytes() == before
    )
    i = next(k.split('-')[1] for k, v in f if k.endswith('-id'))
    assert (
        client.post(
            '/techniques/email-tech', data=as_dict(set_field(f, f't-{i}-d-0-score', '2')), follow_redirects=False
        ).status_code
        == 303
    )
    r = client.post('/techniques/email-tech', data=as_dict(set_field(f, f't-{i}-d-0-score', '3')))
    assert r.status_code == 409 and 'changed since you opened' in t(r)


def test_bad_values_and_dropdown_meanings(client, data_dir, sync_runs):
    generate(client, data_dir)
    import_groups(client)
    page = t(client.get('/techniques/email-tech?threat=email-groups'))
    assert '-1 - None: No detection.' in page
    assert '0 - Forensics / context: No detection, but the technique is being logged' in page
    assert '4 - Excellent: All data sources and required data quality' in page
    f = form_fields(client.get('/techniques/email-tech?threat=email-groups').text, 'tech-form')
    r = client.post('/techniques/email-tech', data=as_dict(set_field(f, 't-0-d-0-score', '9')))
    assert r.status_code == 422 and 'detection must be -1 to 5' in t(r)


def test_import_technique_file(client, data_dir):
    client.get('/datasources')
    body = open(os.path.join(SAMPLES, 'sample-techniques-entry.yaml'), 'rb').read()
    r = client.post('/techniques/import', files={'file': ('entry.yaml', body)}, follow_redirects=False)
    assert r.status_code == 303 and (data_dir / 'techniques' / 'entry.yaml').read_bytes() == body
    r = client.post(
        '/techniques/import',
        files={'file': ('g.yaml', open(os.path.join(SAMPLES, 'sample-groups-email.yaml'), 'rb').read())},
    )
    assert r.status_code == 422 and 'This is not a technique file' in t(r)
