"""Runs page, compare two runs, commands on every result page, read-only viewer for stored files."""

import html
import json
import os
import re

import pytest

from kashif.engine import runs as runsmod
from kashif.web import common
from tests.formparse import as_dict, form_fields, set_field
from tests.shown import shown, table
from tests.test_coverage import install


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def t(r):
    return html.unescape(r.text)


def cov(client, system='workstations'):
    r = client.post('/coverage', data={'file': 'email-sample', 'system': system}, follow_redirects=False)
    return r.headers['location'].rsplit('/', 1)[1]


def test_compare_two_coverage_runs_after_input_change(client, data_dir, sync_runs):
    install(client, data_dir)
    a = cov(client)
    # switch off "Email" (all quality scores 0) -> fewer techniques visible
    page = client.get('/datasources/email-sample').text
    f = form_fields(page, 'entries-form')
    k = next(x.split('-')[1] for x, v in f if x.endswith('-ds') and v == 'Email [DeTT&CT data source]')
    f = [(x, v) for x, v in f if x != f'e-{k}-enabled']
    for d in ('device_completeness', 'data_field_completeness', 'timeliness', 'consistency', 'retention'):
        f = set_field(f, f'e-{k}-dq_{d}', '0')
    assert client.post('/datasources/email-sample/entries', data=as_dict(f), follow_redirects=False).status_code == 303
    b = cov(client)
    runs = t(client.get('/runs'))
    assert a in runs and b in runs and 'datasources/email-sample.yaml' in runs
    assert a in t(client.get('/runs?kind=coverage')) and a not in t(client.get('/runs?kind=assessment'))
    c = t(client.get(f'/runs/compare?a={a}&b={b}'))
    before, after = table(c, 'visibility_a'), table(c, 'visibility_b')
    assert before and list(before) == list(after)
    assert all(int(before[x]) > int(after[x]) for x in before)  # visibility went down
    ca = json.load(open(data_dir / 'runs' / a / 'output' / 'coverage.json'))['scores']
    cb = json.load(open(data_dir / 'runs' / b / 'output' / 'coverage.json'))['scores']
    assert len([1 for k2 in ca if ca[k2] != cb.get(k2)]) == len(before)
    assert {k2: (str(ca[k2]), str(cb[k2])) for k2 in before} == {k2: (before[k2], after[k2]) for k2 in before}
    # and in words: the machine group, and that the two inputs differ
    assert 'Kind: coverage' in c or (
        'Kind: <b>coverage</b>' in c and '<td>system</td><td>workstations</td><td>workstations</td>' in c
    )
    inputs = re.search(r'<table id="cmp-inputs">(.*?)</table>', c, re.S).group(1)
    assert '<td>no</td>' in inputs  # different input content


def test_compare_errors(client, data_dir, sync_runs):
    install(client, data_dir)
    a = cov(client)
    r = client.post('/techniques/generate', data={'file': 'email-sample', 'name': 'tt'}, follow_redirects=False)
    g = r.headers['location'].rsplit('/', 1)[1]
    assert 'different kinds' in t(client.get(f'/runs/compare?a={a}&b={g}'))
    assert 'Tick exactly two' in t(client.get(f'/runs/compare?a={a}&b={a}'))
    assert client.get(f'/runs/compare?a={a}&b=20260101-000000-coverage-x').status_code == 404


def test_compare_assessment_rows(client, data_dir):
    """compare() on two assessment run folders: totals and per-technique changes."""
    client.get('/datasources')
    runs = []
    for det in (0, 2):
        r = runsmod.Run.create(common.S(), 'assessment', 'x', {})
        res = {
            'totals': {
                'techniques': 1,
                'groups': 1,
                'visibility_pct': 50,
                'detection_pct': det * 20,
                'no_visibility': 0,
                'no_detection': 1 if det == 0 else 0,
                'visible_not_detected': 1 if det == 0 else 0,
                'overrides': 0,
            },
            'techniques': [
                {'id': 'T1566.001', 'name': 'Spearphishing Attachment', 'groups': 2, 'visibility': 2, 'detection': det}
            ],
        }
        json.dump(res, open(os.path.join(r.dir, 'output', 'assessment.json'), 'w'))
        r.finish('done', res['totals'])
        runs.append(r.id)
    c = t(client.get(f'/runs/compare?a={runs[0]}&b={runs[1]}'))
    assert [shown(c, f'detection_{x}', 'T1566.001') for x in 'ab'] == ['0', '2']
    assert [shown(c, f'total_{x}', 'detection pct') for x in ('a', 'b', 'change')] == ['0', '40', '+40']


def test_every_result_page_shows_commands(client, data_dir, sync_runs):
    install(client, data_dir)
    r = client.post('/techniques/generate', data={'file': 'email-sample', 'name': 'tt'}, follow_redirects=False)
    p = t(client.get(r.headers['location']))
    assert '<details class="tech" id="commands">' in p and '$ python dettect.py ds -fd inputs/email-sample.yaml -y' in p
    assert '<details class="tech" id="files">' in p


def test_stored_file_viewer_all_folders_and_versions(client, data_dir, sync_runs):
    install(client, data_dir)
    client.post('/threats/save', data={'name': 'sc', 'group_name': 'S', 'technique': ['T1566.001'], 'editing': '0'})
    client.post('/techniques/generate', data={'file': 'email-sample', 'name': 'tt'})
    for folder, name in (('datasources', 'email-sample'), ('threats', 'sc'), ('techniques', 'tt')):
        v = client.get(f'/files/{folder}/{name}')
        assert v.status_code == 200 and 'id="file-code"' in v.text and '<form' not in v.text.split('id="file-code"')[1]
        assert f'/{folder}/{name}/download' in v.text
    page = client.get('/datasources/email-sample').text
    rev = re.search(r'/files/datasources/email-sample\?rev=([0-9a-f]+)', page).group(1)
    assert client.get(f'/files/datasources/email-sample?rev={rev}').status_code == 200
    assert client.get('/files/datasources/email-sample?rev=zzz').status_code == 404
    assert client.get('/files/core/manifest').status_code == 404
    assert client.get('/files/datasources/..%2Fcore').status_code == 404
    for url in ('/threats/sc', '/techniques/tt'):
        assert '/files/' in client.get(url).text
