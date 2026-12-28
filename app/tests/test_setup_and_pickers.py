"""Environment/setup checklist (C), log-source picker (D), drafts (E), home (F), editor (G),
coverage scope (H), rules applies_to (I), report wording (J)."""

import html
import os
import re

from kashif import main
from kashif.engine.attack import attack
from kashif.services import datasources as dsf
from kashif.services import myrules as mr
from kashif.services import overview, suggest
from kashif.services import report as rpt
from kashif.services import wizard as wz
from kashif.web import common
from tests.conftest import CORE, FIXTURES

T2 = os.path.join(FIXTURES, 'logsources', 'testing2.yaml')


def text(r):
    return html.unescape(r.text)


def empty_set(client, name='zero'):
    """A log-source set with no quality scores (like email-coverage-example / testing1)."""
    doc = dsf.build(name, ['Process Creation'], [{'name': 'ws', 'platforms': []}])
    client.post('/datasources/upload', files={'file': (f'{name}.yaml', dsf.dump(doc).encode())})


def test_c_setup_checklist_then_status_bar(client, data_dir):
    t = text(client.get('/'))
    assert 'id="setup"' in t and 'Add your log sources' in t and 'required' in t and 'optional' in t
    assert 'main-goals dimmed' in t and 'Needs log sources first' in t
    empty_set(client)
    t = text(client.get('/'))
    assert 'id="setup"' in t and 'zero' in t and 'Fill in zero' in t  # a set without scores is not "set up"
    client.post('/datasources/upload', files={'file': ('t2.yaml', open(T2, 'rb').read())})
    t = text(client.get('/'))
    assert (
        'id="setup"' not in t
        and 'id="env-bar"' in t
        and re.search(r'1</span> log-source set ready', t)
        and re.search(r'1</span> not scored yet', t)
    )
    assert 'dimmed' not in t


def test_d_picker_warns_on_all_zero_sets_and_refuses_them(client, data_dir):
    empty_set(client)
    client.post('/datasources/upload', files={'file': ('t2.yaml', open(T2, 'rb').read())})
    t = text(client.get('/coverage'))
    assert 'class="pick empty-set" data-name="zero"' in t and 'no quality scores yet' in t
    assert 'href="/datasources/zero?then=/coverage"' in t
    assert re.search(r'value="t2"[^>]*\n?\s*checked', client.get('/coverage').text)  # only complete set: preselected
    assert 'Ready' in t and '+ New log sources' in t
    r = client.post('/coverage', data={'file': 'zero'})
    assert r.status_code == 422 and 'has no quality scores yet' in text(r)
    aid = wz.create(common.S(), 'X', {'kind': 'scenario', 'scenario': 'x'})
    r = client.post(f'/assess/{aid}/logs', data={'file': 'zero'})
    assert r.status_code == 422 and 'Fill it in' in text(r)
    # "Fill it in" returns to the same step
    p = client.get(f'/datasources/zero?then=/assess/{aid}/logs%3Fchange%3D1')
    assert f'href="/assess/{aid}/logs?change=1"' in p.text


def test_d_empty_state(client):
    assert 'No log sources yet' in text(client.get('/coverage'))


def test_e_draft_running_done_and_discard(client, data_dir):
    client.post('/datasources/upload', files={'file': ('t2.yaml', open(T2, 'rb').read())})
    r = client.post('/assess/new/attack', data={'actor': ['G0130']}, follow_redirects=False)
    aid = r.headers['location'].split('/')[2]
    t = text(client.get('/'))
    assert 'Ajax Security Team' in t and 'st-draft' in t and 'Discard draft' in t
    r = client.post(f'/assess/{aid}/discard', follow_redirects=False)
    assert r.status_code == 303 and wz.get(common.S(), aid) is None
    assert 'Draft discarded' in text(client.get(r.headers['location']))
    assert os.path.exists(data_dir / 'threats' / 'attack-g0130.yaml')  # the threat stays saved


def test_e_cannot_discard_a_done_assessment(client, data_dir, monkeypatch):
    monkeypatch.setattr(overview, 'assessment_state', lambda s, d: 'done')
    aid = wz.create(common.S(), 'X', {'kind': 'scenario', 'scenario': 'x'})
    assert client.post(f'/assess/{aid}/discard').status_code == 409


def test_f_home_hierarchy_no_unexplained_highlight(client):
    t = client.get('/').text
    assert 'choice primary' not in t
    assert t.index('id="goal-assess"') < t.index('id="goal-logs"') < t.index('id="goal-reports"')
    assert 'class="tool"' in t


def test_g_editor_compact_rows_same_fields(client, data_dir):
    client.post('/datasources/upload', files={'file': ('t2.yaml', open(T2, 'rb').read())})
    t = client.get('/datasources/t2').text
    assert 'table class="entries compact"' in t and 'data-more' in t and 'data-qbadge' in t
    for f in (
        'dq_device_completeness',
        'date_registered',
        'date_connected',
        'analytics',
        'comment',
        'remove',
        'products',
    ):
        assert re.search(rf'name="e-0-{f}', t), f
    assert '<thead><tr><th>Data source</th>' not in t  # no 14-column header any more


def test_g_products_ordered_by_log_source():
    g = suggest.products_for('Process Creation')
    assert g[0][0] == 'Suggested for Process Creation' and g[0][1][0] == 'Sysmon' and 'Windows Security Log' in g[0][1]
    assert 'Linux auditd' in g[0][1]
    g = suggest.products_for('Email [DeTT&CT data source]')
    assert g[0] == (
        'Suggested for Email',
        ['Proofpoint', 'Exchange Message Tracking', 'Microsoft Defender for Office 365', 'Mimecast'],
    )
    g = suggest.products_for('Active Directory Credential Request')
    assert g[0][1][:2] == ['Active Directory (DC Security Log)', 'Windows Security Log']
    assert [name for name, _ in g[1:]] == ['Other products']
    every = {p for _, items in suggest.curated_products() for p in items}
    assert {p for _, items in g for p in items} == every  # nothing lost, nothing twice
    assert sum(len(i) for _, i in g) == len(every)


def test_h_coverage_scope_explained():
    src = open(os.path.join(os.path.dirname(main.__file__), 'templates', 'cov_result.html')).read()
    assert 'id="cov-scope"' in src and 'that apply to' in src


def test_i_rules_applies_to_does_not_raise_all_systems():
    att = attack(CORE)
    ws, _ = mr.check({'name': 'WS only', 'techniques': 'T1204.002', 'score': '3', 'applies_to': 'workstations'}, att)
    al, _ = mr.check({'name': 'All', 'techniques': 'T1204.002', 'score': '1'}, att)
    assert ws['applies_to'] == ['workstations'] and al['applies_to'] == ['all']
    p = mr.prefill([ws, al], ['T1204.002'])  # detection entry for all systems
    assert (
        p['T1204.002']['score'] == 1
        and p['T1204.002']['rules'] == ['All']
        and 'WS only (only workstations)' in p['T1204.002']['other']
    )
    p = mr.prefill([ws, al], ['T1204.002'], {'T1204.002': ['workstations']})
    assert p['T1204.002']['score'] == 3
    # CSV without the column still works; with it, it is read
    rows, err = mr.parse_upload('a.csv', b'name,techniques,score\nA,T1204,1\n')
    assert not err and mr.check(rows[0], att)[0]['applies_to'] == ['all']
    rows, err = mr.parse_upload('a.csv', b'name,techniques,score,applies to\nA,T1204,1,servers workstations\n')
    assert mr.check(rows[0], att)[0]['applies_to'] == ['servers', 'workstations']


def test_j_report_sentences_say_log_sources():
    import inspect

    src = inspect.getsource(rpt.generated) if hasattr(rpt, 'generated') else open(rpt.__file__).read()
    assert 'data sources that' not in src and 'from the data sources' not in src
    assert 'log sources' in open(rpt.__file__).read()
