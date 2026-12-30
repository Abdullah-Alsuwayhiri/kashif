"""Guided threat assessment, end to end through the real form fields.

Regression: email sample (log sources + threat) + the sample rules list (made from scripts/fill_detection.py)
through the wizard gives the same layers as the manual DeTT&CT chain (golden files of
tests/golden/make_assessment_golden.sh). Detection layers are compared by score per technique: the manual chain's
logbook dates/comments are those of fill_detection.py (2026-11-19), the wizard's are today's.
"""

import html
import json
import os
import re

import pytest
from ruamel.yaml import YAML

from kashif.engine import runs as runsmod
from kashif.engine.attack import attack
from kashif.services import assessment as asm
from kashif.services import wizard as wz
from kashif.services.coverage import latest
from kashif.web import common
from tests.conftest import CORE, FIXTURES, SAMPLES
from tests.formparse import as_dict, form_fields, set_field
from tests.shown import shown, table

GOLD = os.path.join(FIXTURES, 'golden', 'assessment')


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def text(r):
    return html.unescape(r.text)


def go(client, r):
    assert r.status_code == 303, text(r)[-1500:]
    return client.get(r.headers['location'], follow_redirects=False)


def scores(layer):
    return sorted((t['techniqueID'], t.get('score')) for t in layer['techniques'])


def upload_sample_rules(client):
    r = client.post(
        '/rules/upload',
        files={'file': ('rules.csv', open(os.path.join(SAMPLES, 'sample-rules-email.csv'), 'rb').read())},
    )
    token = re.search(r'action="/rules/upload/([0-9a-f]{16})\?set=my-rules"', r.text).group(1)
    assert client.post(f'/rules/upload/{token}', follow_redirects=False).status_code == 303


def email_sample(client):
    """The whole wizard with the email sample, through the real forms: (assessment, form of step 3, {step: page})."""
    # log sources uploaded as a ready file (log-source card "Upload a ready file")
    r = client.post(
        '/datasources/upload',
        files={'file': ('email.yaml', open(os.path.join(SAMPLES, 'sample-datasources-email.yaml'), 'rb').read())},
        data={'name': 'email-logs'},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers['location'] == '/datasources/email-logs?created=1', text(r)[-800:]
    upload_sample_rules(client)
    # step 1: threat by "Upload a ready file"
    r = client.post(
        '/assess/new/upload',
        files={'file': ('email-groups.yaml', open(os.path.join(SAMPLES, 'sample-groups-email.yaml'), 'rb').read())},
        data={'name': ''},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers['location'].endswith('/logs'), text(r)[-800:]
    aid = r.headers['location'].split('/')[2]
    page = client.get(f'/assess/{aid}/logs')
    # step 2: pick the log sources -> technique file made with ds -y behind the scenes
    f = set_field(form_fields(page.text, 'wz-logs'), 'file', 'email-logs')
    v = go(client, client.post(f'/assess/{aid}/logs', data=as_dict(f), follow_redirects=False))
    d = client.get(f'/assess/{aid}/detection')
    f = as_dict(form_fields(d.text, 'tech-form'))
    res_page = go(client, client.post(f'/assess/{aid}/detection', data=f, follow_redirects=False))
    return aid, f, {'pick': page, 'logs': v, 'detection': d, 'results': res_page}


def test_wizard_email_sample_equals_manual_chain(client, data_dir, sync_runs):
    aid, f, pages = email_sample(client)
    assert shown(pages['logs'], 'techniques') == '10'
    # "seen by" from the DeTT&CT data-source layer
    assert any('Email' in x for x in table(pages['logs'], 'logs_seen_by').values())
    doc = wz.get(common.S(), aid)
    assert doc['datasource'] == 'email-logs' and doc['techniques'] == 'email-logs'
    gen = runsmod.Run(common.S(), doc['techgen_run'])
    assert [c['command'].split()[2:4] for c in gen.commands() if c['type'] == 'dettect'] == [
        ['ds', '-fd'],
        ['ds', '-fd'],
        ['ds', '-fd'],
    ]
    # step 3: only the threat's techniques, prefilled from My rules
    ids = [v for k, v in f.items() if re.fullmatch(r't-\d+-id', k)]
    assert sorted(ids) == sorted(
        [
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
        ]
    )
    # the technique file now has exactly fill_detection.py's scores and "Based on" lists
    gin = YAML(typ='safe').load(open(os.path.join(GOLD, 'inputs', 'techniques.yaml')))  # made by fill_detection.py
    det = {
        t['technique_id']: (t['detection'][0]['score_logbook'][0]['score'], t['detection'][0]['location'])
        for t in gin['techniques']
        if t.get('detection') and t['detection'][0].get('location')
    }
    tdoc = YAML(typ='safe').load((data_dir / 'techniques' / 'email-logs.yaml').read_text())
    got = {
        t['technique_id']: (latest(t['detection'][0]['score_logbook'])['score'], t['detection'][0]['location'])
        for t in tdoc['techniques']
        if t['technique_id'] in det
    }
    assert got == det
    # step 4 layers == manual chain
    doc = wz.get(common.S(), aid)
    run = runsmod.Run(common.S(), doc['run'])
    assert run.meta()['status'] == 'done', run.meta().get('error')
    for n in asm.LAYERS:
        mine = json.load(open(os.path.join(run.dir, 'output', f'{n}.json')))
        gold = json.load(open(os.path.join(GOLD, 'output', f'{n}.json')))
        if n in ('threat', 'datasources-layer'):
            dump = (
                lambda layer: json.dumps(layer, sort_keys=True)
                .replace('threat-upload-email-groups', 'groups')
                .replace('email-groups', 'groups')
                .replace('email-logs', 'ds')
            )
            assert dump(mine) == dump(gold), n
        else:
            assert scores(mine) == scores(gold), n
    # plain summary + next panel from the results
    res = json.load(open(os.path.join(run.dir, 'output', 'assessment.json')))
    names = ('avg_visibility', 'avg_detection', 'techniques', 'visible_not_detected')
    cards = [shown(pages['results'], n) for n in names]
    totals = res['totals']
    assert cards == [
        f'{totals["visibility_pct"]}%',
        f'{totals["detection_pct"]}%',
        '10',
        str(totals['visible_not_detected']),
    ]


def test_the_wizard_says_each_step_and_ends_in_one_report(client, data_dir, sync_runs):
    aid, _, pages = email_sample(client)
    assert '<h1>Logs</h1>' in pages['pick'].text and 'aria-current="step"' in pages['pick'].text
    assert 'data-k="well"' in pages['logs'].text and 'id="vis-table"' in pages['logs'].text
    # T1053.005: its only rule is for servers only
    assert (
        shown(pages['detection'], 'from_rules') == '9'
        and len(re.findall(r'data-origin>From the rules?: ', pages['detection'].text)) == 9
    )
    assert 'Next steps' in text(pages['results']) and 'id="create-report"' in pages['results'].text
    # create report -> report editor with this run
    r = client.post(f'/assess/{aid}/report', follow_redirects=False)
    assert r.status_code == 303 and r.headers['location'].startswith('/reports/report-')
    rep = client.get(r.headers['location'])
    assert rep.status_code == 200
    # second time: opens the same report
    assert client.post(f'/assess/{aid}/report', follow_redirects=False).headers['location'] == r.headers['location']
    # reopen from the list in one click
    assert f'/assess/{aid}' in client.get('/assessments').text
    assert client.get(f'/assess/{aid}', follow_redirects=False).headers['location'] == f'/assess/{aid}/results'


def test_note_override_and_required_reason(client, data_dir, sync_runs):
    client.post(
        '/datasources/upload',
        files={'file': ('e.yaml', open(os.path.join(SAMPLES, 'sample-datasources-email.yaml'), 'rb').read())},
        data={'name': 'em'},
    )
    r = client.post(
        '/assess/new/build',
        data={'group_name': 'Two techniques', 'technique': ['T1566.001', 'T1059.001']},
        follow_redirects=False,
    )
    aid = r.headers['location'].split('/')[2]
    client.post(f'/assess/{aid}/logs', data={'file': 'em'})
    d = client.get(f'/assess/{aid}/detection')
    t = text(d)
    assert 'No rules in this set' in t  # empty state, not an empty table
    f = form_fields(d.text, 'tech-form')
    fd = as_dict(f)
    i = next(k.split('-')[1] for k, v in fd.items() if v == 'T1566.001' and k.endswith('-id'))
    fd[f't-{i}-v-0-score'] = '1'  # override without a reason
    fd[f't-{i}-d-0-score'] = '2'
    fd[f't-{i}-d-0-note'] = 'gateway rule only'
    r = client.post(f'/assess/{aid}/detection', data=fd)
    assert r.status_code == 422 and 'give a reason for changing visibility' in text(r)
    assert 'gateway rule only' in text(r)  # what the user typed is kept
    fd[f't-{i}-v-0-reason'] = 'gateway logs kept 7 days only'
    assert client.post(f'/assess/{aid}/detection', data=fd, follow_redirects=False).status_code == 303
    tdoc = YAML(typ='safe').load((data_dir / 'techniques' / 'em.yaml').read_text())
    t1 = next(t for t in tdoc['techniques'] if t['technique_id'] == 'T1566.001')
    assert latest(t1['detection'][0]['score_logbook']) | {} == {
        **latest(t1['detection'][0]['score_logbook']),
        'score': 2,
        'comment': 'gateway rule only',
    }
    v = latest(t1['visibility'][0]['score_logbook'])
    assert v['score'] == 1 and v['auto_generated'] is False and v['comment'] == 'gateway logs kept 7 days only'
    # note only: new logbook entry with the same score, old one kept
    d = client.get(f'/assess/{aid}/detection')
    fd = as_dict(form_fields(d.text, 'tech-form'))
    assert fd[f't-{i}-d-0-note'] == 'gateway rule only'
    fd[f't-{i}-d-0-note'] = 'gateway rule, tested'
    assert client.post(f'/assess/{aid}/detection', data=fd, follow_redirects=False).status_code == 303
    tdoc = YAML(typ='safe').load((data_dir / 'techniques' / 'em.yaml').read_text())
    lb = next(t for t in tdoc['techniques'] if t['technique_id'] == 'T1566.001')['detection'][0]['score_logbook']
    assert [(x['score'], x['comment']) for x in lb[:2]] == [(2, 'gateway rule, tested'), (2, 'gateway rule only')]
    # results say what to do; Sigma link for exactly the "data but no rule" techniques
    res = text(client.get(f'/assess/{aid}/results'))
    assert 'Next steps' in res


def test_changed_log_sources_regenerate_and_keep_detection(client, data_dir, sync_runs):
    client.post(
        '/datasources/upload',
        files={'file': ('e.yaml', open(os.path.join(SAMPLES, 'sample-datasources-email.yaml'), 'rb').read())},
        data={'name': 'em'},
    )
    upload_sample_rules(client)
    r = client.post(
        '/assess/new/build',
        data={'group_name': 'Phish', 'technique': ['T1566.001', 'T1204.001']},
        follow_redirects=False,
    )
    aid = r.headers['location'].split('/')[2]
    client.post(f'/assess/{aid}/logs', data={'file': 'em'})
    d = client.get(f'/assess/{aid}/detection')
    client.post(f'/assess/{aid}/detection', data=as_dict(form_fields(d.text, 'tech-form')))
    # same log sources again: the step-2 run makes only the layer, the technique file is not made again
    n_runs = len(runsmod.list_runs(common.S(), 'techgen'))
    before = (data_dir / 'techniques' / 'em.yaml').read_bytes()
    client.post(f'/assess/{aid}/logs', data={'file': 'em'})
    last = runsmod.list_runs(common.S(), 'techgen')[0]
    assert len(runsmod.list_runs(common.S(), 'techgen')) == n_runs + 1
    assert not any(
        '-y' in c['command'].split() for c in runsmod.Run(common.S(), last['id']).commands() if c['type'] == 'dettect'
    )
    assert (data_dir / 'techniques' / 'em.yaml').read_bytes() == before
    n_runs += 1
    # change the log sources (a new version) -> generated again, detection kept
    p = data_dir / 'datasources' / 'em.yaml'
    common.store().save_version('em', p.read_text() + '# changed by the test\n', 'test edit')
    client.post(f'/assess/{aid}/logs', data={'file': 'em'})
    assert len(runsmod.list_runs(common.S(), 'techgen')) == n_runs + 1
    tdoc = YAML(typ='safe').load((data_dir / 'techniques' / 'em.yaml').read_text())
    t1 = next(t for t in tdoc['techniques'] if t['technique_id'] == 'T1566.001')
    assert latest(t1['detection'][0]['score_logbook'])['score'] == 2
    assert common.tfstore().history('em')[0]['message'].startswith('Generated from em (')
    # results are marked stale until updated
    assert 'id="stale"' in client.get(f'/assess/{aid}/results').text


def test_attack_pick_techniques_equal_dettect_threat_layer(client, data_dir, sync_runs):
    """ATT&CK picks run as `g -g G0049 -g G0092`; the step-2/3 technique list (ATT&CK 'uses') must be what
    DeTT&CT puts in its threat layer, and the saved scenario keeps one group per pick."""
    client.post(
        '/datasources/upload',
        files={'file': ('e.yaml', open(os.path.join(SAMPLES, 'sample-datasources-email.yaml'), 'rb').read())},
        data={'name': 'em'},
    )
    r = client.post('/assess/new/attack', data={'actor': ['G0049', 'G0092']}, follow_redirects=False)
    assert r.status_code == 303
    aid = r.headers['location'].split('/')[2]
    doc = wz.get(common.S(), aid)
    assert doc['threat']['kind'] == 'attack' and doc['threat']['groups'] == ['G0049', 'G0092']
    scen = YAML(typ='safe').load((data_dir / 'threats' / f'{doc["threat"]["scenario"]}.yaml').read_text())
    assert [g['group_name'] for g in scen['groups']] == ['OilRig (G0049)', 'TA505 (G0092)']
    client.post(f'/assess/{aid}/logs', data={'file': 'em'})
    d = client.get(f'/assess/{aid}/detection')
    client.post(f'/assess/{aid}/detection', data=as_dict(form_fields(d.text, 'tech-form')))
    run = runsmod.Run(common.S(), wz.get(common.S(), aid)['run'])
    assert run.meta()['status'] == 'done', run.meta().get('error')
    cmd = next(c['command'] for c in run.commands() if c['type'] == 'dettect' and ' g ' in f" {c['command']} ")
    assert '-g G0049 -g G0092' in cmd
    layer = json.load(open(os.path.join(run.dir, 'output', 'threat.json')))
    in_layer = sorted(t['techniqueID'] for t in layer['techniques'] if (t.get('score') or 0) > 0)
    assert in_layer == wz.threat_techniques(doc, attack(CORE), common.tstore())


def test_threat_choice_screens_and_errors(client):
    t = text(client.get('/assess'))
    assert 'id="how-saved"' in t and 'href="/threats/new?for=assessment"' in t
    t = text(client.get('/threats/new?for=assessment'))
    for i in ('from-attack', 'from-file', 'from-techniques', 'from-report'):
        assert f'id="{i}"' in t
    assert 'ATT&CK group or campaign' in t
    assert 'No group or campaign chosen' in text(client.post('/assess/new/attack', data={}))
    assert 'No threats' in text(client.get('/assess/new/saved'))
    r = client.post(
        '/assess/new/upload', files={'file': ('x.yaml', b'version: 1\nfile_type: technique-administration\n')}
    )
    assert r.status_code == 422 and 'This is not a group file' in text(r)
    assert 'example-threat.yaml' in client.get('/assess/new/upload').text
    assert client.get('/assess/example-threat.yaml').status_code == 200
    r = client.post('/assess/new/build', data={'group_name': ''})
    assert 'No technique chosen' in text(r) and 'Name is missing' in text(r)
    assert client.get('/assess/a-20990101-000000').status_code == 404


def test_threat_cards_say_what_the_user_holds_and_the_common_ones_come_first(client):
    """A saved threat first, then a new one; a new one has four choices; and no way to a list that is empty."""
    t = text(client.get('/assess'))
    assert t.index('how-saved') < t.index('how-new')
    new = text(client.get('/threats/new?for=assessment'))
    order = [new.index(x) for x in ('from-techniques', 'from-attack', 'from-report', 'from-file')]
    assert order == sorted(order)
    assert 'PDF, text, Navigator, STIX, MISP' in new and 'DeTT&CT file' in new
    assert 'No threats' in t and 'href="/assess/new/saved"' not in t
    client.post('/assess/new/build', data={'group_name': 'Mine', 'technique': ['T1566.001']})
    t = text(client.get('/assess'))
    assert 'href="/assess/new/saved"' in t and '1 threat' in t and 'No threats' not in t


def test_my_assessments_lists_finished_ones_first_with_results_and_report(client, monkeypatch):
    """Results are easy to find again; "Delete" ends the row."""
    from kashif.services import overview

    assert 'No assessments' in text(client.get('/assessments'))
    for name in ('First', 'Second'):
        client.post('/assess/new/build', data={'group_name': name, 'technique': ['T1566.001']})
    assert 'href="/assessments"' in text(client.get('/assess'))  # the list stands on its own page only
    monkeypatch.setattr(overview, 'assessment_state', lambda s, d: 'done' if d['title'] == 'First' else 'draft')
    page = text(client.get('/assessments'))
    rows = page.split('<tbody>')[1].split('</tr>')
    assert re.search(r'/results"><b>First</b></a>', rows[0])
    assert re.search(r'href="/assess/[^"/]+"><b>Second</b></a>', rows[1]) and '/results' not in rows[1]
    assert 'data-k="well"' not in rows[0]  # its run is gone here: the list still opens
    assert all(r.rstrip().endswith('>Delete</a></div></details></div></td>') for r in rows[:2])
    assert '<a href="/assessments" aria-current="page">Assessments</a>' in page
