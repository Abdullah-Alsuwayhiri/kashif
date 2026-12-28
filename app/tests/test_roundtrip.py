"""Technique files that go to the DeTT&CT Editor and come back: one score per day out, nothing lost on the way back,
and always the numbers of DeTT&CT's own command line."""

import copy
import datetime as dt
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from ruamel.yaml import YAML

from kashif.engine import runs as runsmod
from kashif.main import app
from kashif.services import coverage as cov
from kashif.services import roundtrip as rt
from kashif.services import techfiles as tf
from kashif.web import common
from tests.conftest import DETTECT

D1, D2 = dt.datetime(2026, 12, 23, 10), dt.datetime(2026, 12, 24, 9)
EMPTY = {'date': None, 'score': -1, 'comment': ''}


@pytest.fixture
def c(data_dir, monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    return TestClient(app)


def det(score, when, comment=''):
    return {'date': when, 'score': score, 'comment': comment}


def vis(score, when, comment='', auto=False):
    return {**det(score, when, comment), 'auto_generated': auto}


def tech(tid, name, detection, visibility, systems=('all',), location=('',)):
    return {
        'technique_id': tid,
        'technique_name': name,
        'detection': [
            {'applicable_to': list(systems), 'location': list(location), 'comment': '', 'score_logbook': detection}
        ],
        'visibility': [{'applicable_to': ['all'], 'comment': '', 'score_logbook': visibility}],
    }


def stored():
    """Scores as Kashif writes them: every save on top, several on one day."""
    later = D2 + dt.timedelta(hours=6)
    return dump(
        [
            tech(
                'T1566.001',
                'Spearphishing Attachment',
                [det(4, later, 'afternoon'), det(2, D2, 'morning'), det(1, D1, 'yesterday'), EMPTY],
                [vis(1, later, 'by hand'), vis(3, D2, 'auto', True)],
                location=['SIEM: rule 1'],
            ),
            tech('T1059.001', 'PowerShell', [EMPTY], [vis(2, D2, 'auto', True)]),
            tech('T1204.002', 'Malicious File', [det(3, D1, 'old'), EMPTY], [vis(2, D2, 'auto', True)]),
        ]
    )


def dump(techniques):
    import io

    buf = io.StringIO()
    y = YAML()
    y.representer.ignore_aliases = lambda *a: True
    y.dump(
        {
            'version': 1.2,
            'file_type': 'technique-administration',
            'name': 'logs',
            'domain': 'enterprise-attack',
            'platform': ['Windows'],
            'techniques': techniques,
        },
        buf,
    )
    return buf.getvalue()


def editor(text, change=lambda techniques: None):
    """The file as the DeTT&CT Editor saves it: days with a time zone, no empty locations or entries (checked against
    the real Editor in e2e/test_rule_sets.py)."""
    doc = tf.load(text)
    for t in doc['techniques']:
        for o in t['detection'] + t['visibility']:
            if 'location' in o:
                o['location'] = [x for x in o['location'] if x]
            for e in o['score_logbook']:
                d = cov.day(e['date'])
                e['date'] = d and dt.datetime(d.year, d.month, d.day, tzinfo=dt.UTC)
            if len(o['score_logbook']) > 1:
                o['score_logbook'] = [e for e in o['score_logbook'] if e['date']]
    change({t['technique_id']: t for t in doc['techniques']})
    return dump(doc['techniques'])


def dettect(tmp_path, texts, groups=False):
    """[{command: layer}] per text, from DeTT&CT's own command line."""
    jobs = []
    for i, text in enumerate(texts):
        for cmd in ('d', 'v') + (('gd', 'gv') if groups else ()):
            w = tmp_path / f'{i}-{cmd}'
            (w / 'output').mkdir(parents=True)
            (w / 'cache').mkdir()
            (w / 't.yaml').write_text(text)
            kind = 'detection' if cmd == 'gd' else 'visibility'
            args = ['g', '-g', 'G0092', '-o', 't.yaml', '-t', kind] if cmd[0] == 'g' else [cmd, '-ft', 't.yaml', '-l']
            jobs.append((i, cmd, w, args))

    def run(job):
        i, cmd, w, args = job
        subprocess.run(
            [sys.executable, os.path.join(DETTECT, 'dettect.py'), *args, '-of', 'x', '--local-stix-path']
            + [common.S().stix_path],
            cwd=w,
            check=True,
            capture_output=True,
            env={**os.environ, **runsmod.ENV_FIXED},
        )
        return i, cmd, json.loads((w / 'output' / 'x.json').read_text())

    out = [{} for _ in texts]
    with ThreadPoolExecutor(3) as pool:
        for i, cmd, layer in pool.map(run, jobs):
            out[i][cmd] = layer
    return out


def log(text, tid='T1566.001', kind='detection', i=0):
    t = next(t for t in tf.load(text)['techniques'] if t['technique_id'] == tid)
    return t[kind][i]['score_logbook']


def scores(entries):
    return [e['score'] for e in entries]


def test_stored_and_downloaded_file_give_the_same_dettect_output(c, tmp_path):
    """DeTT&CT: generic.py:905-925 keeps the day only, :553 takes the first of the newest."""
    text = stored()
    common.tfstore().create('logs', text, 'x')
    r = c.get('/techniques/logs/download')
    assert r.text != text and tf.health(common.S(), r.text).ok
    assert scores(log(r.text)) == [4, 1] and scores(log(r.text, kind='visibility')) == [1]
    assert scores(log(r.text, 'T1059.001')) == [-1]  # an empty entry stays when it is the only one
    a, b = dettect(tmp_path, [text, r.text], groups=True)
    assert sorted(a) == ['d', 'gd', 'gv', 'v']
    assert a == b
    assert common.tfstore().read('logs') == text  # the stored file keeps everything


def test_kashif_reads_the_same_score_as_dettect_when_the_file_is_not_sorted(c, tmp_path):
    """A file from elsewhere: earlier time first. DeTT&CT ignores times, so the first of the day counts."""
    text = dump([tech('T1566.001', 'x', [det(2, D2), det(4, D2 + dt.timedelta(hours=6)), det(1, D1)], [vis(2, D2)])])
    layer = dettect(tmp_path, [text])[0]['d']
    said = [t['score'] for t in layer['techniques'] if t['techniqueID'] == 'T1566.001' and t.get('score')]
    assert said[0] == 2 == tf.current(tf.load(text)['techniques'][0]['detection'][0])['score']
    assert scores(log(rt.for_download(text))) == [2, 1]


def test_edited_file_comes_back_and_no_history_is_lost(c, tmp_path):
    """Out, edited, back in; every stored entry is still there and DeTT&CT reads the edit."""
    text = stored()
    common.tfstore().create('logs', text, 'x')

    def edit(t):
        d = t['T1566.001']['detection'][0]['score_logbook']
        d[0].update(score=5, comment='tuned')  # the Editor changes the entry of that day in place
        t['T1059.001']['detection'][0]['score_logbook'] = [det(2, dt.datetime(2026, 12, 25, tzinfo=dt.UTC), 'new')]
        t['T1059.001']['detection'][0]['location'] = ['EDR: rule 9']

    back = editor(c.get('/techniques/logs/download').text, edit)
    page = c.post('/techniques/logs/return', files={'file': ('logs.yaml', back)})
    assert page.status_code == 200 and common.tfstore().read('logs') == text  # only a preview
    assert re.findall(r'<tr data-tid="([^"]+)"', page.text) == ['T1566.001', 'T1059.001']
    assert '<strong>2</strong> scores' in page.text and '<b>5 – Excellent</b>' in page.text
    action = re.search(r'action="(/techniques/logs/return/\w+)"', page.text).group(1)
    base = re.search(r'name="base" value="(\w+)"', page.text).group(1)
    assert c.post(action, data={'base': base}, follow_redirects=False).status_code == 303
    now = common.tfstore().read('logs')
    before, after = log(text), log(now)
    assert [e for e in after if e in before] == before and scores(after) == [5, 4, 2, 1, -1]
    assert log(now, kind='visibility') == log(text, kind='visibility')  # with the automatic score of the same day
    assert scores(log(now, 'T1059.001')) == [2, -1]
    a, b, d = dettect(tmp_path, [back, now, c.get('/techniques/logs/download').text])
    assert a == b == d
    # the same file once more changes nothing
    again = c.post('/techniques/logs/return', files={'file': ('logs.yaml', back)}).text
    assert 'Nothing to save' in again and 'id="return-form"' not in again


def test_file_that_was_not_edited_changes_nothing(c):
    text = stored()
    new, changes, notes = rt.merge(text, editor(rt.for_download(text)))
    assert (new, changes, notes) == (text, [], [])


def test_score_taken_out_in_the_editor_stays_in_the_history(c):
    text = stored()

    def edit(t):
        del t['T1566.001']['detection'][0]['score_logbook'][0]

    back = editor(rt.for_download(text), edit)
    now, changes, _ = rt.merge(text, back)
    assert (changes[0]['old'], changes[0]['new']) == (4, 1)
    assert scores(log(now)) == [1, 4, 2, 1, -1] and cov.latest(log(now))['comment'] == 'yesterday'


def test_score_changed_in_kashif_after_the_download_is_shown_and_kept(c):
    text = stored()
    back = editor(rt.for_download(text), lambda t: t['T1204.002']['detection'][0]['score_logbook'][0].update(score=4))
    fs = common.tfstore()
    fs.create('logs', text, 'x')
    page = c.post('/techniques/logs/return', files={'file': ('logs.yaml', back)}).text
    action = re.search(r'action="(/techniques/logs/return/\w+)"', page).group(1)
    base = re.search(r'name="base" value="(\w+)"', page).group(1)
    newer, _, _ = tf.apply(text, {'T1566.001': {'v': {}, 'd': {0: (3, 'today', ['SIEM: rule 1'], '')}}}, None)
    fs.save_version('logs', newer, 'scored in another window')
    # not saved blindly: the preview comes again and names the score that would go back
    r = c.post(action, data={'base': base})
    assert fs.read('logs') == newer and re.findall(r'<tr data-tid="([^"]+)"', r.text) == ['T1566.001', 'T1204.002']
    base = re.search(r'name="base" value="(\w+)"', r.text).group(1)
    c.post(re.search(r'action="(/techniques/logs/return/\w+)"', r.text).group(1), data={'base': base})
    assert 'today' in [e['comment'] for e in log(fs.read('logs'))]
    assert cov.latest(log(fs.read('logs')))['score'] == 4


def test_systems_split_in_the_editor_take_their_history_along(c, tmp_path):
    text = stored()

    def edit(t):
        one = t['T1566.001']['detection'][0]
        two = copy.deepcopy(one)
        one['applicable_to'], two['applicable_to'] = ['workstations'], ['servers']
        two['score_logbook'][0]['score'] = 1
        t['T1566.001']['detection'].append(two)

    back = editor(rt.for_download(text), edit)
    now, _, notes = rt.merge(text, back)
    assert notes == [] and tf.health(common.S(), now).ok
    assert set(scores(log(now))) >= {4, 2, 1} and set(scores(log(now, i=1))) >= {4, 2, 1}
    a, b = dettect(tmp_path, [back, now])
    assert a == b


def test_techniques_left_out_stay_and_new_ones_are_added(c):
    text = stored()
    doc = tf.load(editor(rt.for_download(text)))
    keep = [t for t in doc['techniques'] if t['technique_id'] == 'T1059.001']
    now, changes, notes = rt.merge(
        text, dump([*keep, tech('T1105', 'Ingress Tool Transfer', [det(2, D1)], [vis(0, None)])])
    )
    assert [t['technique_id'] for t in tf.load(now)['techniques']] == ['T1566.001', 'T1059.001', 'T1204.002', 'T1105']
    assert [(x['id'], x['old'], x['new']) for x in changes] == [('T1105', None, 2)]
    assert notes[0].startswith('2 techniques are not in the file you uploaded and stay')


def test_upload_page_recognises_a_file_that_comes_back(c):
    common.tfstore().create('logs.set-a', stored(), 'x')
    back = c.get('/techniques/logs.set-a/download')
    assert 'filename="logs.set-a.yaml"' in back.headers['content-disposition']
    r = c.post('/techniques/import', files={'file': ('logs.set-a.yaml', back.content)})
    assert 'id="return-summary"' in r.text and common.tfstore().list() == ['logs.set-a']
    r = c.post('/techniques/import', data={'name': 'other'}, files={'file': ('logs.set-a.yaml', back.content)})
    assert common.tfstore().list() == ['logs.set-a', 'other']


def test_every_way_to_get_the_file_gives_one_score_per_day_and_the_page_says_so(c):
    fs = common.tfstore()
    fs.create('logs', stored(), 'x')
    rev = fs.head('logs')
    fs.save_version('logs', stored().replace('afternoon', 'evening'), 'y')
    assert scores(log(c.get(f'/techniques/logs/download?rev={rev}').text)) == [4, 1]
    run = runsmod.Run.create(common.S(), 'assessment', 't', {})
    rel = run.add_input('technique-logs.yaml', stored(), 'techniques/logs.yaml', rev)
    assert scores(log(c.get(f'/runs/{run.id}/download/{rel}').text)) == [4, 1]
    assert c.get(f'/runs/{run.id}/raw/{rel}').text == stored()  # what the run used, unchanged
    for url in ('/techniques/logs', f'/runs/{run.id}/view/{rel}', '/files/techniques/logs'):
        page = c.get(url).text
        assert 'holds one score per day' in page and 'full history' in page, url


@pytest.mark.parametrize('techniques', ['techniques: []\n', 'techniques:\n', ''])
def test_empty_technique_file_never_reaches_dettect(c, monkeypatch, techniques):
    from kashif.engine import dettect as engine
    from kashif.services import assessment as asm

    text = dump([]).replace('techniques: []\n', techniques)
    assert cov.no_techniques(text)
    monkeypatch.setattr(engine, 'run', lambda *a, **k: pytest.fail('DeTT&CT was called'))
    monkeypatch.setattr(runsmod.Run, 'dettect', lambda *a, **k: pytest.fail('DeTT&CT was called'))
    assert tf.health(common.S(), text).messages == [tf.EMPTY]
    r = c.post('/techniques/import', files={'file': ('e.yaml', text)})
    assert (r.status_code == 422 and 'no attack techniques' in r.text) or 'no techniques list' in r.text
    run = runsmod.Run.create(common.S(), 'assessment', 't', {})
    work = asm.run_work(common.S(), {'kind': 'all'}, 'l', '', '', 't', text, '')
    runsmod.start(run, work, background=False)
    assert run.meta()['status'] == 'failed' and 'nothing to assess yet' in run.meta()['error']


def test_assessment_with_log_sources_that_see_nothing(c, monkeypatch):
    """Step 3 says it in plain words; one detection score is enough to go on."""
    from tests.formparse import form_fields
    from tests.test_rule_sets import assess, logs

    logs(c)
    aid = assess(c, 'one')
    fs = common.tfstore()
    fs.save_version('logs', dump([]), 'log sources that see nothing')
    page = c.get(f'/assess/{aid}/detection').text
    data = dict(form_fields(page, 'tech-form'))
    r = c.post(f'/assess/{aid}/detection', data=data)
    assert r.status_code == 422 and 'There is nothing to assess yet' in r.text and 'Traceback' not in r.text
    data.update({'t-0-d-0-score': '2'})
    r = c.post(f'/assess/{aid}/detection', data=data)
    assert str(r.url).endswith('/results') and 'id="plain-summary"' in r.text
