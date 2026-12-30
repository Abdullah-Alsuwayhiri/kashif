"""Saving: one lock around look, write and commit (threads and processes), nothing half done when a save fails, no run
without its save, and scores typed on a page that got old meanwhile. All data here is invented."""

import fcntl
import os
import re
import subprocess
import sys
import threading
import time

import pytest

from kashif.engine import runs as runsmod
from kashif.services import score_saves
from kashif.services import techfiles as tf
from kashif.services import wizard as wz
from kashif.storage import items, repo
from kashif.storage.store import ChangedError, Store, StoreError
from kashif.web import common
from tests.conftest import FIXTURES, SAMPLES
from tests.formparse import as_dict, form_fields, set_field
from tests.shown import shown

LOGS = os.path.join(SAMPLES, 'sample-datasources-email.yaml')


def threads(*work):
    """Run these functions at the same moment; the errors they raised."""
    errors, gate = [], threading.Barrier(len(work))

    def go(fn):
        gate.wait()
        try:
            fn()
        except Exception as e:
            errors.append(e)

    ts = [threading.Thread(target=go, args=(fn,)) for fn in work]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return errors


def git(data_dir, *args):
    return subprocess.run(['git', '-C', str(data_dir), *args], capture_output=True, text=True).stdout


# ------------------------------------------------------------------ the lock
def test_saves_at_the_same_moment_all_succeed(data_dir):
    s = common.S()
    Store(s, 'threats').create('first', 'a: 1\n', 'first')
    save = lambda i: lambda: Store(s, 'reports' if i % 2 else 'threats').create(f'n-{i}', f'n: {i}\n', f'save {i}')
    assert threads(*[save(i) for i in range(12)]) == []
    assert git(data_dir, 'status', '--porcelain', '--', 'threats', 'reports') == ''
    assert sum(1 for x in git(data_dir, 'log', '--format=%s').splitlines() if x.startswith('save ')) == 12


def test_saves_of_several_processes_all_succeed(data_dir):
    s, n = common.S(), 5
    Store(s, 'threats').create('first', 'a: 1\n', 'first')
    code = (
        'import os, sys, time\nfrom kashif.web import common\nfrom kashif.storage.store import Store\n'
        'open(sys.argv[2] + sys.argv[1], "w").close()\n'
        'while not os.path.exists(sys.argv[2]): time.sleep(0.005)\n'  # all start at the same moment
        'for i in range(8):\n    Store(common.S(), "threats").create(f"p{sys.argv[1]}-{i}", "a: 1\\n", "save")'
    )
    go = str(data_dir.parent / 'go')
    ps = [
        subprocess.Popen([sys.executable, '-c', code, str(i), go], stderr=subprocess.PIPE, text=True) for i in range(n)
    ]
    while not all(os.path.exists(f'{go}{i}') for i in range(n)):
        time.sleep(0.02)
    open(go, 'w').close()
    assert [p.communicate()[1] for p in ps] == [''] * n
    assert len(Store(s, 'threats').list()) == 8 * n + 1
    assert git(data_dir, 'status', '--porcelain', '--', 'threats') == ''


def test_a_save_worked_out_from_an_older_text_is_refused(data_dir):
    st = Store(common.S(), 'threats')
    st.create('x', 'a: 1\n', 'one')
    was = st.read('x')
    st.save_version('x', 'a: 2\n', 'two')
    with pytest.raises(ChangedError):
        st.save_version('x', 'a: 3\n', 'three', was=was)
    assert st.read('x') == 'a: 2\n' and len(st.history('x')) == 2


def test_a_commit_that_fails_leaves_the_files_as_they_were(data_dir):
    s = common.S()
    st = Store(s, 'threats')
    st.create('xx', 'a: 1\n', 'one')
    (data_dir / '.git' / 'index.lock').touch()  # what a git that is still working leaves
    with pytest.raises(StoreError):
        st.save_version('xx', 'a: 2\n', 'two')
    with pytest.raises(StoreError):
        st.create('y', 'a: 1\n', 'new')
    with pytest.raises(StoreError):
        items.delete(s, 'threats', 'xx')
    with pytest.raises(StoreError):
        items.rename(s, 'threats', 'xx', 'zz')
    assert st.list() == ['xx'] and st.read('xx') == 'a: 1\n'
    assert not (data_dir / 'renames.yaml').exists() and items.trash_list(s) == []
    (data_dir / '.git' / 'index.lock').unlink()
    assert st.save_version('xx', 'a: 2\n', 'two') and git(data_dir, 'status', '--porcelain', '--', 'threats') == ''


def test_what_two_windows_change_in_an_assessment_is_both_kept(data_dir):
    s = common.S()
    aid = wz.create(s, 'A', {'kind': 'scenario', 'scenario': 'x'})
    one, two = wz.get(s, aid), wz.get(s, aid)
    one['datasource'] = 'logs-b'
    wz.save(s, aid, one, 'one')
    two['detection_saved'] = True
    wz.save(s, aid, two, 'two')
    assert wz.get(s, aid)['datasource'] == 'logs-b' and wz.get(s, aid)['detection_saved']


# ------------------------------------------------------------------ runs
def _logs(client, name='logs'):
    with open(LOGS, 'rb') as f:
        assert (
            client.post(
                '/datasources/upload', data={'name': name}, files={'file': ('l.yaml', f.read())}, follow_redirects=False
            ).status_code
            == 303
        )


def _assessment(client):
    form = {'group_name': 'Invented', 'technique': ['T1566.001', 'T1059.001', 'T1003.001']}
    r = client.post('/assess/new/build', data=form, follow_redirects=False)
    return re.search(r'/assess/([^/]+)/logs', r.headers['location']).group(1)


def test_a_save_that_fails_starts_no_run(client, data_dir, monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    _logs(client)
    aid = _assessment(client)
    before = wz.get(common.S(), aid)
    (data_dir / '.git' / 'index.lock').touch()
    r = client.post(f'/assess/{aid}/logs', data={'file': 'logs'}, headers={'accept': 'text/html'})
    assert r.status_code == 503 and 'index.lock' in r.text  # a page that says what is wrong
    (data_dir / '.git' / 'index.lock').unlink()
    assert runsmod.list_runs(common.S()) == [] and wz.get(common.S(), aid) == before


def test_a_run_that_cannot_start_is_failed(data_dir, monkeypatch):
    run = runsmod.Run.create(common.S(), 'coverage', 'x', {})

    class NoThread:
        def __init__(self, **kw):
            raise RuntimeError("can't start new thread")

    monkeypatch.setattr(runsmod.threading, 'Thread', NoThread)
    with pytest.raises(RuntimeError):
        runsmod.start(run, lambda r: {})
    assert run.meta()['status'] == 'failed' and 'new thread' in run.meta()['error']


def test_runs_left_by_a_restart_are_interrupted_and_can_be_run_again(client, data_dir, monkeypatch):
    from fastapi.testclient import TestClient

    from kashif.main import app

    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    monkeypatch.setattr('kashif.engine.warm.start', lambda *a: None)
    _logs(client)
    aid = _assessment(client)
    client.post(f'/assess/{aid}/logs', data={'file': 'logs'})
    s = common.S()
    left = runsmod.Run(s, wz.get(s, aid)['techgen_run'])
    left.update(status='running')  # as a stopped server leaves it
    cov = runsmod.Run.create(s, 'coverage', 'logs all', {'datasource_file': 'logs', 'system': ''})
    alive = runsmod.Run.create(s, 'coverage', 'other', {'datasource_file': 'logs', 'system': 'workstations'})
    alive.update(status='running')
    with runsmod._hold(alive), TestClient(app) as started:  # the start of the app looks for them
        assert [r.meta()['status'] for r in (left, cov, alive)] == ['interrupted', 'interrupted', 'running']
        page = started.get(f'/assess/{aid}/logs').text
        assert (
            'Calculation interrupted' in page
            and f'action="/runs/{left.id}/again"' in page
            and 'http-equiv="refresh"' not in page
        )
        r = started.post(f'/runs/{left.id}/again', follow_redirects=False)
        assert r.headers['location'] == f'/assess/{aid}/logs' and wz.get(s, aid)['techgen_run'] != left.id
        assert 'id="vis-table"' in started.get(f'/assess/{aid}/logs').text
        assert f'action="/runs/{cov.id}/again"' in started.get(f'/coverage/result/{cov.id}').text
        r = started.post(f'/runs/{cov.id}/again', follow_redirects=False)
        assert shown(started.get(r.headers['location']), 'parents_seen')
        assert started.post(f'/runs/{alive.id}/again').status_code == 409


# ------------------------------------------------------------------ scores typed on a page that got old
@pytest.fixture
def opened(client, data_dir, monkeypatch):
    """An assessment at step 3 with its page open: (assessment, the page's form fields)."""
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    _logs(client)
    aid = _assessment(client)
    client.post(f'/assess/{aid}/logs', data={'file': 'logs'})
    return aid, form_fields(client.get(f'/assess/{aid}/detection').text, 'tech-form')


def _weaker_logs(client, aid):
    """In another window: Process Creation is not collected any more, and the log sources are used again."""
    st = Store(common.S())
    text = st.read('logs')
    a = text.index('data_source_name: Process Creation')
    part = re.sub(
        r'(completeness|timeliness|consistency|retention): \d', r'\1: 0', text[a:].split('- data_source_name', 1)[0]
    )
    rest = text[a:].split('- data_source_name', 1)
    st.save_version('logs', text[:a] + part + ('- data_source_name' + rest[1] if len(rest) > 1 else ''), 'weaker')
    client.post(f'/assess/{aid}/logs', data={'file': 'logs'})


def _vis(tid):
    doc = tf.load(Store(common.S(), 'techniques').read('logs'))
    t = next(t for t in doc['techniques'] if t['technique_id'] == tid)
    return [tf.current(v)['score'] for v in t['visibility']]


def _det(tid):
    doc = tf.load(Store(common.S(), 'techniques').read('logs'))
    t = next(t for t in doc['techniques'] if t['technique_id'] == tid)
    return tf.current(t['detection'][0])['score']


def _field(fields, tid, end):
    i = next(k for k, v in fields if v == tid and k.endswith('-id'))[:-2]
    return i + end


def test_a_page_from_before_the_logs_changed_saves_onto_the_new_visibility(client, opened):
    aid, fields = opened
    before = _vis('T1059.001')
    _weaker_logs(client, aid)
    weaker = _vis('T1059.001')
    assert weaker != before
    fields = set_field(fields, _field(fields, 'T1059.001', 'd-0-score'), '3')
    r = client.post(f'/assess/{aid}/detection', data=as_dict(fields), follow_redirects=False)
    assert r.status_code == 303 and r.headers['location'].endswith('/results')
    assert _vis('T1059.001') == weaker and _det('T1059.001') == 3


def test_the_logs_change_during_the_check(client, opened, monkeypatch):
    """Another window makes the visibility anew while DeTT&CT checks the scores of this one."""
    aid, fields = opened
    real, done = tf.health, []

    def health(settings, text):
        out = real(settings, text)
        if not done:
            done.append(1)
            _weaker_logs(client, aid)
        return out

    before = _vis('T1059.001')
    monkeypatch.setattr(tf, 'health', health)
    fields = set_field(fields, _field(fields, 'T1059.001', 'd-0-score'), '3')
    client.post(f'/assess/{aid}/detection', data=as_dict(fields), follow_redirects=False)
    assert done and _vis('T1059.001') != before
    # nothing left behind that calls an old visibility up to date
    fs = Store(common.S(), 'techniques')
    assert wz.needs_generation(fs, 'logs', 'logs', Store(common.S()).head('logs')) == ''


def test_the_same_score_changed_elsewhere_is_not_overwritten(client, opened):
    aid, fields = opened
    other = list(fields)
    key = _field(fields, 'T1059.001', 'd-0-score')
    other = set_field(other, key, '4')
    client.post(f'/assess/{aid}/detection', data=as_dict(other))
    n = len(runsmod.list_runs(common.S()))
    fields = set_field(fields, key, '1')
    fields = set_field(fields, _field(fields, 'T1003.001', 'd-0-location'), 'EDR: invented rule')
    r = client.post(f'/assess/{aid}/detection', data=as_dict(fields))
    assert (
        r.status_code == 409
        and 'Not saved: changed in another window' in r.text
        and 'T1059.001: detection -1 -&gt; 4' in r.text
    )
    again = dict(form_fields(r.text, 'tech-form'))
    assert _det('T1059.001') == 4 and len(runsmod.list_runs(common.S())) == n
    assert again[key] == '1' and again[_field(fields, 'T1003.001', 'd-0-location')] == 'EDR: invented rule'
    assert client.post(f'/assess/{aid}/detection', data=again, follow_redirects=False).status_code == 303
    assert _det('T1059.001') == 1  # looked at and saved again: now it is the user's decision


def test_a_file_with_old_visibility_is_not_called_up_to_date(client, opened):
    """Damage from before: the text of an older version saved over a newer one, below a message that says "Generated"."""
    aid, _ = opened
    fs = Store(common.S(), 'techniques')
    old = fs.read('logs')
    _weaker_logs(client, aid)
    new = fs.read('logs')
    head = Store(common.S()).head('logs')
    assert wz.needs_generation(fs, 'logs', 'logs', head) == ''
    fs.save_version('logs', old, 'Edit scores: T1059.001: detection -1 -> 3')
    assert wz.needs_generation(fs, 'logs', 'logs', head) == 'changed'
    client.post(f'/assess/{aid}/logs', data={'file': 'logs'})
    assert score_saves.auto_visibility(fs.read('logs')) == score_saves.auto_visibility(new)


def test_the_expert_editor_keeps_what_was_typed(client, opened):
    page = client.get('/techniques/logs?q=T1059.001').text
    fields = form_fields(page, 'tech-form')
    other = list(fields)
    other = set_field(other, 't-0-d-0-score', '2')
    client.post('/techniques/logs', data=as_dict(other))
    fields = set_field(fields, 't-0-d-0-score', '5')
    r = client.post('/techniques/logs', data=as_dict(fields))
    assert (
        r.status_code == 409
        and dict(form_fields(r.text, 'tech-form'))['t-0-d-0-score'] == '5'
        and _det('T1059.001') == 2
    )


def test_the_file_lock_is_free_again(data_dir):
    s = common.S()
    with repo.data_lock(s), repo.data_lock(s):
        pass
    with open(os.path.join(s.pending, 'data.lock')) as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    assert FIXTURES
