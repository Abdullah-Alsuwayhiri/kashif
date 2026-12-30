"""A plugin runs in a process of its own, with limits (services/ext/runner.py and child.py). Kashif goes on whatever it does. The plugins
are toys (tests/plugins)."""

import glob
import json
import logging
import os
import socket
import tempfile
import threading
import time
import types

import pytest

from kashif.services.ext import child, registry, runner

TOYS = os.path.join(os.path.dirname(__file__), 'plugins')
RULES = {'rules': {'data': '1.0', 'sets': []}}
left = lambda: set(glob.glob(os.path.join(tempfile.gettempdir(), runner.PREFIX + '*')))


def toy(name):
    return registry.one(os.path.join(TOYS, name))


def stopped(name, params=None, data_folder=''):
    with pytest.raises(runner.Stopped) as e:
        runner.run(toy(name), params or {}, RULES, data_folder)
    return e.value


@pytest.fixture(autouse=True)
def _nothing_is_left(monkeypatch, tmp_path):
    """After each run the work folder is gone."""
    monkeypatch.setattr(tempfile, 'tempdir', str(tmp_path / 'work'))
    os.mkdir(tmp_path / 'work')
    yield
    assert not left()


def test_one_that_works_gives_its_answer():
    got = runner.run(toy('works'), {'a': 1}, RULES)
    texts = [b['text'] for b in got.doc['sections'][0]['blocks']]
    assert got.doc['title'] == 'It works' and texts == ['rules', "{'a': 1}"]
    assert got.seconds > 0 and got.waited < 1


@pytest.mark.parametrize(
    'name, kind, says',
    [
        ('crashes', 'crashed', 'stopped with an error'),
        ('never-ends', 'timeout', 'did not finish in 2 seconds'),
        ('sleeps', 'timeout', 'did not finish in 2 seconds'),
        ('eats-memory', 'too_much', 'more than 512 MB of memory'),
        ('writes-much', 'too_much', 'wrote more than 5 MB'),
        ('needs-a-package', 'crashed', 'stopped with an error'),
        ('gives-nothing', 'bad_response', 'wrote no file'),
        ('not-json', 'bad_response', 'not valid JSON'),
        ('says-no', 'said_no', 'says: There are no rules yet.'),
    ],
)
def test_what_goes_wrong_has_a_sentence(name, kind, says):
    start = time.monotonic()
    e = stopped(name)
    assert e.kind == kind and says in str(e) and time.monotonic() - start < 15
    if name == 'needs-a-package':
        assert "No module named 'yaml'" in e.printed


def test_a_large_answer_is_not_read(monkeypatch):
    """Also when the plugin hides that its file became too large."""
    never = types.SimpleNamespace(dump=json.dump, load=lambda f: pytest.fail('it was read'))
    monkeypatch.setattr(runner, 'json', never)
    assert stopped('writes-much').kind == stopped('writes-much-and-hides-it').kind == 'too_much'


def test_no_connection_is_opened():
    with socket.create_server(('127.0.0.1', 0)) as server:
        server.settimeout(1)
        e = stopped('opens-a-socket', {'port': server.getsockname()[1]})
        assert e.kind == 'blocked' and 'open a network connection' in str(e)
        with pytest.raises(TimeoutError):
            server.accept()


def test_no_program_is_started(tmp_path):
    e = stopped('starts-a-process', {'path': str(tmp_path / 'marker')})
    assert e.kind == 'blocked' and 'start another program' in str(e) and not (tmp_path / 'marker').exists()


@pytest.mark.parametrize('name', ['writes-outside', 'deletes-outside'])
def test_no_file_of_anybody_else_is_changed(tmp_path, name):
    mine = tmp_path / 'rules.yaml'
    mine.write_text('mine')
    e = stopped(name, {'path': str(mine)})
    assert e.kind == 'blocked' and 'write or change a file' in str(e) and mine.read_text() == 'mine'


def test_the_data_folder_cannot_be_read(tmp_path):
    (tmp_path / 'data').mkdir()
    (tmp_path / 'data' / 'rules.yaml').write_text('a-private-search')
    where = {'path': str(tmp_path / 'data' / 'rules.yaml')}
    e = stopped('reads-the-data-folder', where, str(tmp_path / 'data'))
    assert e.kind == 'blocked' and 'data folder' in str(e) and 'a-private-search' not in e.printed


def test_what_it_prints_is_on_its_page_and_in_no_log(caplog):
    with caplog.at_level(logging.DEBUG):
        e = stopped('prints')
    assert 'the-marker-it-printed' in e.printed and 'and-the-marker-of-its-error' in e.printed
    assert 'marker' not in caplog.text and 'marker' not in str(e)
    assert [r.getMessage().rsplit(',', 1)[0] for r in caplog.records if r.name == 'kashif'] == [
        'Plugin prints: crashed'
    ]


def test_two_run_and_the_third_waits_and_says_so():
    got, most, now = [], [0], [0]
    real = runner._process

    def counted(*a):
        now[0] += 1
        most[0] = max(most[0], now[0])
        try:
            return real(*a)
        finally:
            now[0] -= 1

    with pytest.MonkeyPatch.context() as m:
        m.setattr(runner, '_process', counted)
        threads = [
            threading.Thread(target=lambda: got.append(runner.run(toy('takes-a-moment'), {}, RULES))) for _ in range(3)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    waited = sorted(x.waited for x in got)
    assert len(got) == 3 and most == [2] and waited[1] < 1 < waited[2]


def test_after_a_minute_the_third_gives_up(monkeypatch):
    monkeypatch.setattr(runner, 'WAIT', 0.1)
    held = [runner._turns.acquire() for _ in range(runner.AT_ONCE)]
    try:
        e = stopped('works')
    finally:
        for _ in held:
            runner._turns.release()
    assert e.kind == 'busy' and 'Try again' in str(e)


def test_old_work_folders_are_swept_and_young_ones_stay():
    root = tempfile.gettempdir()
    old, young, other = (os.path.join(root, n) for n in (f'{runner.PREFIX}old', f'{runner.PREFIX}young', 'other'))
    for p in (old, young, other):
        os.mkdir(p)
        os.utime(p, (0, 0) if p != young else None)
    runner.sweep()
    assert not os.path.exists(old) and os.path.exists(young) and os.path.exists(other)
    os.rmdir(young)


def test_the_child_has_no_more_than_the_standard_library():
    with open(child.__file__) as f:
        names = [line.split()[1] for line in f if line.startswith(('import ', 'from '))]
    assert set(names) == {'errno', 'os', 'resource', 'runpy', 'sys'}
