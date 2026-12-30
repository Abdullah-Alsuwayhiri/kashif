"""A data folder can come from somebody else, and a page of another site can point at Kashif: neither may make it do anything."""

import os
import pickle
import re
import stat
import subprocess
import sys

import pytest

from kashif.engine import runs as runsmod
from kashif.storage.repo import StoreError, git
from kashif.storage.store import Store
from kashif.web import common
from tests.conftest import DETTECT

PAGE = {'accept': 'text/html'}


@pytest.fixture
def store(data_dir):
    st = Store(common.S())
    st.create('one', 'a: 1\n', 'first')
    return st


def program(path, mark):
    path.write_text(f'#!/bin/sh\necho ran >> {mark}\ncat\nexit 0\n')
    path.chmod(0o755)
    return path


# ------------------------------------------------------------------
def test_hooks_and_monitors_of_the_data_folder_never_run(store, data_dir, tmp_path):
    mark, hooks = tmp_path / 'ran', data_dir / '.git' / 'hooks'
    hooks.mkdir(exist_ok=True)
    for h in (
        'pre-commit',
        'commit-msg',
        'prepare-commit-msg',
        'post-commit',
        'post-index-change',
        'reference-transaction',
    ):
        program(hooks / h, mark)
    other = tmp_path / 'other-hooks'
    other.mkdir()
    program(other / 'pre-commit', mark)
    monitor = program(tmp_path / 'monitor', mark)
    with open(data_dir / '.git' / 'config', 'a') as f:
        f.write(
            f'[core]\n\thooksPath = {other}\n\tfsmonitor = {monitor}\n[commit]\n\tgpgSign = true\n[gpg]\n\tprogram = {monitor}\n'
        )
    store.save_version('one', 'a: 2\n', 'second')
    store.history('one')
    assert store.read('one') == 'a: 2\n' and not mark.exists()


@pytest.mark.parametrize(
    'lines',
    [
        '[filter "x"]\n\tclean = {p}\n\tsmudge = {p}\n',
        '[diff "x"]\n\ttextconv = {p}\n',
        '[diff]\n\texternal = {p}\n',
        '[include]\n\tpath = {p}\n',
        '[extensions]\n\tworktreeConfig = true\n',
    ],
)
def test_git_settings_that_start_a_program_stop_the_use_of_the_folder(client, store, data_dir, tmp_path, lines):
    mark = tmp_path / 'ran'
    p = program(tmp_path / 'program', mark)
    (data_dir / '.gitattributes').write_text('* filter=x diff=x\n')
    with open(data_dir / '.git' / 'config', 'a') as f:
        f.write(lines.format(p=p))
    with pytest.raises(StoreError, match='can start a program'):
        store.save_version('one', 'a: 2\n', 'second')
    with pytest.raises(StoreError):
        git(common.S(), 'log')
    assert not mark.exists() and (data_dir / store.rel('one')).read_text() == 'a: 1\n'


def test_the_page_says_which_setting_it_is(client, data_dir):
    from tests.test_limits import make_file

    make_file('logs', [('machines', ['Windows'])], ['Process Creation'])
    assert client.get('/datasources/logs').status_code == 200
    with open(data_dir / '.git' / 'config', 'a') as f:
        f.write('[filter "x"]\n\tclean = something\n')
    r = client.get('/datasources/logs', headers=PAGE)
    assert r.status_code == 503 and 'filter.x.clean' in r.text and 'id="error-page"' in r.text


def test_ordinary_git_settings_are_fine(store, data_dir):
    with open(data_dir / '.git' / 'config', 'a') as f:
        f.write('[remote "backup"]\n\turl = /somewhere\n[user]\n\tname = Someone\n[color]\n\tui = auto\n')
    assert store.save_version('one', 'a: 2\n', 'second')


def test_the_settings_of_the_machine_do_not_matter(store, tmp_path, monkeypatch):
    """Signed commits in the user's own git settings stopped every save outside Docker."""
    (tmp_path / 'global').write_text('[commit]\n\tgpgSign = true\n[gpg]\n\tprogram = /bin/false\n')
    monkeypatch.setenv('GIT_CONFIG_GLOBAL', str(tmp_path / 'global'))
    assert store.save_version('one', 'a: 2\n', 'second')


def test_pickles_are_not_kept_in_the_data_folder(data_dir, monkeypatch, tmp_path):
    monkeypatch.delenv('KASHIF_ATTACK_CACHE', raising=False)
    monkeypatch.setenv('XDG_CACHE_HOME', str(tmp_path / 'home-cache'))
    assert not os.path.realpath(common.S().attack_cache).startswith(os.path.realpath(data_dir) + os.sep)


class Bad:
    def __reduce__(self):
        return (os.system, (f'touch {self.mark}',))


def test_a_pickle_that_somebody_else_could_write_is_not_read(tmp_path):
    from kashif.engine.dettect_fast import ours

    cache, stix = tmp_path / 'cache', tmp_path / 'stix'
    stix.mkdir()
    code = (
        'import runpy, sys, pickle, hashlib, os\n'
        f'sys.argv = ["x", {DETTECT!r}, {str(cache)!r}, "--kashif-warm", {str(stix)!r}]\n'
        f'runpy.run_path({runsmod.FAST!r}, run_name="__main__")\n'
    )
    env = {**os.environ, 'DeTTECT_DOCKER_CONTAINER': '1'}
    subprocess.run([sys.executable, '-c', code], cwd=tmp_path, env=env, capture_output=True, timeout=100)
    assert cache.exists() and stat.S_IMODE(cache.stat().st_mode) == 0o700
    f = cache / 'x.pickle'
    bad = Bad()
    bad.mark = tmp_path / 'ran'
    f.write_bytes(pickle.dumps(bad))
    f.chmod(0o666)
    assert not ours(str(f))
    f.chmod(0o600)
    assert ours(str(f))
    (tmp_path / 'link').symlink_to(f)
    assert not ours(str(tmp_path / 'link')) and not ours(str(tmp_path / 'none'))


# ------------------------------------------------------------------
def test_every_answer_has_the_security_headers(client):
    for url in ('/', '/rules', '/settings', '/static/kashif.css', '/healthz', '/nothing', '/assess/none/results'):
        h = client.get(url, headers=PAGE).headers
        assert h['content-security-policy'] == "frame-ancestors 'self'" and h['x-frame-options'] == 'SAMEORIGIN', url
        assert h['x-content-type-options'] == 'nosniff' and h['referrer-policy'] == 'same-origin', url
    assert client.get('/', headers={'host': 'other.example'}).headers['x-frame-options'] == 'SAMEORIGIN'


# ------------------------------------------------------------------
def test_the_navigator_may_read_its_layers_and_nothing_else(client, data_dir):
    run = runsmod.Run.create(common.S(), 'coverage', 'x', {})
    files = (
        'output/navigator/visibility.json',
        'output/assessment.json',
        'inputs/rules.yaml',
        'output/navigator/notes.txt',
    )
    for f in files:
        os.makedirs(os.path.dirname(os.path.join(run.dir, f)), exist_ok=True)
        with open(os.path.join(run.dir, f), 'w') as fh:
            fh.write('{}')
    ask = lambda f: client.get(f'/runs/{run.id}/raw/{f}', headers={'Origin': 'http://testserver:4200'})
    allowed = [f for f in files if ask(f).headers.get('access-control-allow-origin')]
    assert allowed == ['output/navigator/visibility.json'] and all(ask(f).status_code == 200 for f in files)
    around = ask('output/navigator/../assessment.json')
    assert 'access-control-allow-origin' not in around.headers


# ------------------------------------------------------------------
def test_a_change_from_another_site_is_refused_without_origin_too(client):
    post = lambda **h: client.post('/settings/reports', data={'author_credit': 'x'}, headers=h, follow_redirects=False)
    assert post(**{'sec-fetch-site': 'cross-site'}).status_code == 403
    assert post(**{'sec-fetch-site': 'same-origin'}).status_code == 303
    assert post().status_code == 303  # command-line tools send neither
    assert client.get('/', headers={'sec-fetch-site': 'cross-site'}).status_code == 200  # a link from elsewhere
    assert re.search('another web site', post(**{'sec-fetch-site': 'cross-site'}).text)
