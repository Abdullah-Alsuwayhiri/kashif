"""Lite or Full: which services answer is asked in the background, so a slow name server never holds up a page."""

import os
import threading
import time

import pytest

from kashif import edition

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def network(monkeypatch):
    """The services that answer, and how long a lookup takes. No answer is known at the start."""
    net = {'up': set(), 'takes': 0.0, 'asked': 0}
    for env, _ in edition.SERVICES.values():
        monkeypatch.delenv(env, raising=False)
    known = {k: url for k, (_, url) in edition.SERVICES.items()}

    def reachable(url, timeout=0.4):
        net['asked'] += 1
        time.sleep(net['takes'])
        return any(known[k] == url for k in net['up'])

    monkeypatch.delenv('KASHIF_FEATURES', raising=False)
    monkeypatch.setattr(edition, '_reachable', reachable)
    monkeypatch.setattr(edition, '_cache', {'at': None, 'value': None, 'busy': False})
    monkeypatch.setattr(edition, 'CHECK_EVERY', 0.0)
    yield net
    for t in threading.enumerate():
        if t.name == 'edition':
            t.join(10)


def _until(want, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if edition.features() == want:
            return True
        time.sleep(0.02)
    return False


def test_no_page_waits_for_a_name_server_that_does_not_answer(client, network):
    client.get('/')  # what a first page loads is not what is measured
    network['takes'] = 2.0
    for page in ('/', '/rules', '/datasources', '/assess', '/reports', '/settings'):
        start = time.monotonic()
        assert client.get(page).status_code == 200
        assert time.monotonic() - start < 1.5, page


def test_only_one_check_runs_at_a_time(network):
    network['takes'] = 0.5
    for _ in range(5):
        edition.features()
    assert network['asked'] == 1


def test_full_is_known_on_the_first_page_and_a_stopped_service_is_shown_as_stopped(network):
    network['up'] = set(edition.SERVICES)
    assert edition.info()['key'] == 'full'
    network['up'] = {'pdf', 'navigator'}
    assert _until({'pdf': True, 'navigator': True, 'editor': False})
    network.update(up=set(), takes=0.3)  # also when the lookup of a stopped service is slow
    assert _until(dict.fromkeys(edition.SERVICES, False))
    network.update(up={'pdf'}, takes=0.0)
    assert _until({'pdf': True, 'navigator': False, 'editor': False})


@pytest.mark.parametrize('name', ['docker-compose.yml', 'docker-compose.build.yml'])
def test_unknown_names_are_not_asked_for_outside_this_machine(name):
    path = os.path.join(ROOT, name)
    if not os.path.exists(path):
        pytest.skip('the image has the app folder only')
    with open(path, encoding='utf-8') as f:
        app = f.read().split('\n  kashif:\n')[1].split('\n\n')[0]
    assert '\n    dns: 127.0.0.1\n' in app
