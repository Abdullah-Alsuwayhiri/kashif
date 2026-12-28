"""Kashif has no login: requests that another web site makes through the user's browser are refused."""

from kashif.web import guard


def test_host_names():
    for ok in ('127.0.0.1:8000', 'localhost:8000', '[::1]:8000', '10.1.2.3', 'kashif:8000', 'testserver'):
        assert guard.host_ok(ok), ok
    for bad in ('evil.example', 'rebind.attacker.net:8000', '', None):
        assert not guard.host_ok(bad), bad


def test_allowed_host_names_from_the_environment(monkeypatch):
    monkeypatch.setenv('KASHIF_ALLOWED_HOSTS', 'kashif.corp.example, soc-tools.example')
    assert guard.host_ok('kashif.corp.example:8000') and not guard.host_ok('other.corp.example')


def test_a_page_on_another_site_cannot_change_or_read_anything(client):
    assert client.get('/', headers={'Host': 'rebind.attacker.net'}).status_code == 400
    r = client.post(
        '/assess/new/build',
        data={'group_name': 'x', 'technique': ['T1566.001']},
        headers={'Origin': 'https://evil.example'},
        follow_redirects=False,
    )
    assert r.status_code == 403 and 'another web site' in r.text
    assert client.post('/sample/load', headers={'Origin': 'null'}, follow_redirects=False).status_code == 403
    # Kashif's own pages and command-line tools still work
    own = client.post(
        '/assess/new/build',
        data={'group_name': 'x', 'technique': ['T1566.001']},
        headers={'Origin': 'http://testserver'},
        follow_redirects=False,
    )
    assert own.status_code == 303
    assert (
        client.get('/', headers={'Origin': 'https://evil.example'}).status_code == 200
    )  # reading needs no Origin check


def test_only_navigator_may_load_run_files_from_a_browser_page(client):
    r = client.post('/assess/new/build', data={'group_name': 'y', 'technique': ['T1566.001']}, follow_redirects=False)
    assert r.status_code == 303
    raw = client.get('/runs/nope/raw/output/x.json', headers={'Origin': 'https://evil.example'})
    assert 'access-control-allow-origin' not in raw.headers


def test_fastapi_telemetry_is_off():
    from kashif.main import app

    assert not any(app._telemetry[k] for k in ('auto_configure', 'tracing', 'metrics', 'logs'))
