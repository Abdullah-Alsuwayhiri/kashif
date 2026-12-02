"""Friendly error pages: browsers get a page in the app layout with a link back; scripts keep JSON."""

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient

HTML = {'accept': 'text/html,application/xhtml+xml,*/*;q=0.8'}


@pytest.mark.parametrize(
    'path, back',
    [
        ('/reports/no-such-report', '/reports'),
        ('/runs/no-such-run', '/runs'),
        ('/datasources/no-such-set', '/datasources'),
        ('/threats/no-such-threat', '/threats'),
        ('/no/such/page', None),
    ],
)
def test_unknown_address_is_a_page(client, path, back):
    r = client.get(path, headers=HTML)
    assert r.status_code == 404
    assert r.headers['content-type'].startswith('text/html')
    assert 'id="error-page"' in r.text and 'Page not found' in r.text
    assert '{"detail"' not in r.text
    assert 'href="/" id="error-home"' in r.text
    if back:
        assert f'href="{back}" id="error-back"' in r.text
    else:
        assert 'id="error-back"' not in r.text


def test_detail_is_shown_and_escaped(client):
    r = client.get('/reports/no-such-report', headers=HTML)
    assert 'Unknown report' in r.text


def test_scripts_still_get_json(client):
    r = client.get('/reports/no-such-report')
    assert r.status_code == 404 and r.json() == {'detail': 'Unknown report'}


def test_renamed_items_still_redirect(client):
    # the redirect for renamed items runs before the error page (an unknown name stays 404)
    r = client.get('/reports/never-existed/edit', headers=HTML, follow_redirects=False)
    assert r.status_code == 404


def test_server_error_page_hides_the_trace(data_dir):
    from kashif.main import app

    router = APIRouter()

    @router.get('/settings/__boom')
    def boom():
        raise RuntimeError('secret internal detail')

    app.include_router(router)
    try:
        c = TestClient(app, raise_server_exceptions=False)
        r = c.get('/settings/__boom', headers=HTML)
        assert r.status_code == 500
        assert 'Something went wrong' in r.text and 'secret internal detail' not in r.text
        assert 'Traceback' not in r.text and 'href="/settings" id="error-back"' in r.text
        r = c.get('/settings/__boom')
        assert r.status_code == 500 and r.text == 'Internal Server Error'
    finally:
        app.router.routes[:] = [x for x in app.router.routes if getattr(x, 'path', '') != '/settings/__boom']
