"""Kashif never reaches the internet: no page loads anything from outside, and the server only calls the PDF service beside it."""

import http.server
import os
import re
import socket
import threading

import pytest

from kashif.services import pdf_service
from kashif.web import common

from .test_product_identity import crawl

PKG = os.path.dirname(os.path.dirname(pdf_service.__file__))
OUT = r'(?:https?:)?//(?!127\.0\.0\.1|localhost|testserver)[a-z0-9]'
# what a browser loads or sends by itself. A link (<a href>) that the user presses is not in the list.
LOADS = re.compile(
    rf"""<(?!a\b)[a-z]+\b[^>]*?\s(?:src|srcset|poster|action|formaction|data|background|ping)=["\']?\s*{OUT}[^>]*"""
    rf"""|<link\b[^>]*href=["\']?{OUT}[^>]*|url\(["\']?{OUT}[^)]*|@import\s*["\']{OUT}[^;]*"""
    rf"""|(?:fetch|open|sendBeacon|EventSource|WebSocket|importScripts)\(\s*[`"\'][^`"\']*{OUT}[^)]*|<meta[^>]*refresh[^>]*{OUT}[^>]*""",
    re.I,
)
CALLS = re.compile(r'\b(?:urllib\.request|urlopen|http\.client|requests|httpx|aiohttp|smtplib|ftplib|socket)\b')


def files(folder, *endings):
    for at, _, names in os.walk(os.path.join(PKG, folder)):
        yield from (os.path.join(at, n) for n in names if n.endswith(endings))


def test_the_pattern_finds_what_a_browser_loads():
    for bad in (
        '<img src="https://cdn.example/x.png">',
        '<script src=//cdn.example/x.js></script>',
        '<link rel="stylesheet" href="https://fonts.example/css">',
        'a { background:url(https://x.example/y.png) }',
        "fetch('https://x.example/y')",
        '<form method="post" action="https://x.example/">',
    ):
        assert LOADS.search(bad), bad
    for fine in ('<a href="https://attack.mitre.org/">MITRE</a>', '<img src="/static/a.svg">', "fetch('/api/x')"):
        assert not LOADS.search(fine), fine


def test_no_page_loads_anything_from_outside(client, data_dir, monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    called, real = [], socket.socket.connect

    def connect(self, address):
        called.append(address)
        return real(self, address)

    _, pages = crawl(client)
    monkeypatch.setattr(socket.socket, 'connect', connect)
    for url in [*pages, '/rules/review', '/rules/start', '/about', '/no-such-page']:
        found = LOADS.findall(client.get(url).text)
        assert not found, (url, found[:3])
    outside = [a for a in called if isinstance(a, tuple) and a[0] not in ('127.0.0.1', '::1')]
    assert not outside, outside


def test_no_script_style_or_template_loads_anything_from_outside():
    for path in [*files('static', '.js', '.css', '.svg'), *files('templates', '.html')]:
        with open(path, encoding='utf-8') as f:
            assert not (found := LOADS.findall(f.read())), (path, found[:3])


def test_only_two_files_of_the_server_can_open_a_connection():
    """edition.py asks whether the containers beside this one answer; pdf_service.py sends a report to one of them."""
    using = set()
    for path in files('', '.py'):
        with open(path, encoding='utf-8') as f:
            if any(CALLS.search(x) for x in f if re.match(r'\s*(import|from)\b|.*\burlopen\(', x)):
                using.add(os.path.relpath(path, PKG))
    assert using == {'edition.py', 'services/pdf_service.py'}


@pytest.mark.parametrize(
    'url, ip, local',
    [
        ('http://pdf:9000', '172.18.0.4', True),
        ('http://127.0.0.1:9000', '127.0.0.1', True),
        ('http://pdf.example:9000', '93.184.216.34', False),
        ('http://pdf:9000', '0.0.0.0', False),
        ('file:///etc/passwd', '', False),
        ('ftp://pdf/', '10.0.0.1', False),
    ],
)
def test_the_pdf_service_is_on_this_machine_or_beside_it(monkeypatch, url, ip, local):
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **kw: [(2, 1, 6, '', (ip, 9000))])
    assert pdf_service.is_local(url) is local
    if not local:
        monkeypatch.setattr(pdf_service.urllib.request, 'build_opener', lambda *a: pytest.fail('it was called'))
        assert pdf_service.make(url, '<p>report</p>') is None


def test_an_answer_that_points_elsewhere_is_not_followed_and_no_proxy_is_used(monkeypatch):
    seen = []

    class Moves(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(self.path)
            self.send_response(302)
            self.send_header('Location', f'http://127.0.0.1:{self.server.server_port}/elsewhere')
            self.end_headers()

        do_GET = do_POST

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(('127.0.0.1', 0), Moves)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv('http_proxy', 'http://127.0.0.1:9')
    try:
        assert pdf_service.make(f'http://127.0.0.1:{srv.server_port}', '<p>report</p>') is None
    finally:
        srv.shutdown()
    assert seen == ['/pdf']
