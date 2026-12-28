"""Large, damaged and hostile input: each page says what was wrong and what the limit is, and the other pages keep working."""

import html
import io
import json
import os
import re
import threading
import time
import zipfile

import pytest

from kashif.services import datasources as dsf
from kashif.storage.store import Store
from kashif.web import common
from tests.conftest import CORE
from tests.formparse import form_fields

NS = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
PAGE = {'accept': 'text/html'}
said = lambda r: ' '.join(re.sub(r'<[^>]+>', ' ', html.unescape(r.text)).split())


@pytest.fixture
def settings(data_dir):
    return common.S()


def make_file(name, systems, names):
    doc = dsf.build(name, list(names), [{'name': n, 'platforms': p} for n, p in systems], quality=1)
    Store(common.S()).create(name, dsf.dump(doc), 'test')


def xlsx(rows, workbook=f'<workbook {NS}><sheets><sheet/></sheets></workbook>'):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('xl/workbook.xml', workbook)
        z.writestr('xl/worksheets/sheet1.xml', f'<worksheet {NS}><sheetData>{rows}</sheetData></worksheet>')
    return b.getvalue()


def upload(client, name, data, url='/rules/upload'):
    return client.post(url, files={'file': (name, data)}, headers=PAGE, follow_redirects=False)


# ------------------------------------------------------------------
def test_a_page_with_ten_groups_and_all_their_log_sources_is_saved(client, data_dir):
    names = [f'group-{chr(97 + i) * 3}' for i in range(10)]
    from kashif.engine.core import Catalogue

    official = Catalogue(CORE).names_for_platforms({'Windows'})
    make_file('large', [(n, ['Windows']) for n in names], official)
    page = client.get('/datasources/large').text
    form = form_fields(page, 'entries-form')
    fields = list(form) + [(f'extra-{i}', 'x') for i in range(max(0, 1305 - len(form)))]
    assert len(fields) >= 1305
    import urllib.parse

    r = client.post(
        '/datasources/large/entries',
        content=urllib.parse.urlencode(fields),
        headers={'content-type': 'application/x-www-form-urlencoded', **PAGE},
        follow_redirects=False,
    )
    assert r.status_code == 303, said(r)[:300]


def test_scores_of_200_techniques_for_ten_groups_are_read(client):
    """Every page reads its form in one place: 200 techniques x 10 groups x 5 fields."""
    fields = {
        f't-{i}-d-{g}-{k}': '1' for i in range(200) for g in range(10) for k in ('score', 'rule', 'note', 'on', 'was')
    }
    assert len(fields) == 10_000
    for url in ('/rules/save', '/techniques/none', '/assess/none/detection', '/reports/none', '/rules/ways/none/save'):
        r = client.post(url, data=fields, headers=PAGE, follow_redirects=False)
        assert r.status_code != 400 and 'Too many' not in r.text, url


def test_more_fields_than_the_limit_are_refused_with_a_page(client):
    r = client.post(
        '/datasources/new',
        content='&'.join(['a=1'] * 100_001),
        headers={'content-type': 'application/x-www-form-urlencoded', **PAGE},
    )
    assert r.status_code == 413 and 'more than 100,000 fields' in said(r) and 'id="error-page"' in r.text


# ------------------------------------------------------------------
SIMILAR = [('hq-workstations', ['Windows']), ('branch-workstations', ['Windows'])]


def test_similar_group_names_are_a_warning_with_both_names(client, data_dir):
    make_file('two', SIMILAR, ['Process Creation'])
    page = said(client.get('/datasources/two'))
    assert 'look very alike: hq-workstations, branch-workstations' in page
    make_file('one', [('hq-workstations', ['Windows']), ('servers', ['Windows'])], ['Process Creation'])
    assert 'look very alike' not in said(client.get('/datasources/one'))


def test_a_technique_file_with_similar_groups_is_not_refused(settings):
    from kashif.engine import dettect
    from kashif.services import techfiles as tf

    score = lambda n: (
        f"      - applicable_to: ['{n}']\n        location: ['']\n        comment: ''\n        score_logbook:\n"
        "          - date: 2026-01-01\n            score: 1\n            comment: ''\n"
    )
    text = (
        'version: 1.2\nfile_type: technique-administration\nname: x\ndomain: enterprise-attack\nplatform: [Windows]\n'
        'techniques:\n  - technique_id: T1059\n    technique_name: Command and Scripting Interpreter\n    detection:\n'
        + ''.join(score(n) for n, _ in SIMILAR)
        + '    visibility:\n'
        + ''.join(score(n).replace("        location: ['']\n", '') for n, _ in SIMILAR)
    )
    h = tf.health(settings, text)
    assert h.ok, h.raw
    assert len(h.warnings) == 1 and 'branch-workstations, hq-workstations' in h.warnings[0]
    assert not dettect.failed(0, h.raw) and dettect.failed(1, '') and dettect.failed(0, '[!] is NOT a list')


# ------------------------------------------------------------------
BOMB = 'a0: &a0 [x,x,x,x,x,x,x,x,x,x]\n' + ''.join(
    f'a{i}: &a{i} [{",".join([f"*a{i - 1}"] * 10)}]\n' for i in range(1, 25)
)


def test_a_file_that_grows_without_end_is_refused_and_plain_aliases_are_not(client, data_dir):
    head = 'version: 1.1\nfile_type: data-source-administration\nname: x\n'
    for text in (head + BOMB, head + 'x: &x [*x]\n', '[' * 200_000):
        t0 = time.monotonic()
        r = upload(client, 'bomb.yaml', text, '/datasources/upload')
        assert r.status_code == 422 and time.monotonic() - t0 < 5
        assert re.search(r'limit|contains itself', said(r))
    make_file('plain', [('all-machines', ['Windows'])], ['Process Creation', 'File Creation'])
    text = (data_dir / 'datasources' / 'plain.yaml').read_text()
    parts = iter(('[&who all]', '[*who]'))
    text, k = re.subn(r'applicable_to:\n\s+- all(?=\n)', lambda m: f'applicable_to: {next(parts)}', text)
    assert k == 2, text
    r = upload(client, 'aliased.yaml', text, '/datasources/upload')
    assert r.status_code == 303, said(r)[:500]


def test_an_edited_file_with_shared_parts_is_written_without_aliases():
    from kashif.services import editing

    text = 'systems:\n  - applicable_to: a\n    platform: &p [Windows]\n  - applicable_to: b\n    platform: *p\ndata_sources: []\n'
    out, _ = editing.edit(
        text,
        systems=[
            {'orig': 'a', 'name': 'c', 'platforms': ['Windows']},
            {'orig': 'b', 'name': 'b', 'platforms': ['Windows']},
        ],
    )
    assert '&' not in out and '*' not in out and out.count('Windows') == 2


# ------------------------------------------------------------------
def test_damaged_excel_files_get_a_sentence(client):
    broken = {
        'place': xlsx('<row><c r="1A"><v>2</v></c></row>'),
        'no-sheets': xlsx('', f'<workbook {NS}/>'),
        'no-strings': xlsx('<row><c r="A1" t="s"><v>2</v></c></row>'),
        'empty-string': xlsx('<row><c r="A1" t="s"><v/></c></row>'),
        'cut': xlsx('<row/>')[:200],
    }
    for name, data in broken.items():
        r = upload(client, f'{name}.xlsx', data)
        assert r.status_code == 422 and 'damaged' in said(r), name


def test_a_cell_without_its_place_follows_the_one_before():
    from kashif.services import myrules

    assert myrules.xlsx_table(xlsx('<row><c><v>1</v></c><c r="C1"><v>3</v></c><c><v>4</v></c></row>')) == [
        ['1', '', '3', '4']
    ]


def test_an_excel_file_larger_than_it_looks_is_refused_before_it_is_read(client):
    row = '<row r="1"><c r="A1"><v>1</v></c></row>'
    for data, limit in ((xlsx(row * 2_000_000), '64 MB'), (xlsx(row * 60_000), '50,000 rows')):
        assert len(data) < 1024 * 1024
        t0 = time.monotonic()
        r = upload(client, 'big.xlsx', data)
        assert r.status_code == 422 and limit in said(r) and time.monotonic() - t0 < 10
    assert '50,000 rows' in said(upload(client, 'big.csv', b'a\n' * 60_000))
    assert 'could not be read as a CSV table' in said(
        upload(client, 'odd.csv', b'name,techniques,score\n"' + b'x' * 200_000)
    )


# ------------------------------------------------------------------
def pdf(content: bytes) -> bytes:
    from pypdf import PdfWriter
    from pypdf.generic import DictionaryObject, NameObject, StreamObject

    w = PdfWriter()
    page, s = w.add_blank_page(300, 300), StreamObject()
    s._data = content
    page[NameObject('/Contents')] = w._add_object(s.flate_encode())
    name = NameObject
    font = {'/Type': '/Font', '/Subtype': '/Type1', '/BaseFont': '/Helvetica'}
    font = DictionaryObject({name(k): name(v) for k, v in font.items()})
    page[name('/Resources')] = DictionaryObject({name('/Font'): DictionaryObject({name('/F1'): font})})
    b = io.BytesIO()
    w.write(b)
    return b.getvalue()


def test_a_pdf_is_read_in_a_process_of_its_own_with_limits(monkeypatch):
    from kashif.services import cti

    good = pdf(b'BT /F1 12 Tf 72 200 Td (The group used T1566.001 to get in. ' + b'More text. ' * 40 + b') Tj ET')
    assert 'T1566.001' in cti.pdf_text(good)
    big = pdf(b'BT /F1 12 Tf ' + b'1 0 0 1 72 200 Tm (a) Tj ' * 2_300_000 + b'ET')
    assert len(big) < 1024 * 1024
    monkeypatch.setattr(cti, 'PDF_SECONDS', 5, raising=False)
    t0 = time.monotonic()
    with pytest.raises(cti.Unreadable, match='limits'):
        cti.pdf_text(big)
    assert time.monotonic() - t0 < 10


# ------------------------------------------------------------------
def test_other_pages_answer_while_a_large_report_is_read(client, monkeypatch):
    from kashif.services import cti

    inside, go = threading.Event(), threading.Event()
    real = cti.extract
    monkeypatch.setattr(cti, 'extract', lambda *a: (inside.set(), go.wait(20), real(*a))[2])
    with client:  # one event loop for both requests, as in the running app
        out = {}
        send = lambda: out.update(r=client.post('/assess/new/report', data={'text': 'T1059 was used'}, headers=PAGE))
        t = threading.Thread(target=send)
        t.start()
        assert inside.wait(20)
        timer = threading.Timer(10, go.set)  # so that a page that waits gets its answer in the end
        timer.start()
        t0 = time.monotonic()
        assert client.get('/threats').status_code == 200
        waited = time.monotonic() - t0
        timer.cancel()
        go.set()
        t.join()
    assert waited < 8 and out['r'].status_code == 200


def test_no_page_function_runs_on_the_event_loop():
    import inspect

    from fastapi.routing import APIRoute

    from kashif import main

    pages = [r for x in main.ROUTERS for r in x.router.routes if isinstance(r, APIRoute)]
    assert len(pages) > 100
    assert not [r.path for r in pages if inspect.iscoroutinefunction(r.endpoint)]


def test_a_report_with_too_much_text_is_refused_with_the_limit(client):
    r = client.post('/assess/new/report', data={'text': 'x' * (10 * 1024 * 1024 + 1)}, headers=PAGE)
    assert r.status_code == 422 and '10 million characters' in said(r)


# ------------------------------------------------------------------
def test_errors_are_pages_with_a_way_back(client):
    cases = [
        client.get('/nothing-here', headers=PAGE),
        client.get('/assess/no-such-assessment/results', headers=PAGE),
        client.post('/rules/upload', headers=PAGE),
        client.post('/assess/new/report', data={'text': 'x' * (30 * 1024 * 1024 + 10)}, headers=PAGE),
    ]
    assert [r.status_code for r in cases] == [404, 404, 422, 413]
    for r in cases:
        assert 'id="error-page"' in r.text and 'id="error-home"' in r.text
    assert 'Choose a file first' in cases[2].text and '30 MB' in cases[3].text


# ------------------------------------------------------------------
def test_a_plugin_that_fails_is_named(client, data_dir, monkeypatch):
    from kashif.services import plugins
    from kashif.web import reports

    def broken(section, outputs):
        raise RuntimeError('no licence key')

    monkeypatch.setitem(plugins._items[plugins.Drafter], 'acme', plugins.Drafter('acme', broken))
    monkeypatch.setattr(reports, '_require_report', lambda n: None)
    monkeypatch.setattr(reports, '_report_ctx', lambda n: {'res': {}})
    monkeypatch.setattr(reports.rpt, 'load', lambda t: {'texts': {}})
    monkeypatch.setattr(reports, 'rstore', lambda: type('R', (), {'read': lambda s, n: ''})())
    r = client.post('/reports/x/ai-draft/summary', data={'plugin': 'acme'}, headers=PAGE)
    assert r.status_code == 502 and 'The plugin “acme” failed' in said(r) and 'no licence key' in said(r)


# ------------------------------------------------------------------
def test_a_name_that_breaks_the_layer_is_refused_when_it_is_typed(client, cat):
    new = {'name': 'bad-one', 'group_name': 'APT {x}', 'technique': ['T1059']}
    r = client.post('/threats/save', data=new, headers=PAGE)
    assert r.status_code == 422 and 'has a "}" in it' in said(r)
    r = client.post('/assess/new/build', data={'group_name': 'APT}', 'technique': ['T1059']}, headers=PAGE)
    assert r.status_code == 422 and 'has a "}" in it' in said(r)
    from kashif.services import editing

    assert (
        'has a "}" in its name'
        in editing.check_systems([{'name': 'srv}', 'platforms': ['Windows'], 'orig': ''}], cat)[0]
    )


def test_a_layer_with_a_line_break_inside_a_name_is_still_read(settings):
    from kashif.engine import runs

    run = runs.Run.create(settings, 'coverage', 'x', {})
    os.makedirs(os.path.join(run.dir, 'output', 'navigator'), exist_ok=True)
    with open(os.path.join(run.dir, 'output', 'threat.json'), 'w') as f:
        f.write('{"name": "Attack", "description": "APT},\nOther", "techniques": []}')
    dst = run.navigator_copy('output/threat.json', 'threat.json')
    assert json.load(open(os.path.join(run.dir, dst)))['description'] == 'APT},\nOther'


# ------------------------------------------------------------------
def test_an_upload_is_stopped_at_the_limit(client):
    got = {'n': 0}

    def body():
        yield b'--b\r\nContent-Disposition: form-data; name="file"; filename="a.yaml"\r\n\r\n'
        for _ in range(400):
            got['n'] += 1
            yield b'x' * (1024 * 1024)

    import asyncio

    from kashif.main import app

    sent, chunks = [], body()

    async def receive():
        return {'type': 'http.request', 'body': next(chunks), 'more_body': True}

    async def send(m):
        sent.append(m)

    scope = {
        'type': 'http', 'http_version': '1.1', 'method': 'POST', 'path': '/datasources/upload', 'raw_path': b'/datasources/upload',
        'query_string': b'', 'root_path': '', 'scheme': 'http', 'server': ('localhost', 80), 'client': ('127.0.0.1', 1), 'app': app,
        'headers': [(b'host', b'localhost'), (b'accept', b'text/html'), (b'content-type', b'multipart/form-data; boundary=b')],
    }  # fmt: skip
    asyncio.run(app(scope, receive, send))
    assert sent[0]['status'] == 413 and got['n'] <= 8
    assert b'larger than 6 MB' in b''.join(m.get('body', b'') for m in sent[1:])


# ------------------------------------------------------------------
@pytest.mark.parametrize('text', ['{', '[]', 'sources: 5\n', 'sources: [{files: [{path: 1}]}]\n', '\x00\x01'])
def test_damaged_reference_data_is_said_with_the_repair(client, settings, tmp_path, monkeypatch, text):
    from kashif.web import common, home
    from kashif.web import settings as settings_page

    core = tmp_path / 'core'
    core.mkdir()
    for n in os.listdir(CORE):
        (core / n).symlink_to(os.path.join(CORE, n))
    (core / 'manifest.yaml').unlink()
    (core / 'manifest.yaml').write_text(text)
    import dataclasses

    damaged = dataclasses.replace(settings, core=str(core))
    for m in (common, home, settings_page):
        monkeypatch.setattr(m, 'S', lambda: damaged)
    for url in ('/', '/settings'):
        r = client.get(url, headers=PAGE)
        assert (
            r.status_code == 200 and 'The reference data is damaged' in said(r) and 'docker compose pull' in said(r)
        ), url
    r = client.get('/healthz')
    assert r.status_code == 500 and 'manifest.yaml' in r.text


# ------------------------------------------------------------------
def test_an_old_report_says_that_the_assessment_was_run_again(client, settings, monkeypatch):
    from kashif.engine import runs
    from kashif.web import reports

    old = runs.Run.create(settings, 'assessment', 'x', {'assessment': 'a1'})
    now = {'run': old.id}
    monkeypatch.setattr(reports.wz, 'get', lambda s, aid: now if aid == 'a1' else None)
    assert reports._newer({'run': old.id}) is None
    now['run'] = 'another-run'
    assert reports._newer({'run': old.id}) == {'id': 'a1', 'run': 'another-run'}
    assert reports._newer({'run': 'gone'}) is None
