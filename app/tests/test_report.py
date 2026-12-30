"""Report from an assessment run – generated sentences (deterministic), editable sections, visibility
auto + manual override in the report, HTML/PDF export, AI-draft plugin hook (none installed)."""

import html
import os
import re
import subprocess
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from kashif import main
from kashif.services import plugins
from kashif.services import report as rpt
from kashif.services import wizard as wz
from kashif.web import common
from tests.conftest import CORE, DETTECT, FIXTURES
from tests.formparse import as_dict, form_fields, set_field

GOLD = os.path.join(FIXTURES, 'golden', 'assessment')


@pytest.fixture(scope='module')
def env(tmp_path_factory):
    """One data folder + one assessment run for all report tests (a run takes ~2 minutes)."""
    d = tmp_path_factory.mktemp('rep') / 'data'
    d.mkdir()
    old = {k: os.environ.get(k) for k in ('KASHIF_DATA', 'KASHIF_CORE', 'DETTECT_HOME')}
    os.environ.update(KASHIF_DATA=str(d), KASHIF_CORE=CORE, DETTECT_HOME=DETTECT)
    common.BACKGROUND_RUNS = False
    c = TestClient(main.app)
    c.get('/datasources')
    for folder, name, src in (
        ('datasources', 'email-sample', 'ds.yaml'),
        ('threats', 'email-groups', 'groups.yaml'),
        ('techniques', 'email-det', 'techniques.yaml'),
    ):
        (d / folder).mkdir(exist_ok=True)
        (d / folder / f'{name}.yaml').write_text(open(f'{GOLD}/inputs/{src}').read())
    g = ['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-C', str(d)]
    subprocess.run(g + ['add', '.'], check=True)
    subprocess.run(g + ['commit', '-q', '-m', 'inputs'], check=True)
    # one manual visibility override (with reason) so the report must show auto + manual
    f = form_fields(c.get('/techniques/email-det?threat=email-groups').text, 'tech-form')
    i = next(k.split('-')[1] for k, v in f if k.endswith('-id') and v == 'T1566.001')
    f = set_field(set_field(f, f't-{i}-v-0-score', '1'), f't-{i}-v-0-reason', 'Only part of the mail flow is logged')
    assert c.post('/techniques/email-det', data=as_dict(f), follow_redirects=False).status_code == 303
    r = c.post(
        '/assess',
        data={'mode': 'scenario', 'scenario': 'email-groups', 'ds': 'email-sample', 'tech': 'email-det'},
        follow_redirects=False,
    )
    rid = r.headers['location'].rsplit('/', 1)[1]
    r = c.post(
        '/reports/new',
        data={
            'run': rid,
            'name': 'email-report',
            'title': 'Email Security Detection Coverage',
            'author': 'Threat Hunting',
            'date': '2026-12-01',
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, html.unescape(r.text)[-1500:]
    yield c, d, rid
    common.BACKGROUND_RUNS = True
    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def res_of(d, rid):
    import json

    return json.load(open(d / 'runs' / rid / 'output' / 'assessment.json'))


def test_generated_text_deterministic_from_data(env):
    c, d, rid = env
    res = res_of(d, rid)
    a, b = rpt.generated(res), rpt.generated(res)
    assert a == b
    t = res['totals']
    assert f'Average visibility: {t["visibility_pct"]}% of the maximum score.' in a['visibility_lead']
    assert f'Average score: {t["detection_pct"]}% of the maximum (no score counts as 0).' in a['detection_lead']
    vnd = [x['id'] for x in res['techniques'] if x['visibility'] > 0 and x['detection'] <= 0]
    assert vnd and all(x in a['detection_lead'] for x in vnd[:3])
    assert 'Lowest score: ' in a['detection_lead']
    assert 'Scores by hand: 1, with the reason' in a['visibility_lead']
    for bad in (' 1 score were', ' 1 technique lack ', ' 1 technique have ', ' 1 techniques'):
        assert all(bad not in ' ' + x for x in a.values()), bad
    for txt in a.values():
        for tool in rpt.TOOL_NAMES:
            assert tool not in txt, (tool, txt)


def test_report_created_with_generated_sections(env):
    c, d, rid = env
    doc = rpt.load((d / 'reports' / 'email-report.yaml').read_text())
    assert doc['run'] == rid and all(v['source'] == 'generated' for v in doc['texts'].values())
    assert [g['name'] for g in doc['groups']][:2] == [
        'FIN7 (MITRE G0046) - email slice',
        'Wizard Spider (MITRE G0102) - email slice',
    ]
    assert doc['gaps'] and any('no rule' in r['gap'] for r in doc['gaps'])


def test_my_reports_rows(env):
    """Named buttons, a link back to the results, and "Delete" at the far end."""
    c, _, rid = env
    row = lambda: html.unescape(c.get('/reports').text).split('<tbody>')[1].split('</tr>')[0]
    back = lambda: html.unescape(c.get('/reports/email-report').text)
    assert 'id="back-to-results"' not in back()  # made from a run, without a guided assessment
    aid = wz.create(common.S(), 'T', {'kind': 'scenario', 'scenario': 'email-groups'})
    wz.save(common.S(), aid, {**wz.get(common.S(), aid), 'run': rid}, 'x')
    assert re.search(rf'href="/assess/{aid}/results"[^>]*>Result</a>', back())
    assert '>Download</a>' in row() and row().rstrip().endswith('>Delete</a></div></details></div></td>')


def test_preview_layout_numbers_and_override(env):
    c, d, rid = env
    t = html.unescape(c.get('/reports/email-report/preview').text)
    ids = re.findall(r'<section id="(r-[a-z]+)"', t)
    assert ids == [
        'r-purpose',
        'r-threat',
        'r-visibility',
        'r-quality',
        'r-detection',
        'r-gaps',
        'r-maps',  # the three maps stand at the end since 1.2.0
    ]  # TEMPLATE order; what a generated summary says stands on page 1
    drawings = re.findall(r'<svg viewBox=[^>]* aria-label="([^"]*)"', t)  # a tall matrix goes on in a second drawing
    assert len([x for x in drawings if not x.endswith(', continued')]) == 3, drawings  # threat, visibility, detection
    assert t.count('<svg class="qdot"') == 5 * len(
        re.findall(r'<td title=', t)
    )  # the figure of data quality is a table
    res = res_of(d, rid)
    auto = next(x['auto'] for x in res['techniques'] if x['id'] == 'T1566.001')
    assert f'by hand (automatic {auto}): Only part of the mail flow is logged' in t
    assert f'Average visibility: {res["totals"]["visibility_pct"]}%' in t
    for x in res['techniques']:
        assert x['id'] in t
    assert '[DeTT&CT data source]' not in t and '(DeTT&CT)' not in t


def test_edit_reset_groups_gaps_and_versions(env):
    c, d, rid = env
    page = c.get('/reports/email-report').text
    f = form_fields(page, 'report-form')
    f = set_field(f, 'text-purpose', 'Our own purpose sentence.')
    f = set_field(f, 'g-0-who', 'North Korean state group')
    f = set_field(f, 'r-0-remove', 'yes')
    n = len(rpt.load((d / 'reports' / 'email-report.yaml').read_text())['gaps'])
    f = set_field(f, f'r-{n}-gap', 'Proxy without SSL inspection')
    f = set_field(f, f'r-{n}-recommendation', 'Plan SSL inspection for high-risk categories')
    r = c.post('/reports/email-report', data=as_dict(f), follow_redirects=False)
    assert r.status_code == 303
    doc = rpt.load((d / 'reports' / 'email-report.yaml').read_text())
    assert doc['texts']['purpose'] == {'text': 'Our own purpose sentence.', 'source': 'edited'}
    assert doc['groups'][0]['who'] == 'North Korean state group'
    assert len(doc['gaps']) == n and doc['gaps'][-1]['gap'] == 'Proxy without SSL inspection'
    t = html.unescape(c.get('/reports/email-report').text)
    assert 'edited' in t and 'Automatic text' in t
    assert 'Our own purpose sentence.' in html.unescape(c.get('/reports/email-report/preview').text)
    r = c.post('/reports/email-report/reset/purpose', follow_redirects=False)
    doc = rpt.load((d / 'reports' / 'email-report.yaml').read_text())
    assert doc['texts']['purpose']['source'] == 'generated'
    assert len(re.findall(r'download\?rev=', c.get('/reports/email-report').text)) >= 3
    r = c.post('/reports/email-report', data=as_dict(f))  # old base
    assert r.status_code == 409


def test_tool_name_warning_never_changes_text(env):
    c, d, rid = env
    f = form_fields(c.get('/reports/email-report').text, 'report-form')
    f = set_field(f, 'text-purpose', 'Rules run in Splunk.')
    c.post('/reports/email-report', data=as_dict(f))
    t = html.unescape(c.get('/reports/email-report').text)
    assert 'Tool names in the text: Splunk' in t
    assert 'Rules run in Splunk.' in html.unescape(c.get('/reports/email-report/preview').text)


def test_exports(env):
    c, d, rid = env
    r = c.get('/reports/email-report/export.html')
    assert r.headers['content-disposition'] == 'attachment; filename="email-report.html"'
    assert r.text.startswith('<!doctype html>') and '<link rel="stylesheet"' not in r.text  # self-contained
    assert 'Schibsted Grotesk' in r.text and 'base64,' in r.text  # fonts inlined
    assert 'id="report-credit"' not in r.text  # Off by default


def test_pdf_lite_print_page_and_full_pdf_service(env, monkeypatch):
    """Lite: export.pdf opens the print-ready page. Full: the PDF service gets the same self-contained HTML."""
    import http.server
    import threading

    c, d, rid = env
    monkeypatch.setenv('KASHIF_FEATURES', '')
    r = c.get('/reports/email-report/export.pdf', follow_redirects=False)
    assert r.status_code == 303 and r.headers['location'] == '/reports/email-report/print'
    p = c.get('/reports/email-report/print').text
    assert 'id="printbar"' in p and 'window.print()' in p
    assert (
        'id="pdf-link"' in c.get('/reports/email-report').text
        and '/reports/email-report/print' in c.get('/reports/email-report').text
    )
    got = {}

    class Stub(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got['html'] = self.rfile.read(int(self.headers['Content-Length'])).decode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'%PDF-1.4 stub')

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(('127.0.0.1', 0), Stub)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    monkeypatch.setenv('KASHIF_FEATURES', 'pdf')
    monkeypatch.setenv('KASHIF_PDF_URL', f'http://127.0.0.1:{srv.server_port}')
    r = c.get('/reports/email-report/export.pdf')
    assert r.status_code == 200 and r.content.startswith(b'%PDF-') and 'id="report"' in got['html']
    assert r.headers['content-disposition'] == 'attachment; filename="email-report.pdf"'


def test_author_credit_in_report_only_when_enabled(env):
    c, d, rid = env
    assert 'Abdullah Alsuwayhiri' in c.get('/settings').text  # About
    c.post('/settings/reports', data={'author_credit': 'on'})
    assert 'id="report-credit"' in c.get('/reports/email-report/preview').text
    c.post('/settings/reports', data={})
    assert 'id="report-credit"' not in c.get('/reports/email-report/preview').text


def test_ai_hook_off_by_default_and_marks_drafts(env):
    c, d, rid = env
    assert plugins.available() == [] and 'AI draft (' not in c.get('/reports/email-report').text
    assert c.post('/reports/email-report/ai-draft/purpose', data={'plugin': 'x'}).status_code == 404
    seen = {}

    def fake(section, outputs):
        seen['keys'] = sorted(outputs)
        return f'Draft for {section}.'

    plugins.register('local-test', fake)
    try:
        assert 'AI draft (local-test)' in c.get('/reports/email-report').text
        r = c.post('/reports/email-report/ai-draft/purpose', data={'plugin': 'local-test'}, follow_redirects=False)
        assert r.status_code == 303
        assert seen['keys'] == sorted(res_of(d, rid))  # only the run outputs
        doc = rpt.load((d / 'reports' / 'email-report.yaml').read_text())
        assert doc['texts']['purpose']['source'] == 'ai-draft'
        assert '<span class="ai">AI draft</span> Draft for purpose.' in c.get('/reports/email-report/preview').text
        assert 'AI draft – review' in c.get('/reports/email-report').text
    finally:
        plugins._items[plugins.Drafter].clear()


def test_reports_page_and_validation(env):
    c, d, rid = env
    assert 'email-report' in c.get('/reports').text
    r = c.post('/reports/new', data={'run': rid, 'name': 'email-report', 'title': 'x'})
    assert r.status_code == 422 and 'already exists' in r.text
    r = c.post('/reports/new', data={'run': 'nope', 'name': 'r2', 'title': ''})
    assert r.status_code == 422


def test_matrix_text_fits():
    from kashif.services.matrix import svg

    long_sub = 'Average visibility: 42% of the maximum score. 1 of 3 techniques have no visibility. Darker = better.'
    out = svg(
        'Visibility',
        long_sub,
        [{'id': 'T1', 'name': 'X', 'tactic': 'Execution', 'value': 0}],
        [{'value': 0, 'name': 'Forensics / context'}],
        'd',
        5,
        'detection',
    )
    width = int(re.search(r'viewBox="0 0 (\d+) ', out).group(1))
    assert width >= len(long_sub) * 6.4 and width >= 760


def test_the_report_says_what_a_way_is_and_shows_no_empty_table():
    """A table with only the name of the group in it says nothing; "4 of 9 known ways" needs one line of explanation."""
    from kashif.web.common import templates

    source = templates.env.loader.get_source(templates.env, 'report_doc.html')[0]
    between = lambda a, b: source[source.index(a) : source.index(b)]
    show = lambda part, **kw: templates.env.from_string('{% macro t(k) %}{% endmacro %}' + part).render(**kw)
    groups = between('<section id="r-threat">', '{% include "_outside.html" %}')
    of = lambda *found: show(groups, doc={'groups': found})
    empty = of({'name': 'Paper Fox', 'who': '', 'why': '', 'source': 'a report'})
    assert '<table>' not in empty and '<b>Paper Fox</b> (source: a report)' in empty
    assert '<table>' in of({'name': 'Paper Fox', 'who': 'A group', 'why': '', 'source': ''})
    line = between('{% if res.ways and res.ways.reviewed %}<p class="mid" id="r-way">', '</section>\n</section>')
    ways = SimpleNamespace(WAYS=SimpleNamespace(label='Ways', means='One technique can be done in several ways.'))
    assert 'several ways' in show(line, res={'ways': {'reviewed': 3}}, words=ways) and not show(line, res={}).strip()
