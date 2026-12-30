"""Page 1 of a report, the decision a person writes or takes, reports of 1.1.0, and that no part of the report of 1.1.0 is gone."""

import html
import re

import pytest

from kashif.engine.runs import Run
from kashif.services import assessment as asm
from kashif.services import report as rpt
from kashif.services import rulesets, states, threatmap, wizard
from kashif.web import common

from .conftest import CORE
from .formparse import as_dict, form_fields, set_field
from .shown import said, shown
from .test_numbers import WS, _wait, assessed, logs, rule  # noqa: F401
from .test_results_page import KIOSK, SRV, many


@pytest.fixture()
def made(client):
    """A report of 40 techniques on three machine groups; the logs leave some in the dark."""
    ws, srv = ['workstations'], ['servers']
    logs([WS, SRV, KIOSK], {'Process Creation': ws + srv, 'File Modification': ws, 'Script Execution': ws})
    ids = many(40)
    rulesets.save(common.S(), [rule(f'R{i}', t, i % 5) for i, t in enumerate(ids[::3])], 'x')
    aid, run, res = assessed(client, ids)
    name = client.post(f'/assess/{aid}/report', follow_redirects=False).headers['location'].rsplit('/', 1)[1]
    return aid, run, res, name


def saved(name):
    return rpt.load(common.rstore().read(name))


def sheet(client, name, what='preview'):
    page = client.get(f'/reports/{name}/{what}')
    assert page.status_code == 200
    return page.text.split('<main id="report"')[1].split('</main>')[0]


def test_page_1_says_the_numbers_of_the_result(client, made):
    aid, run, res, name = made
    result, page = client.get(f'/assess/{aid}/results'), client.get(f'/reports/{name}/preview')
    view, rules = threatmap.of_run(CORE, run, res)
    n = states.count(c.state for c in threatmap.cells(CORE, view, rules, saved=True))
    assert n['dark'] and n['watch']
    assert int(shown(result, 'well')) + int(shown(result, 'little')) == n['you_see']
    assert shown(result, 'techniques') == shown(page, 'techniques') == '40'
    for k in ('well', 'little', 'dark', 'with_rule'):
        assert shown(page, k) == shown(result, k) == str(n[k])
    for k in ('avg_visibility', 'avg_detection'):
        assert shown(page, k) == shown(result, k)
    first = sheet(client, name).split('id="every-technique"')[0]
    assert 'No rule was tested.' in said(first)
    assert len(re.findall(r'<tr><td><b>\d</b></td>', first)) <= 3


def test_an_empty_decision_is_not_printed_and_only_a_person_fills_it(client, made):
    _, run, res, name = made
    assert not saved(name).get('decision')
    for what in ('preview', 'print', 'export.html'):
        assert 'Decision needed' not in sheet(client, name, what), what
    page = client.get(f'/reports/{name}').text
    offer = html.unescape(re.search(r'id="suggestion">.*?<p class="lines">(.*?)</p>', page, re.S)[1])
    view, rules = threatmap.of_run(CORE, run, res)
    dark = threatmap.first_dark(CORE, threatmap.cells(CORE, view, rules, saved=True))
    first, why = offer.split('\n')
    assert first == f'Approve collecting the log {rpt.clean_ds(dark["log"])}.'
    assert why.startswith(f'{dark["n"]} technique') and f'of {dark["tactic"]}, not visible today' in why
    names = {t['id']: t for t in res['techniques']}
    assert dark['n'] == sum(dark['log'] in names[i]['missing'] for i in dark['ids'])
    assert all(names[i]['visibility'] == 0 for i in dark['ids'])
    fields = set_field(form_fields(page, 'report-form'), 'text-purpose', 'Typed before pressing.')
    r = client.post(f'/reports/{name}', data=as_dict(fields) | {'use_decision': 'yes'}, follow_redirects=False)
    assert r.status_code == 303 and saved(name)['decision'] == offer
    assert saved(name)['texts']['purpose']['text'] == 'Typed before pressing.'  # nothing else in the form is lost
    for what in ('preview', 'print', 'export.html'):
        assert first in html.unescape(sheet(client, name, what)), what
    fields = set_field(form_fields(client.get(f'/reports/{name}').text, 'report-form'), 'decision', '')
    client.post(f'/reports/{name}', data=as_dict(fields))
    assert 'Decision needed' not in sheet(client, name)


def test_enter_in_a_field_saves_and_takes_no_suggestion(client, made):
    """A browser presses the first button of a form when somebody presses Enter in a field."""
    form = client.get(f'/reports/{made[3]}').text.split('id="report-form"')[1].split('</form>')[0]
    button = re.search(r'<button[^>]*>', form)[0]
    assert 'use_decision' not in button and 'formaction' not in button


def test_a_text_shown_as_text(client, made):
    name = made[3]
    fields = form_fields(client.get(f'/reports/{name}').text, 'report-form')
    client.post(f'/reports/{name}', data=as_dict(set_field(fields, 'decision', '<script>x</script>\n<b>y</b>')))
    page = sheet(client, name)
    assert '<script>x' not in page and '&lt;script&gt;x' in page and '&lt;b&gt;y' in page


PARTS = [
    'id="r-purpose"',
    'id="r-threat"',
    'id="r-visibility"',
    'id="r-not-reviewed"',
    '<th>Logs</th>',
    'id="r-quality"',
    'id="r-quality-start"',
    'class="qdot"',
    'id="r-detection"',
    '<th>Ways</th>',
    '#r-detection-details',
    'id="r-gaps"',
    'Recommendation',
    'id="r-detection-details"',
    'Based on',
    'id="r-maps"',
    'aria-label="Threat profile',
    'id="report-footer"',
    'registered trademark of The MITRE',
]


@pytest.mark.parametrize('what', ['preview', 'print', 'export.html'])
def test_every_part_of_the_older_report_is_still_there(client, made, what):
    """step by step the parts of the report of 1.1.0, in the preview, on paper and in the exported file; since 1.2.0 the three maps stand at
    its end, and the visibility is that of the best machine group."""
    _, run, res, name = made
    page = html.unescape(sheet(client, name, what))
    at = [page.find(x) for x in PARTS]
    assert -1 not in at, PARTS[at.index(-1)]
    sections = [page.index(x) for x in PARTS if x.startswith('id="r-') and x not in ('id="r-not-reviewed"',)]
    assert sections == sorted(sections)
    view, rules = threatmap.of_run(CORE, run, res)
    best = {c.id: c.best for c in threatmap.cells(CORE, view, rules, saved=True)}
    for svg in asm.matrices(asm.load_result(run.dir, CORE), CORE, 'print', best).values():
        assert html.unescape(str(svg)) in page
    texts = rpt.generated(res)
    for k in ('purpose', 'threat_intro', 'visibility_lead', 'visibility_note', 'detection_lead', 'gaps_intro'):
        assert texts[k] in page, k
    for t in res['techniques']:
        assert page.count(t['id']) >= 5, t['id']


def test_the_name_of_a_tool_stands_only_at_the_foot(client, made):
    page = sheet(client, made[3])
    body, foot = page.split('id="report-footer"')
    assert not [t for t in rpt.TOOL_NAMES if t in html.unescape(re.sub(r'<style.*?</style>', '', body, flags=re.S))]
    assert foot.count('DeTT&amp;CT') == 1


def test_a_report_of_1_1_0_opens_with_its_own_texts_and_no_box(client, made):
    """The file as 1.1.0 wrote it: no decision, no times; a summary somebody changed. Opening it writes nothing."""
    aid, _, res, name = made
    doc = saved(name)
    assert set(doc) == {'report_version', 'run', 'title', 'author', 'date', 'texts', 'groups', 'gap_text', 'gaps'}
    doc['texts']['summary'] = {'text': 'Our summary\nof two lines.', 'source': 'edited'}
    doc['texts']['purpose'] = {'text': 'An older purpose.', 'source': 'edited'}
    st = common.rstore()
    st.save_version(name, rpt.dump(doc), 'as 1.1.0 had it')
    head, text = st.head(name), st.read(name)
    page = sheet(client, name)
    assert 'Our summary\nof two lines.' in page and 'An older purpose.' in page and 'Decision needed' not in page
    editor = client.get(f'/reports/{name}').text
    assert editor.count('gen-mark">edited</span>') == 2 and '>edited<' not in page
    assert (st.head(name), st.read(name)) == (head, text)
    assert 'older than the numbers' not in editor


def test_the_editor_says_when_a_text_is_older_than_the_numbers(client, made):
    aid, run, _, name = made
    fields = set_field(form_fields(client.get(f'/reports/{name}').text, 'report-form'), 'text-purpose', 'Mine.')
    client.post(f'/reports/{name}', data=as_dict(fields))
    assert 'older than the numbers' not in client.get(f'/reports/{name}').text
    assert 'tag warning' not in client.get('/reports').text
    st = common.store()
    st.save_version('logs', st.read('logs') + '\n# changed\n', 'changed')
    assert '</span> Outdated</span>' in client.get('/reports').text
    client.post(f'/assess/{aid}/results')  # the button on the result: calculate again
    now = wizard.get(common.S(), aid)['run']
    assert now != run.id and Run(common.S(), now).meta()['status'] == 'done'
    page = client.get(f'/reports/{name}').text
    assert 'id="newer-results"' in page and page.count('older than the numbers') == 1
    assert 'older than' not in sheet(client, name) and 'title="newer result"' in client.get('/reports').text


def test_the_sheet_is_light_in_both_themes(client, made):
    for what in ('preview', 'print', 'export.html'):
        page = client.get(f'/reports/{made[3]}/{what}').text
        assert re.search(r'<body class="k report" data-theme="light">', page) and 'kashif-theme' not in page
    export = client.get(f'/reports/{made[3]}/export.html').text
    assert 'url(fonts/' not in export and '/static/' not in export and export.count('font/woff2;base64') == 4
