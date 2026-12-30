"""What a person gets after a press on a link or a button: the thing it names, or the thing it says. The places in which one of them led
somewhere else are listed in the reports of this round; each has a test here."""

import html
import re

import pytest

from kashif.services import datasources as dsf
from kashif.services import editing, rulesets
from kashif.web import common
from tests.formparse import as_dict, form_fields
from tests.shown import said
from tests.test_map import calculate, set_of
from tests.test_rule_sets import rule, save

LOGS = ('Process Creation', 'Command Execution', 'File Creation')


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def rows(name='head-office'):
    return editing.model_from_doc(dsf.load(common.store().read(name)))['entries']


def opened(page):
    """The logs whose row stands open."""
    found = re.findall(r'(?s)<tr data-entry data-ds="([^"]*)" class="([^"]*)">(.*?)</tr>', page.split('<template')[0])
    out = [ds for ds, cls, row in found if re.search(r'class="more-toggle"[^>]* checked', row)]
    assert out == [ds for ds, cls, _ in found if 'here' in cls.split()], 'each open row is marked, and no other'
    return out


def press(client, url, page, form_id, **more):
    data = as_dict(form_fields(page, form_id))
    return client.post(url, data={**data, **more})


def links(page, words):
    return [
        html.unescape(u) for u, t in re.findall(r'(?s)<a [^>]*?href="([^"]+)"[^>]*>(.*?)</a>', page) if said(t) == words
    ]


# ---------------------------------------------------------------- logs
def test_add_the_log_opens_a_new_row_with_its_name_and_the_way_leads_back(client):
    set_of(client, logs=LOGS)
    common.save_rules([rule('Drives', 'T1091', 3)], 'x')
    home = calculate(client).text
    add = next(u for u in links(home, 'Add') if 'add=' in u)
    wanted = html.unescape(re.search(r'add=([^&#]+)', add)[1]).replace('%20', ' ').replace('+', ' ')
    page = client.get(add).text
    assert opened(page) == [wanted] and wanted not in {r['ds'] for r in rows()}
    new = next(k[2:-3] for k, v in form_fields(page, 'entries-form') if k.endswith('-ds') and v == wanted)
    after = press(client, '/datasources/head-office/entries', page, 'entries-form', **{f'e-{new}-applicable_to': 'all'})
    assert wanted in {r['ds'] for r in rows()} and len(rows()) == len(LOGS) + 1
    # after Save: one link back to the page the person came from
    back = re.search(r'(?s)<a [^>]*href="(/)"[^>]*>\s*(?:Return)[^<]*', after.text)
    assert back and 'Opened from the map' in said(after.text), said(after.text)[:1500]


def test_review_opens_one_log_after_the_other(client):
    set_of(client, logs=LOGS)
    home = calculate(client).text
    page = client.get(next(u for u in links(home, 'Review') if 'review=' in u)).text
    seen = []
    for left in (3, 2, 1):
        (one,) = opened(page)
        assert f'{left} row' in said(page.split('id="reviewing"')[1].split('</div>')[0])
        src = next(r['src'] for r in rows() if r['ds'] == one)
        page = press(client, '/datasources/head-office/entries', page, 'entries-form', keep=src).text
        seen.append(one)
    assert sorted(seen) == sorted(LOGS) and not opened(page) and not any(r['start'] for r in rows())
    assert 'All logs reviewed' in page


def test_i_checked_it_keeps_what_the_person_chose(client):
    set_of(client, logs=LOGS)
    page = client.get('/datasources/head-office', params={'log': 'File Creation'}).text
    assert opened(page) == ['File Creation']
    data = as_dict(form_fields(page, 'entries-form'))
    k = next(k[2:-3] for k, v in data.items() if k.endswith('-ds') and v == 'File Creation')
    src = data[f'e-{k}-src']
    button = re.search(rf'<button[^>]*name="keep" value="{re.escape(src)}"[^>]*>([^<]*)', page)[1]
    assert button == 'Mark as reviewed' and data[f'e-{k}-dq_timeliness'] == '3'
    client.post('/datasources/head-office/entries', data={**data, f'e-{k}-dq_timeliness': '2', 'keep': src})
    one = next(r for r in rows() if r['ds'] == 'File Creation')
    assert one['dq']['timeliness'] == 2 and not one['start'], 'the 2 stays, and the log is reviewed'
    assert [one['dq'][d] for d in dsf.DQ_DIMENSIONS if d != 'timeliness'] == [3, 3, 3, 3]
    assert all(r['start'] and r['dq']['timeliness'] == 3 for r in rows() if r['ds'] != 'File Creation')


def test_a_log_in_the_report_opens_that_log_and_the_warning_has_a_button_that_ends_it(client):
    set_of(client, logs=LOGS)
    common.save_rules([rule('PowerShell', 'T1059.001', 3)], 'x')
    calculate(client)
    form = {'logs': 'head-office', 'rules': 'my-rules', 'weak': '2'}
    made = client.post('/other-reports/environment-report', data=form)
    at = made.url.path
    to = next(u for u in links(made.text, 'File Creation') if u.startswith('/datasources/head-office'))
    page = client.get(to).text
    assert opened(page) == ['File Creation'] and 'id="here"' in page
    data = as_dict(form_fields(page, 'entries-form'))
    k = next(k[2:-3] for k, v in data.items() if k.endswith('-ds') and v == 'File Creation')
    after = client.post('/datasources/head-office/entries', data={**data, f'e-{k}-dq_timeliness': '2'})
    assert f'href="{at}"' in after.text, 'one link leads back to the report'
    old = client.get(at).text
    part = old.split('id="changed-since"')[1].split('</form>')[0]
    assert 'Update' in part and 'Outdated: log sources changed' in said(old)
    where = re.search(r'action="([^"]+)"', part)[1]
    again = client.post(where, data=dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', part)))
    if 'id="make-now"' in again.text:  # what the page sends by itself when the numbers are there
        part = again.text.split('id="make-now"')[1].split('</form>')[0]
        url = re.search(r'action="([^"]+)" id="make-now"', again.text)[1]
        again = client.post(url, data=dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', part)))
    assert '/other-reports/results/' in again.url.path and again.url.path != at
    assert 'id="changed-since"' not in again.text, 'the new report has numbers of today'


# ---------------------------------------------------------------- threats, assessments and rules
def threat(client):
    r = client.post(
        '/assess/new/build',
        data={'group_name': 'One threat', 'technique': ['T1059.001', 'T1105', 'T1547.001']},
        follow_redirects=False,
    )
    return r.headers['location'].split('/')[2]


def test_assess_it_goes_to_the_logs_with_that_threat(client):
    set_of(client, logs=LOGS)
    threat(client)
    page = client.get('/threats').text
    form = next(x for x in re.findall(r'(?s)<form[^>]*>.*?</form>', page) if '>Assess<' in x)
    url = re.search(r'action="([^"]+)"', form)[1]
    data = dict(re.findall(r'name="(\w+)" value="([^"]*)"', form))
    r = client.post(url, data=data)
    assert re.fullmatch(r'/assess/a-[\d-]+/logs', r.url.path) and 'Which saved threat' not in r.text
    assert 'One threat' in said(r.text)


def result(client):
    set_of(client, logs=LOGS)
    common.save_rules([rule('PowerShell', 'T1059.001', 3)], 'x')
    aid = threat(client)
    client.post(f'/assess/{aid}/logs', data={'file': 'head-office'})
    client.post(f'/assess/{aid}/rules', data={'rules': 'my-rules'})
    save(client, aid)
    return aid, client.get(f'/assess/{aid}/results').text


def test_see_the_n_shows_those_n_techniques(client):
    aid, page = result(client)
    line = re.search(r'(?s)<li><div>Visible, no rule: (\d+)</div>\s*<a [^>]*?href="([^"]+)"', page)
    n, to = int(line[1]), html.unescape(line[2])
    assert to.startswith('?show=no_rule')
    shown_ = client.get(f'/assess/{aid}/results{to.split("#")[0]}').text
    squares = set(
        re.findall(
            r'\bT\d{4}(?:\.\d{3})?\b',
            shown_.split('id="map"')[1].split('class="legend')[0].split('id="showing"')[1].split('</p>', 1)[1],
        )
    )
    assert len(squares) == n and 'T1059.001' not in squares
    assert any(
        u.startswith('/sigma?') for u in re.findall(r'href="([^"]+)"', shown_)
    ), 'the published rules are a link there'


def test_duplicate_the_rule_set_opens_the_form_for_that_set(client):
    aid, _ = result(client)
    step = client.get(f'/assess/{aid}/detection').text
    assert links(step, 'Manage rule sets') == ['/rules']
    assert 'action="/items/rules/my-rules/duplicate"' in client.get('/rules').text
    page = client.get('/items/rules/my-rules/duplicate').text
    assert (
        'my-rules' in said(re.search(r'(?s)<h1>(.*?)</h1>', page)[1])
        and 'action="/items/rules/my-rules/duplicate"' in page
    )
    client.post('/items/rules/my-rules/duplicate', data={'new': 'second-set'})
    assert [r['name'] for r in rulesets.read(common.S(), 'second-set')] == ['PowerShell']


def test_look_at_the_saved_scores_opens_the_scores_of_that_technique(client):
    aid, _ = result(client)
    common.save_rules([rule('PowerShell', 'T1059.001', 1)], 'another score than the saved one')
    made = client.post('/other-reports/data-check', data={'logs': 'head-office', 'rules': 'my-rules'})
    to = [html.unescape(u) for u in re.findall(r'href="(/assess/[^"]+/detection#[^"]+)"', made.text)]
    assert to and f'/assess/{aid}/detection#d-T1059.001' in to
    assert 'id="d-T1059.001"' in client.get(to[0]).text


def test_a_rule_without_a_score_gets_the_message_of_kashif_under_the_score(client):
    common.save_rules([rule('PowerShell', 'T1059.001', 3)], 'x')
    page = client.get('/rules/add', params={'set': 'my-rules'}).text
    form = re.search(r'(?s)<form[^>]*id="rule-form"[^>]*>', page) or re.search(r'<form[^>]*novalidate[^>]*>', page)
    assert 'novalidate' in form[0], 'the browser says nothing in its own language'
    r = client.post('/rules/save?set=my-rules', data={'name': 'Second', 'techniques': 'T1105'})
    assert r.status_code == 422
    seen = dict(re.findall(r'class="field-error" data-error="(\w+)" role="alert"( hidden)?>', r.text))
    assert seen['score'] == '' and [k for k, hidden in seen.items() if not hidden] == ['score']
    assert r.text.index('name="score"') < r.text.index('data-error="score"')
    assert [x['name'] for x in rulesets.read(common.S(), 'my-rules')] == ['PowerShell'], 'nothing was saved'
    crumbs = said(re.search(r'(?s)<p class="crumbs">.*?</p>', page)[0]).strip()
    assert not crumbs.endswith('/')
