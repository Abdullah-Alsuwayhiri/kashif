"""Small texts and windows: help with a score, what an edit clears, what was reviewed, and uploads that go when their time is over.
Invented data."""

import os
import re
import time

import pytest

from kashif.engine.core import score_scale
from kashif.services import guide, rulesets
from kashif.storage import store as st
from kashif.web import common
from tests.formparse import form_fields
from tests.test_review import answer
from tests.test_rule_sets import rule
from tests.test_ways import names

T, OTHER = 'T1059.001', 'T1003.001'


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def test_the_guide_has_a_place_of_its_own_per_page_and_no_tick(client):
    common.save_rules([rule('One', T, 2)], 'x')
    page = client.get(f'/rules/review?set=my-rules&t={T}&step=ways').text
    assert 'data-seen="questions"' in page and guide.of('yesno')['name'] == 'yesno' and not hasattr(guide, 'SAME')
    assert 'id="gd-never">' in page and 'id="gd-never" checked' not in page
    with open(os.path.join(common.PKG_DIR, 'static', 'guide.js'), encoding='utf-8') as f:
        assert 'e.target === box' not in f.read()  # a click outside


def test_the_help_with_a_score_has_dettects_names_wherever_it_is_chosen(client):
    common.save_rules([rule('One', T, 2)], 'x')
    core = common.S().core
    form = client.get('/rules/0/edit').text
    assert 'data-score-help="detection"' in form and 'id="score-detection"' in form
    window = re.search(r'<dialog class="gd gd-help" id="score-detection".*?</dialog>', form, re.S)[0]
    for s in score_scale(core, 'detection'):
        assert f'<dt>{s["value"]}</dt>' in window and f'<b>{s["name"]}</b>' in window
    assert [a for a, _ in guide.SCORES['detection']['asks']] == [
        'Coverage',
        'Speed',
        'Bypass',
        'Misses',
        'False alarms',
    ]
    assert set(guide.SCORES['visibility']['scale']) == {s['value'] for s in score_scale(core, 'visibility')}


def test_the_steps_say_where_they_come_from_and_no_answer_is_claimed(client):
    common.save_rules([rule('One', T, 2)], 'x')
    page = client.get(f'/rules/review?set=my-rules&t={T}&step=ways').text
    assert 'The attack, step by step (from MITRE)' in page and 'a second rule of yours would raise an alert' in page
    answer(client, T, 'One', names()[0])
    common.save_rules([*common.my_rules(), rule('Two', T, 2)], 'x')
    page = client.get(f'/rules/review?set=my-rules&t={T}&step=ways').text
    assert 'There is no saved answer for this rule yet.' in page and 'never asked' not in page


def test_the_button_is_always_called_continue(client):
    common.save_rules([rule('One', T, 2)], 'x')
    for _ in range(2):
        page = client.get('/rules').text
        assert re.search(r'id="next-go"[^>]*>Continue →</a>', page)
        assert 'Continue with all rules' in client.get('/rules/start').text or 'id="next-go" href="/assess"' in page
        answer(client, T, 'One', names()[0])


def edit(client, **new):
    fields = dict(form_fields(client.get('/rules/0/edit').text, 'rule-form')) | new
    return client.post('/rules/save?set=my-rules', data=fields, follow_redirects=False)


@pytest.mark.parametrize('ways', [1, 0])
def test_taking_a_technique_off_a_rule_says_what_it_clears_and_undo_brings_it_back(client, ways):
    common.save_rules([rule('One', T, 2)], 'x')
    answer(client, T, 'One', *names()[:ways])
    s = common.S()
    before = common.rulestore().read('my-rules')
    r = edit(client, techniques=OTHER)
    assert r.status_code == 200 and 'Not saved yet' in r.text and common.rulestore().read('my-rules') == before
    assert (names()[0].split()[0] in r.text) if ways else 'catches none of the ways' in r.text
    r = client.post('/rules/save?set=my-rules', data=dict(form_fields(r.text, 'rule-form')), follow_redirects=False)
    assert r.status_code == 303 and common.my_rules()[0]['techniques'] == [OTHER]
    page = client.get(r.headers['location']).text
    r = client.post(
        '/rules/review/undo?set=my-rules', data=dict(form_fields(page, 'rule-undo')), follow_redirects=False
    )
    assert r.headers['location'] == '/rules?set=my-rules&saved=undone'
    assert common.rulestore().read('my-rules') == before and T in rulesets.read_asked(s, 'my-rules')
    assert 'Taken back' in client.get(r.headers['location']).text


def test_an_edit_that_clears_nothing_is_saved_at_once(client):
    common.save_rules([rule('One', T, 2)], 'x')
    r = edit(client, techniques=OTHER)  # never answered
    assert r.status_code == 303 and 'was=' not in r.headers['location']


def test_rows_left_out_of_an_upload_go_when_their_time_is_over(client):
    csv = b'name,tool,techniques,score,looks for\nGood,SIEM,T1059.001,2,\nWrong,SIEM,T9999,2,secret search\n'
    page = client.post('/rules/upload?set=my-rules', files={'file': ('r.csv', csv)}).text
    link = re.search(r'/rules/upload/left-out/[0-9a-f]+\.xlsx', page)[0]
    assert client.get(link).status_code == 200
    pending = common.S().pending
    lock = os.path.join(pending, 'data.lock')
    open(lock, 'a').close()
    old = time.time() - st.PENDING_HOURS * 3600 - 60
    for f in os.listdir(pending):
        os.utime(os.path.join(pending, f), (old, old))
    r = client.get(link)
    assert r.status_code == 410 and 'expired' in r.text
    left = os.listdir(pending)
    assert 'data.lock' in left and not [f for f in left if f.endswith(('.yaml', '.target'))]


def test_the_list_of_log_sources_counts_what_was_reviewed(client):
    form = {'name': 'site', 'quality': '2', 'sys-0-name': 'pcs', 'sys-0-platform': 'Windows'}
    client.post('/datasources/new', data={**form, 'ds': ['Process Creation', 'File Creation']}, follow_redirects=False)
    page = client.get('/datasources').text
    badge = re.search(r'<span class="qbadge ([^"]*)">([^<]*)</span>', page)
    assert badge.groups() == ('q-none', '0 of 2 reviewed') and '2 still have their starting quality' in page
    assert ' scored</span>' not in page  # nothing looks finished
