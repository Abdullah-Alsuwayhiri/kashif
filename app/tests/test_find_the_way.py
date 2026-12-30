"""Finding the way: the rule set is a choice of the upload page, the work starts with one threat or with all rules, and an answer can be
changed from step 3. Invented data."""

import re

import pytest

from kashif.services import rulesets
from kashif.web import common
from tests.formparse import form_fields
from tests.shown import said, shown
from tests.test_review import ONE, form, no_to_rest
from tests.test_rule_sets import logs, rule
from tests.test_ways import names, pick, put

T = 'T1059.001'
CSV = f'name,tool,techniques,score\nNew one,SIEM,{T},2\n'.encode()


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def sets():
    return {x['name']: x['rules'] for x in rulesets.listing(common.S())}


def send(client, url='/rules/upload?set=old', data=CSV, **fields):
    return client.post(url, files={'file': ('r.csv', data)}, data=fields)


def confirm(client, page):
    return client.post(
        re.search(r'action="(/rules/upload/[0-9a-f]+\?[^"]+)"', page.text).group(1).replace('&amp;', '&'),
        follow_redirects=False,
    )


def test_the_upload_page_asks_which_set_and_makes_a_new_one_only_with_the_save(client):
    common.save_rules([rule('Old', T, 2)], 'x', 'old')
    page = client.get('/rules/upload?set=old').text
    assert '<option value="old" selected>old (1 rule)</option>' in page and 'New rule set …</option>' in page
    r = send(client, into='+new', new_name='Customer B')
    assert r.status_code == 200 and 'New rule set: <b>customer-b</b>' in r.text and sets() == {'old': 1}
    assert confirm(client, r).headers['location'].startswith('/rules?set=customer-b&') and sets() == {
        'old': 1,
        'customer-b': 1,
    }
    # the choice of the page wins over the address
    r = send(client, into='customer-b', data=CSV.replace(b'New one', b'Second'))
    assert '<b>customer-b</b> (1 rule)' in r.text
    confirm(client, r)
    assert sets() == {'old': 1, 'customer-b': 2}
    # without the choice (an older link or script) the address decides
    confirm(client, send(client))
    assert sets() == {'old': 2, 'customer-b': 2}


def test_a_new_set_needs_a_free_name(client):
    common.save_rules([rule('Old', T, 2)], 'x', 'old')
    for name, says in (('old', 'already exists'), ('', 'Type a name')):
        r = send(client, into='+new', new_name=name)
        assert r.status_code == 422 and says in r.text and '<option value="+new" selected>' in r.text, name
    r = send(client, into='+new', new_name='late')
    common.save_rules([rule('Other', T, 2)], 'x', 'late')  # made in another window meanwhile
    assert confirm(client, r).status_code == 409 and sets()['late'] == 1


def test_wrong_rows_and_the_workbook_of_ways_work_for_a_new_set_too(client):
    common.save_rules([rule('Old', T, 2)], 'x', 'old')
    r = send(client, into='+new', new_name='bb', data=CSV + b'Bad,SIEM,T9999,2\n')
    assert r.status_code == 422 and '/rules/upload?new=bb' in r.text
    assert '<option value="+new" selected>' in client.get('/rules/upload?new=bb').text
    assert confirm(client, r).status_code == 303 and sets()['bb'] == 1
    book = f'technique,way,my rules,not counted,repeats this way\n{T},"{names()[0]}",SIEM: Made here,,\n'.encode()
    r = send(client, into='+new', new_name='cc', data=book)
    m = re.search(r'action="(/rules/ways/upload/[0-9a-f]+\?new=cc)"', r.text)
    assert m and 'New rule set: <b>cc</b>' in r.text and 'cc' not in sets()
    base = re.search(r'name="base" value="([^"]*)"', r.text).group(1)
    assert client.post(m.group(1), data={'base': base}, follow_redirects=False).status_code == 303 and sets()['cc'] == 1


def assessment(client, ids):
    r = client.post('/assess/new/build', data={'group_name': 'Paper Fox', 'technique': ids}, follow_redirects=False)
    aid = r.headers['location'].split('/')[2]
    client.post(f'/assess/{aid}/logs', data={'file': 'logs'})
    return aid


def test_continue_asks_how_to_work_and_a_threat_asks_only_about_its_rules(client):
    logs(client)
    common.save_rules([rule('Dump', ONE, 3), rule('PS', T, 3)], 'x')
    assert 'id="next-go" href="/rules/start?set=my-rules"' in client.get('/rules').text
    page = client.get('/rules/start?set=my-rules').text
    assert (
        'Rules for one threat' in page
        and 'Not reviewed: 2' in said(page)
        and page.index('id="start-threat"') < page.index('id="start-all"')
    )
    aid = assessment(client, [T])
    page = client.get('/rules/start?set=my-rules').text
    link = re.search(rf'href="(/rules/review\?set=my-rules&amp;threat=a%3A{aid})">[^<]*Paper Fox', page)
    assert link and 'Not reviewed: 1 · assessment' in said(page)
    page = client.get(link.group(1).replace('&amp;', '&')).text
    assert shown(page, 'answered') == '0 of 1'
    page = client.get('/rules/review?set=my-rules&threat=s:paper-fox').text  # the same threat, without an assessment
    assert shown(page, 'answered') == '0 of 1' and 'href="/rules?set=my-rules' in page
    common.save_rules([], 'x')
    assert client.get('/rules/start?set=my-rules', follow_redirects=False).status_code == 303  # nothing to ask


def test_an_answer_is_changed_from_step_3_and_comes_back_there(client):
    logs(client)
    common.save_rules([rule('PS', T, 3)], 'x')
    put({T: [pick(names()[0], 'rule', 'SIEM: PS')]})
    aid = assessment(client, [T])
    page = client.get(f'/assess/{aid}/detection').text
    link = re.search(r'class="ghost ways-change" data-ask href="([^"]+)"', page).group(1).replace('&amp;', '&')
    assert link == f'/rules/review?set=my-rules&threat=a:{aid}&t={T}&change=1' and f'id="d-{T}"' in page
    page = client.get(link).text
    action = re.search(r'action="([^"]+)" id="rv-form"', page).group(1).replace('&amp;', '&')
    data = form(client, link, 'rv-form')
    assert [k for k in data if k.startswith('catch/')] and form_fields(page, 'rv-form')
    data = no_to_rest({k: v for k, v in data.items() if not k.startswith('catch/')})
    r = client.post(action, data=data, follow_redirects=False)
    assert r.headers['location'] == f'/assess/{aid}/detection#d-{T}'
    assert all(e['choice'] != 'rule' for e in rulesets.read_ways(common.S())[T])
