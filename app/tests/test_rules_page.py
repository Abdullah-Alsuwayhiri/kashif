"""The Rules page (tabs, filters, pages), "Not my rule" and the Excel for the owner of a rule, and the questions as they are asked."""

import io
import re
import zipfile

import pytest
import xlsxwriter

from kashif.engine.attack import attack
from kashif.services import asked, lightmap, overview, review, rulesets, states, ways_excel
from kashif.services import myrules as mr
from kashif.services import ways as wy
from kashif.storage import prefs
from kashif.web import common

from .conftest import CORE
from .test_review import SVC, TASK, URL, T, answer, form, no_to_rest, undo
from .test_ways import assess, logs, names, rule, shown

SET = 'my-rules'
SECRET = 'parent=winword.exe AND zz-secret-search'


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def marks():
    return rulesets.read_asked(common.S(), SET)


def owner(client, tid=T, name='PS'):
    url = f'{URL}&t={tid}&r={review.rule_id("SIEM: " + name)}&step=ways'
    return client.post(url.replace('&step=ways', ''), data={**form(client, url, 'rv-form'), 'owner': '1'})


def tab(page, key):
    found = re.search(rf'data-tab="{key}">[^<]*(?:<span class="num">(\d+)</span>)?', page.text)
    return found and found[1] and int(found[1])


# ---------------------------------------------------------------- tabs, filters, pages
def test_the_tabs_count_what_the_rules_the_answers_and_the_map_say(client):
    logs(client)
    client.post('/map/calculate', data={'logs': 'logs'})
    view = lightmap.view(common.S(), lightmap.find(common.S(), 'logs').done, [])
    unseen = (t for t, s in states.of_view(view, []).items() if s.sight == states.DARK)
    dark = next(t for t in unseen if wy.rows(CORE, {}, t))  # no log of these log sources shows it
    rules = [rule('PS', T, 3), rule('Task', TASK, 0), rule('Mail', dark, 2), rule('Service', SVC, 2)]
    common.save_rules(rules, 'x')
    answer(client, T, 'PS', names()[0])
    owner(client, SVC, 'Service')
    page = client.get('/rules')
    found = lightmap.find(common.S(), 'logs').done
    of_set = common.my_rules(SET)
    now = states.of_view(lightmap.view(common.S(), found, of_set), of_set)
    cannot = {t for t, s in now.items() if s.cannot_on}
    todo = review.of_set(common.S(), SET)
    assert cannot and (tab(page, ''), tab(page, 'records')) == (4, 1)
    assert tab(page, 'open') == sum(bool(set(r['techniques']) & set(todo['open'])) for r in of_set) == 2
    assert tab(page, 'owner') == 1 and todo['owner'] == [SVC]
    assert tab(page, 'cannot') == sum(bool(set(r['techniques']) & cannot) for r in of_set)
    shown_ = client.get('/rules?tab=cannot')
    assert shown(shown_, 'state_cannot') == str(len(cannot)) and 'Logs: <b>logs</b>' in shown_.text
    assert 'no logs on' in shown_.text and '<b>PS</b>' not in shown_.text
    assert shown(page, 'unanswered') == '3'


def test_without_a_map_kashif_does_not_say_how_many_rules_cannot_fire(client):
    common.save_rules([rule('PS', T, 3)], 'x')
    page = client.get('/rules')
    assert tab(page, 'cannot') is None and 'No log sources' in client.get('/rules?tab=cannot').text


def test_four_hundred_rules_stand_on_pages_of_25_with_filters(client):
    tids = [t for t in sorted(attack(CORE).techniques) if wy.rows(CORE, {}, t)][:150]
    rules = [rule(f'Invented {i:03d}', tids[i % 150], i % 6) | {'system': ['SIEM', 'EDR'][i % 2]} for i in range(400)]
    common.save_rules(rules, 'x')
    page = client.get('/rules')
    assert page.text.count('<tr id="rule-') == 25 and '1–25 of 400' in page.text and len(page.content) < 120_000
    assert (shown(page, 'rules'), shown(page, 'rule_techniques')) == ('400', '150')
    last = client.get('/rules?page=16').text
    assert last.count('<tr id="rule-') == 25 and '376–400 of 400' in last and 'rel="next"' not in last
    edr = client.get('/rules?tool=edr&tab=records').text
    assert '<b>Invented 000</b>' not in edr and 'EDR 200' in edr
    one = client.get('/rules?q=invented+399').text
    assert (
        one.count('<tr id="rule-') == 1 and 'href="/rules/399/edit?set=my-rules"' in one
    )  # the number of the rule, not of the row


def test_only_what_the_threat_uses_and_its_techniques_are_asked_first(client):
    logs(client)
    common.save_rules([rule('Task', TASK, 2), rule('Script', T, 2), rule('Service', SVC, 2)], 'x')
    assert review.of_set(common.S(), SET)['choice'][0] != SVC
    aid = assess(client, 'Paper Fox')
    client.post(f'/assess/{aid}/detection', data=form(client, f'/assess/{aid}/detection', 'tech-form'))
    last = overview.last_threat(common.S(), SET)
    assert last['title'] == 'Paper Fox' and T in last['ids'] and TASK not in last['ids']
    page = client.get('/rules').text
    assert '>Paper Fox</a>' in page and 'Review ways for Paper Fox (1)' in page
    left = client.get('/rules?threat=1').text
    assert '<b>Script</b>' in left and '<b>Task</b>' not in left
    listed = re.findall(
        r'<span class="id">(T[\d.]+)</span>', client.get(URL).text.split('id="rv-list"')[1].split('</ol>')[0]
    )
    assert listed[0] == T and sorted(listed) == sorted([T, TASK, SVC])


# ---------------------------------------------------------------- one question
def test_nothing_is_saved_until_every_way_has_an_answer(client):
    common.save_rules([rule('PS', T, 3)], 'x')
    before = common.base_of(SET)
    data = form(client, URL, 'rv-form')
    assert not any(k.startswith('catch/') for k in data)  # Kashif fills in nothing
    r = client.post(URL, data={**data, 'catch/0': '1'})
    assert r.status_code == 422 and '3 ways have no answer yet' in r.text and common.base_of(SET) == before
    assert re.search(r'name="catch/0" value="1" checked', r.text)  # and what was said is still there
    assert 'Not saved.' in r.text
    client.post(URL, data={**data, 'catch/0': '1', 'rest': 'no'})
    assert [e['choice'] for e in rulesets.read_ways(common.S(), SET)[T]] == ['rule', 'none', 'none', 'none']


def test_an_answer_is_stored_as_1_1_0_stored_it(client):
    """The page asks Yes or No now. The file of the rule set is, byte for byte, the one the ticks of 1.1.0 made."""
    common.save_rules([rule('PS', T, 3) | {'looks_for': SECRET}], 'x')
    data = form(client, URL, 'rv-form')
    old = {k: v for k, v in data.items() if k != 'ask-way'} | {'catch/1': '1'}  # what the page of 1.1.0 sent
    client.post(URL, data=old)
    first = common.rulestore().read(SET)
    client.post('/rules/review/undo?set=my-rules', data={'was': data['base'][0], 'now': common.base_of(SET)})
    client.post(URL, data=no_to_rest({**data, 'base': common.base_of(SET), 'catch/1': '1'}))
    assert common.rulestore().read(SET) == first and 'owner' not in first


# ---------------------------------------------------------------- not my rule
def test_not_my_rule_waits_for_the_owner_and_covers_nothing(client):
    common.save_rules([rule('PS', T, 3), rule('Task', TASK, 3)], 'x')
    answer(client, TASK, 'Task', wy.rows(CORE, {}, TASK)[0]['way'])
    ways, sums = rulesets.read_ways(common.S(), SET), wy.summary(CORE, rulesets.read_ways(common.S(), SET))
    r = owner(client)
    e = marks()[T][0]
    assert e['owner'] == common.local_today().isoformat() and e['rule'] == ['SIEM', 'PS']
    assert '1 question waits for the owner of the rule' in r.text
    todo = review.of_set(common.S(), SET)
    assert todo['owner'] == [T] and not todo['quick'] and not todo['choice']
    assert rulesets.read_ways(common.S(), SET) == ways and wy.summary(CORE, ways) == sums  # no count changed
    row = client.get('/rules').text.split('<b>PS</b>')[1].split('</tr>')[0]
    assert 'Waiting for the owner' in row and 'ways_of_rule' not in row
    # an assessment still says that nobody answered
    assert asked.open_rules(CORE, common.my_rules(SET), ways, marks()) == {T: {'SIEM: PS': 'owner'}}
    assert undo(client, r.text).status_code == 303 and T not in marks()


def test_1_1_0_asks_a_waiting_question_again(client):
    """The mark has fields 1.1.0 knows. It drops the date, sees other words than those of the rule, and asks."""
    common.save_rules([rule('PS', T, 3)], 'x')
    owner(client)
    old = {k: v for k, v in marks()[T][0].items() if k != 'owner'}
    assert set(old) == {'rule', 'words', 'groups', 'search'} and asked.why(common.my_rules(SET)[0], old) == 'name'


def test_other_saves_keep_the_question_waiting_and_an_answer_ends_it(client):
    common.save_rules([rule('PS', T, 3), rule('Task', TASK, 3)], 'x')
    owner(client)
    answer(client, TASK, 'Task')
    renamed = [{**r, 'name': 'PS new'} if r['name'] == 'PS' else r for r in common.my_rules(SET)]
    common.save_rules(renamed, 'x', renamed={('siem', 'ps'): ('siem', 'ps new')})
    assert [x['rule'] for x in asked.waiting(common.my_rules(SET), marks())] == ['SIEM: PS new']
    answer(client, T, 'PS new', names()[0], change='1')
    assert asked.waiting(common.my_rules(SET), marks()) == []


def test_not_my_rule_among_the_quick_questions(client):
    common.save_rules([rule('Dump', 'T1003.001', 3), rule('Other', 'T1003.001', 3)], 'x')
    key = lambda n: f'ans/T1003.001/{review.rule_id("SIEM: " + n)}'
    r = client.post(URL, data={**form(client, URL, 'rv-quick'), key('Dump'): 'yes', key('Other'): 'owner'})
    assert r.status_code == 200 and [x['rule'] for x in asked.waiting(common.my_rules(SET), marks())] == ['SIEM: Other']
    assert rulesets.read_ways(common.S(), SET)['T1003.001'][0]['rules'] == [['SIEM', 'Dump']]


# ---------------------------------------------------------------- the Excel for the owner
def questions(client):
    """{sheet: rows} of the file with the questions."""
    data = client.get('/rules/owner/questions.xlsx?set=my-rules').content
    return {name: mr.xlsx_table(data, name) for name in ('Questions', 'How to answer')}


def upload(client, rows):
    """The sheet as a person sends it back."""
    buf = io.BytesIO()
    wb = xlsxwriter.Workbook(buf, {'in_memory': True, 'strings_to_formulas': False, 'strings_to_urls': False})
    ws = wb.add_worksheet('Questions')
    for i, row in enumerate(rows):
        ws.write_row(i, 0, row)
    wb.close()
    return client.post('/rules/owner/answers?set=my-rules', files={'file': ('q.xlsx', buf.getvalue())})


def test_the_questions_go_out_without_searches_and_come_back_as_answers(client):
    common.save_rules(
        [
            rule('PS', T, 3) | {'looks_for': SECRET},
            rule('Private', T, 3) | {'looks_for': SECRET},
            rule('Task', TASK, 2) | {'looks_for': SECRET},
        ],
        'x',
    )
    answer(client, T, 'Private', names()[1])
    owner(client)
    owner(client, TASK, 'Task')
    sheets = questions(client)
    cells = [c for rows in sheets.values() for r in rows for c in r]
    assert len(sheets['Questions']) > 4 and sheets['How to answer']
    assert not any('secret' in c or 'Private' in c for c in cells)  # only the rules that are asked about
    rows = [r for r in sheets['Questions'][1:] if r[0] == 'SIEM: PS']
    assert [r[3] for r in rows] == names() and all(not r[4] for r in rows)
    for r, said in zip(rows, ['yes', 'No', 'n', 'Y'], strict=True):
        r[4] = said
    page = upload(client, sheets['Questions'])
    assert page.status_code == 200 and '1 question answered, 1 still waits' in page.text
    on = {e['way']: sorted(x[1] for x in e.get('rules', [])) for e in rulesets.read_ways(common.S(), SET)[T]}
    assert [on[n] for n in names()] == [['PS'], ['Private'], [], ['PS']]  # the answer for the other rule stayed
    assert [x['technique'] for x in asked.waiting(common.my_rules(SET), marks())] == [TASK]
    assert common.my_rules(SET)[0]['looks_for'] == SECRET


def test_half_an_answer_keeps_waiting_and_a_wrong_word_saves_nothing(client):
    common.save_rules([rule('PS', T, 3)], 'x')
    owner(client)
    base = common.base_of(SET)
    rows = questions(client)['Questions']
    rows[1][4] = 'yes'
    assert upload(client, rows).status_code == 422
    rows[2][4] = 'maybe'
    page = upload(client, rows)
    assert page.status_code == 422 and 'Row 3' in page.text and 'maybe' in page.text and common.base_of(SET) == base
    other = client.post(
        '/rules/owner/answers?set=my-rules', files={'file': ('q.xlsx', client.get('/rules/ways.xlsx').content)}
    )
    assert other.status_code == 422 and 'not the Excel file with the questions' in other.text


def test_a_name_with_a_formula_stays_text_in_the_questions(client):
    common.save_rules(
        [mr.check({'name': '=1+1', 'system': 'SIEM', 'techniques': T, 'score': '2'}, attack(CORE))[0]], 'x'
    )
    q = [{'rule': '=1+1', 'technique': T, 'ways': wy.rows(CORE, {}, T)}]
    data = ways_excel.questions(attack(CORE), q)
    assert mr.xlsx_table(data, 'Questions')[1][0] == '=1+1'
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert not any(b'<f>' in z.read(n) for n in z.namelist() if n.startswith('xl/worksheets/'))


def test_published_rules_are_for_techniques_home_calls_seen_without_a_rule(client):
    logs(client)
    client.post('/map/calculate', data={'logs': 'logs'})
    common.save_rules([rule('PS', T, 3)], 'x')
    prefs.save(common.S(), home_logs='logs')
    s, of_set = common.S(), common.my_rules(SET)
    now = states.count(states.of_view(lightmap.view(s, lightmap.find(s, 'logs').done, of_set), of_set).values())
    page = client.get('/sigma?set=my-rules').text
    assert shown(page, 'no_rule') == str(now['no_rule']) and f'id="sig-{T}"' not in page
    assert 'Log:' in page
