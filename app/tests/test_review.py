"""The guided review of the ways: one question at a time, hints that choose nothing, the same choices as the ways page, and undo."""

import os
import re

import pytest

from kashif.engine.attack import attack
from kashif.services import assessment as asm
from kashif.services import hints, plugins, report, review, rule_sources, rulesets
from kashif.services import ways as wy
from kashif.services import wizard as wz
from kashif.web import common
from tests.conftest import CORE
from tests.formparse import form_fields
from tests.shown import shown
from tests.test_rule_sets import assess, logs, rule
from tests.test_ways import as_lists, names

T, TASK, ONE = 'T1059.001', 'T1053.005', 'T1003.001'  # four ways; eight ways with three possible repeats; one way
SVC = 'T1543.003'
KEY = f'ans/{ONE}/{review.rule_id("SIEM: Dump")}'
URL = '/rules/review?set=my-rules'


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def saved(name='my-rules'):
    return rulesets.read_ways(common.S(), name)


def choices(tid):
    return {e['way']: e['choice'] for e in saved().get(tid, [])}


def form(client, url, form_id):
    page = client.get(url)
    assert page.status_code == 200, page.text[:300]
    return as_lists(form_fields(page.text, form_id))


def n_of(tid, way):
    return next(i for i, w in enumerate(wy.rows(CORE, saved(), tid)) if w['way'] == way)


def no_to_rest(data):
    """The answers of a question as a person finishes it: No for every way without an answer ("No to the rest")."""
    said = lambda n: any(f'{k}/{n}' in data and data[f'{k}/{n}'] != [''] for k in ('catch', 'na', 'repeats'))
    return {**data, **{f'catch/{n}': '0' for n in data.get('ask-way', []) if not said(n)}}


def answer(client, tid, rule_name, *ways, change='', **more):
    """Answer the question about one rule and one technique, as a person does."""
    url = f'{URL}&t={tid}&r={review.rule_id("SIEM: " + rule_name)}&step=ways' + ('&change=1' if change else '')
    data = {k: v for k, v in form(client, url, 'rv-form').items() if not k.startswith('catch/')}
    return client.post(
        url.replace('&step=ways', ''),
        data=no_to_rest({**data, **{f'catch/{n_of(tid, w)}': '1' for w in ways}, **more}),
    )


def result(aid):
    run = wz.get(common.S(), aid)['run']
    return asm.load_result(os.path.join(common.S().data, 'runs', run), CORE)


def undo(client, page):
    data = as_lists(form_fields(page, 'rv-undo'))
    return client.post('/rules/review/undo?set=my-rules', data=data, follow_redirects=False)


# ---------------------------------------------------------------- hints
def test_two_ways_are_compared_step_by_step_with_a_reason():
    rows = wy.rows(CORE, {}, TASK)
    found = hints.pairs(CORE, TASK, rows)
    assert len(found) == 3 and all(re.fullmatch(r'\d+ of \d+ steps are similar\.', p['reason']) for p in found)
    for p in found:
        a, b = (sum(len(s) for s in p[x]['steps'][:1]) for x in ('a', 'b'))
        assert p['keep'] == (p['b'] if b > a else p['a'])['way']  # the one that says more stays
        seen = [x['step'] for pair in p['rows'] for x in pair if x]
        assert sorted(seen) == sorted(s for x in ('a', 'b') for s in p[x]['steps'][0])  # no step is lost or shown twice


def test_a_possible_repeat_is_only_a_hint():
    """Every pair comes from the hint the ways page already had; nothing is chosen, and an answered pair is not asked again."""
    for tid in list(wy.catalogue(CORE))[:150]:
        rows = wy.rows(CORE, {}, tid)
        hints.pairs(CORE, tid, rows)
        assert not any(w['choice'] or w['rules'] or w['repeats'] for w in rows)
    ns = names(TASK)
    p = hints.pairs(CORE, TASK, wy.rows(CORE, {}, TASK))[0]
    drop = next(w['way'] for w in (p['a'], p['b']) if w['way'] != p['keep'])
    out = wy.apply(
        CORE, attack(CORE), [], {}, {TASK: [{'way': drop, 'choice': 'other', 'repeats': p['keep'], 'rules': []}]}
    )
    assert not out.errors and len(ns) == 8
    assert len(hints.pairs(CORE, TASK, wy.rows(CORE, out.ways, TASK))) == 2


def test_a_rule_name_points_to_a_way_by_rare_words_or_to_nothing():
    rows = wy.rows(CORE, {}, TASK)
    found = hints.fits(CORE, TASK, rows, 'Task made with schtasks')
    assert found and all('schtasks' in ' '.join(x).casefold() for x in found.values())
    assert not hints.fits(CORE, TASK, rows, 'Scheduled task alert')  # every way has these words
    assert not hints.fits(CORE, TASK, rows, '')


def test_the_steps_shown_are_the_words_of_mitre():
    """Every step that is shown is in MITRE's list, word for word, and none is lost."""
    for tid, listed in list(wy.catalogue(CORE).items())[:200]:
        rows = wy.rows(CORE, {}, tid)
        look = hints.steps_for(CORE, tid, rows, ['A rule about something'])
        for w in listed:
            assert sorted(s['step'] for s in look[wy.norm(w['way'])]) == sorted(w['steps'][0]), tid


@pytest.mark.parametrize(
    ('tid', 'name', 'way', 'starts'),
    [
        (
            'T1204.002',
            'Office program starts a command shell',
            'Open malicious file/attachment',
            'Macro/script launches',
        ),
        (ONE, 'LSASS memory opened by an unknown program', 'Dump LSASS Memory', 'Identify the LSASS process'),
        (
            TASK,
            'Task made with schtasks',
            'Remote scheduled task creation via schtasks',
            'Execute “schtasks.exe /S',
        ),
        (
            'T1566.001',
            'Word or Excel starts a script',
            'Send spearphishing email with malicious attachment',
            'Malicious macro launches',
        ),
        (
            T,
            'Encoded PowerShell command line',
            'PowerShell in‑memory execution',
            'PowerShell is invoked with -EncodedCommand',
        ),
    ],
)
def test_the_step_closest_to_the_rule_comes_first(tid, name, way, starts):
    steps = hints.steps_for(CORE, tid, wy.rows(CORE, {}, tid), [name])[wy.norm(way)]
    assert steps[0]['near'] and steps[0]['step'].startswith(starts), steps[0]
    assert not any(s['near'] for s in steps[1:])


@pytest.mark.parametrize('name', ['', 'Alert 17', 'Suspicious activity on a server'])
def test_steps_are_shown_equally_when_none_fits_the_rule(client, name):
    rows = wy.rows(CORE, {}, TASK)
    look = hints.steps_for(CORE, TASK, rows, [name])
    assert not any(s['near'] for steps in look.values() for s in steps)
    if name:
        common.save_rules([rule(name, TASK, 3)], 'x')
        page = client.get(f'{URL}&t={TASK}&step=ways').text
        assert 'Closest to your rule' not in page and 'Yes: the rule finds one of the steps' in page


def test_a_step_of_several_ways_is_marked_as_no_proof(client):
    """Making a task the normal way is also the first step of the ways that hide it."""
    look = hints.steps_for(CORE, TASK, wy.rows(CORE, {}, TASK), ['Task made with schtasks'])
    hidden = look[wy.norm('Create hidden scheduled task by deleting Security Descriptor')]
    make = next(s for s in hidden if s['step'].startswith('Create a scheduled task normally'))
    assert make['shared'] and not next(s for s in hidden if 'Delete the task' in s['step'])['shared']
    common.save_rules([rule('Task made with schtasks', TASK, 3)], 'x')
    assert 'Finding it does not prove this way' in client.get(f'{URL}&t={TASK}&step=ways').text


def test_the_words_that_differ_are_marked_and_equal_names_are_a_possible_repeat():
    said = hints.marked('Delete or modify the value', 'Delete the value')
    assert [w.strip() for w, new in said if new] == ['or modify'] or 'modify' in ''.join(w for w, new in said if new)
    pairs = [{p['a']['way'], p['b']['way']} for p in hints.pairs(CORE, SVC, wy.rows(CORE, {}, SVC))]
    assert {'Remote Service Creation', 'Remote Windows Service Creation'} in pairs


# ---------------------------------------------------------------- the questions
def test_the_quick_questions_come_first_and_count_nothing_until_answered(client):
    common.save_rules([rule('Dump', ONE, 3), rule('PS', T, 2)], 'x')
    page = client.get(URL).text
    assert 'id="rv-quick"' in page and 'T1003.001' in page and shown(page, 'answered') == '0 of 2'
    before, key = common.base_of('my-rules'), f'ans/{ONE}/{review.rule_id("SIEM: Dump")}'
    data = form(client, URL, 'rv-quick')
    assert key not in data  # nothing is chosen in advance
    r = client.post(URL, data=data, follow_redirects=False)  # no answer: nothing saved, on with the next one
    assert r.status_code == 303 and common.base_of('my-rules') == before and saved() == {}
    assert f't={T}' in r.headers['location']
    r = client.post(URL, data={**data, key: 'yes'})
    assert choices(ONE) == {names(ONE)[0]: 'rule'} and saved()[ONE][0]['rules']
    assert 'id="rv-form"' in r.text and 'T1003.001 LSASS Memory, 1 of 1 way' in r.text


@pytest.mark.parametrize(('answer', 'choice'), [('no', 'none'), ('na', 'na')])
def test_the_other_quick_answers(client, answer, choice):
    common.save_rules([rule('Dump', ONE, 3)], 'x')
    client.post(URL, data={**form(client, URL, 'rv-quick'), KEY: answer})
    assert choices(ONE) == {names(ONE)[0]: choice}
    assert [r['techniques'] for r in common.my_rules('my-rules')] == [[ONE]]  # the rule itself is not touched


def test_yes_and_cannot_happen_is_refused_and_keeps_the_answers(client):
    common.save_rules([rule('Dump', ONE, 3), rule('Memory', ONE, 3)], 'x')
    data = form(client, URL, 'rv-quick')
    other = f'ans/{ONE}/{review.rule_id("SIEM: Memory")}'
    r = client.post(URL, data={**data, KEY: 'na', other: 'yes'})
    assert r.status_code == 422 and 'together. Choose one.' in r.text and saved() == {}
    kept = as_lists(form_fields(r.text, 'rv-quick'))
    assert (kept[KEY], kept[other]) == (['na'], ['yes'])


def test_one_technique_saves_what_the_ways_page_would_save(client):
    common.save_rules([rule('PS', T, 3)], 'x')
    way = names()[1]
    answer(client, T, 'PS', way)
    posted = {T: [{'way': way, 'choice': 'rule', 'rules': ['SIEM: PS']}]}
    assert saved() == wy.apply(CORE, attack(CORE), common.my_rules('my-rules'), {}, posted).ways
    assert choices(T) == {n: 'rule' if n == way else 'none' for n in names()}


def test_the_same_attack_is_asked_first_and_alone_and_counts_as_one_only_after_the_answer(client):
    common.save_rules([rule('Task', TASK, 3)], 'x')
    page = client.get(f'{URL}&t={TASK}').text
    assert 'Compare ways' in page and 'name="catch/' not in page and 'type="checkbox"' not in page
    assert re.findall(r'type="radio"[^>]*> ([^<]+)<', page)[:2] == ['Same', 'Different or not sure']
    data = form(client, f'{URL}&t={TASK}', 'rv-same')
    assert not any(k.startswith('same/') for k in data)  # nothing is chosen in advance
    p = hints.pairs(CORE, TASK, wy.rows(CORE, {}, TASK))[0]
    keep, drop = p['keep'], next(w['way'] for w in (p['a'], p['b']) if w['way'] != p['keep'])
    r = client.post(URL, data={**data, f'same/{n_of(TASK, drop)}': keep})
    assert saved() == {} and r.text.count('class="rv-way"') == 7  # one line and one box for the two
    line = next(x for x in r.text.split('class="rv-way"') if f'data-way="{keep}"' in x)
    assert 'Duplicate' in line and 'line-through' not in r.text
    client.post(URL, data=no_to_rest({**as_lists(form_fields(r.text, 'rv-form')), f'catch/{n_of(TASK, keep)}': '1'}))
    r = wy.result(CORE, saved(), TASK)
    assert (r['covered'], r['applicable']) == (1, 7)
    assert choices(TASK)[keep] == 'rule' and choices(TASK)[drop] == 'other'
    # and back: different after all
    data = form(client, f'{URL}&t={TASK}&step=same&change=1', 'rv-same')
    assert data[f'same/{n_of(TASK, drop)}'] == [keep]
    r = client.post(f'{URL}&change=1', data={**data, f'same/{n_of(TASK, drop)}': ''})
    client.post(f'{URL}&change=1', data=no_to_rest(as_lists(form_fields(r.text, 'rv-form'))))
    assert wy.result(CORE, saved(), TASK)['applicable'] == 8


def test_without_an_answer_two_ways_stay_two(client):
    common.save_rules([rule('Task', TASK, 3)], 'x')
    r = client.post(URL, data=form(client, f'{URL}&t={TASK}', 'rv-same'))
    assert r.text.count('class="rv-way"') == 8


# ---------------------------------------------------------------- a rule that was never asked about
def test_a_new_rule_on_an_answered_technique_is_asked_about_on_its_own(client):
    ws = names()
    common.save_rules([rule('Download cradle', T, 3)], 'x')
    answer(client, T, 'Download cradle', ws[0], ws[1])
    assert review.of_set(common.S(), 'my-rules')['open'] == {}
    common.save_rules([*common.my_rules('my-rules'), rule('Encoded PowerShell command line', T, 3)], 'x')
    q = review.of_set(common.S(), 'my-rules')
    assert q['open'] == {T: {'SIEM: Encoded PowerShell command line': 'new'}} and q['answered'] == []
    page = client.get(URL).text
    assert 'New rule: not reviewed.' in page and 'Ways reviewed' not in page
    assert '<h1 id="rv-rule">SIEM: Encoded PowerShell command line' in page
    row = client.get('/rules').text.split('Encoded PowerShell command line', 1)[1].split('</tr>')[0]
    assert 'Not reviewed' in row and 'ways_of_rule' not in row
    answer(client, T, 'Encoded PowerShell command line', 'PowerShell in‑memory execution')
    on = {e['way']: [r[1] for r in e['rules']] for e in saved()[T] if e.get('rules')}
    assert on[ws[0]] == ['Download cradle'] and on['PowerShell in‑memory execution'] == [
        'Encoded PowerShell command line'
    ]
    assert review.of_set(common.S(), 'my-rules')['open'] == {}


def test_a_rule_that_catches_none_of_the_ways_is_not_asked_about_for_ever(client):
    common.save_rules([rule('PS', T, 3), rule('Mail', T, 3)], 'x')
    answer(client, T, 'PS', names()[0])
    answer(client, T, 'Mail')
    assert review.of_set(common.S(), 'my-rules')['open'] == {}
    row = client.get('/rules').text.split('<b>Mail</b>')[1].split('</tr>')[0]
    assert shown(row, 'ways_of_rule', T) == '0' and 'Not reviewed' not in row


@pytest.mark.parametrize(
    ('change', 'why'),
    [
        ({'name': 'Certutil download'}, 'name'),
        ({'applies_to': ['workstations', 'servers']}, 'groups'),
        ({'score': 4}, ''),
        ({'applies_to': ['workstations']}, ''),
    ],
)
def test_a_rule_is_asked_about_again_when_a_change_can_change_the_answer(client, change, why):
    old = rule('Encoded PowerShell', T, 3) | {'applies_to': ['workstations']}
    common.save_rules([old], 'x')
    answer(client, T, 'Encoded PowerShell', names()[0])
    before = saved()[T]
    new = {**old, **change}
    common.save_rules([new], 'x', renamed={('siem', 'encoded powershell'): ('siem', new['name'].casefold())})
    found = review.of_set(common.S(), 'my-rules')['open']
    assert [*found.get(T, {}).values()] == ([why] if why else [])
    assert [e['way'] for e in saved()[T] if e.get('rules')] == [
        e['way'] for e in before if e.get('rules')
    ]  # kept meanwhile


def test_a_technique_added_to_a_rule_is_asked_about(client):
    common.save_rules([rule('PS', T, 3), rule('Dump', ONE, 3)], 'x')
    answer(client, T, 'PS', names()[0])
    client.post(URL, data={**form(client, URL, 'rv-quick'), KEY: 'yes'})
    rules = common.my_rules('my-rules')
    rules[1]['techniques'] = [ONE, T]
    common.save_rules(rules, 'x')
    assert review.of_set(common.S(), 'my-rules')['open'] == {T: {'SIEM: Dump': 'new'}}


def test_three_rules_on_one_technique_are_three_questions_that_name_their_rule(client):
    rules = ['Encoded PowerShell command line', 'Script file started from a download folder', 'Reflection load']
    common.save_rules([rule(x, T, 3) for x in rules], 'x')
    page = client.get(URL).text
    for i, name in enumerate(rules):
        assert f'<h1 id="rv-rule">SIEM: {name}</h1>' in page and f'>Rule {i + 1} of 3</p>' in page
        assert page.count('aria-labelledby="rv-name-') == 4  # each pair of buttons is named by its way
        if i < 2:
            assert f'Next rule: <b>SIEM: {rules[i + 1]}</b>' in page
        page = client.post(URL, data=no_to_rest({**as_lists(form_fields(page, 'rv-form')), 'catch/0': '1'})).text
    assert [r[1] for r in saved()[T][0]['rules']] == sorted(rules) and review.of_set(common.S(), 'my-rules')[
        'open'
    ] == {}


def test_the_count_is_of_saved_answers_only(client):
    common.save_rules([rule('PS', T, 3), rule('Task', TASK, 3)], 'x')
    count = lambda page: shown(page, 'ways_all', within='rv-count')
    assert count(client.get(f'{URL}&t={T}').text) == '0 of 0'
    answer(client, T, 'PS', names()[0])
    for url in (URL, f'{URL}&t={TASK}', f'{URL}&t={TASK}&step=ways', f'{URL}&t={T}&change=1'):
        assert count(client.get(url).text) == '1 of 4', url


def test_undo_opens_the_question_again_and_keeps_the_history(client):
    common.save_rules([rule('Dump', ONE, 3)], 'x')
    text = common.rulestore().read('my-rules')
    page = client.post(URL, data={**form(client, URL, 'rv-quick'), KEY: 'yes'}).text
    r = undo(client, page)
    assert r.status_code == 303 and saved() == {} and common.rulestore().read('my-rules') == text
    assert len(common.rulestore().history('my-rules')) == 3
    assert undo(client, page).status_code == 409  # the same button in an old window


def test_undo_never_takes_back_a_later_change(client):
    common.save_rules([rule('Dump', ONE, 3)], 'x')
    page = client.post(URL, data={**form(client, URL, 'rv-quick'), KEY: 'yes'}).text
    common.save_rules([*common.my_rules('my-rules'), rule('Later', T, 2)], 'x', ways=saved())
    r = undo(client, page)
    assert r.status_code == 409 and len(common.my_rules('my-rules')) == 2 and choices(ONE)


def test_answers_from_an_old_window_are_kept_but_not_saved(client):
    common.save_rules([rule('Dump', ONE, 3)], 'x')
    data = form(client, URL, 'rv-quick')
    common.save_rules([rule('Dump', ONE, 3), rule('PS', T, 2)], 'x')
    r = client.post(URL, data={**data, KEY: 'yes'})
    assert r.status_code == 409 and saved() == {} and as_lists(form_fields(r.text, 'rv-quick'))[KEY] == ['yes']


def test_from_step_3_only_the_techniques_of_the_threat_are_asked_and_it_leads_back(client):
    common.save_rules([rule('PS', T, 2), rule('Dump', ONE, 3)], 'x')  # the threat has T1059.001, not T1003.001
    logs(client)
    aid = assess(client, 'Paper Fox')
    page = client.get(f'/assess/{aid}/detection').text
    url = f'/rules/review?set=my-rules&threat=a:{aid}'
    assert 'id="ways-next"' in page and url.replace('&', '&amp;') in page
    text = client.get(url).text
    assert shown(text, 'answered').endswith(' of 1') and 'Paper Fox' in text and ONE not in text
    r = client.post(url, data=no_to_rest({**form(client, url, 'rv-form'), f'catch/{n_of(T, names()[0])}': '1'}))
    assert 'Techniques without a rule (2)' in r.text and 'No rule for all 2' in r.text
    done = client.post(url, data={**form(client, url, 'rv-none'), 'all': '1'})
    assert set(saved()) == {'T1059.001', 'T1204.002', 'T1566.001'} and set(choices('T1566.001').values()) == {'none'}
    # nothing is left: by itself back to step 3, which names the threat and not the whole rule set
    assert done.url.path == f'/assess/{aid}/detection' and 'id="ways-next"' not in done.text
    assert 'id="ways-answered"' in done.text and '<b>Ways reviewed:</b>' in done.text
    assert undo(client, done.text).status_code == 303 and 'T1566.001' not in saved()


def test_a_rule_without_the_technique_is_picked_and_then_asked_about(client):
    common.save_rules([rule('PS', T, 2), rule('Mail with a bad link', ONE, 3)], 'x')
    logs(client)
    url = f'/rules/review?set=my-rules&threat=a:{assess(client, "Paper Fox")}'
    client.post(url, data=no_to_rest({**form(client, url, 'rv-form'), 'catch/0': '1'}))
    data = form(client, url, 'rv-none')
    assert not any(k.startswith('has/') for k in data)
    wrong = client.post(url, data={**data, 'has/T1566.001': 'rule', 'pick/T1566.001': 'No such rule'})
    assert wrong.status_code == 422 and 'there is no rule “No such rule”' in wrong.text and 'T1566.001' not in saved()
    r = client.post(
        url,
        data={**data, 'has/T1204.002': 'none', 'has/T1566.001': 'rule', 'pick/T1566.001': 'SIEM: Mail with a bad link'},
    )
    assert common.my_rules('my-rules')[1]['techniques'] == [ONE, 'T1566.001'] and set(
        choices('T1204.002').values()
    ) == {'none'}
    assert 'Mail with a bad link' in r.text and 'id="rv-quick"' in r.text and 'T1566.001' in r.text


def test_the_rules_page_names_one_next_step(client):
    """And when every rule is answered, none: an assessment starts on its own page."""
    common.save_rules([rule('Dump', ONE, 3), rule('PS', T, 2)], 'x')
    page = client.get('/rules').text
    assert page.count('id="next-go"') == 1 and shown(page, 'unanswered') == '2' and '>Review ways (2)</a>' in page
    client.post(URL, data={**form(client, URL, 'rv-quick'), KEY: 'yes'})
    client.post(URL, data=no_to_rest(form(client, URL, 'rv-form')))
    page = client.get('/rules').text
    assert 'id="next-go"' not in page and shown(page, 'ways_all') == '1 of 5' and 'href="/assess"' not in page


def public(tid, way, *said):
    sources = [s for s in plugins.rule_sources() if s.read]
    return hints.public_rules(CORE, tid, wy.rows(CORE, {}, tid), way, sources, said)


@pytest.mark.parametrize(
    'tid, way, rule_name, about, not_about',
    [
        ('T1204.002', 0, 'Office program starts a command shell', 'office|outlook|word|excel', 'explorer'),
        ('T1053.005', 0, 'Task made with schtasks', 'schtasks', 'registry'),
        ('T1059.001', 3, 'Encoded PowerShell command line', 'encoded|base64', 'reflection'),
        ('T1003.001', 0, 'LSASS memory opened by an unknown program', 'lsass', '^$'),
        ('T1021.002', 0, 'File copied to ADMIN$', 'share', 'pipe'),
    ],
)
def test_a_public_rule_looks_for_the_same_as_the_users_rule(tid, way, rule_name, about, not_about):
    """They were chosen by one word ("explorer") of the way, whatever the user's rule was."""
    found = public(tid, names(tid)[way], rule_name)
    assert found and len(found) <= 2
    for x in found:
        assert re.search(about, x['title'], re.I) and not re.search(not_about, x['title'], re.I), x['title']
        assert x['looks_for'] and x['licence'] and x['words']


def test_no_public_rule_rather_than_a_poor_one():
    way = names(TASK)[0]
    assert public(TASK, way) == public(TASK, way, '') == []  # nothing is known of the user's rule
    assert public(TASK, way, 'Use case 17') == [] and public(TASK, 'No such way', 'schtasks') == []
    assert public('T1204.002', names('T1204.002')[0], 'Mailbox rule forwards to an outside address') == []
    # the rule's own search says it when its name does not
    assert public(TASK, way, 'Use case 17 process = schtasks.exe and command line has /create')


def test_public_rules_are_read_before_they_are_asked_for(monkeypatch):
    seen = []
    monkeypatch.setattr(rule_sources, 'index', lambda core, source: seen.append(source.id))
    rule_sources.warm(CORE)
    assert seen == [s.id for s in plugins.rule_sources()]


def test_help_on_request_and_wrong_addresses(client):
    common.save_rules([rule('Task', TASK, 3)], 'x')
    fits = client.post(
        '/rules/review/fits?set=my-rules', data={'t': TASK, 'text': 'process where command line has "schtasks /create"'}
    ).json()['fits']
    assert fits and set(fits) <= set(names(TASK)) and saved() == {}
    assert (
        client.get('/rules/review/public', params={'set': 'my-rules', 't': TASK, 'way': names(TASK)[0]}).status_code
        == 200
    )
    assert client.get(f'{URL}&t=T9999').status_code == 404
    assert client.get('/rules/review?set=nothing-here').status_code == 404
    assert client.get(f'{URL}&done=<script>x</script>').text.count('<script>x') == 0


def test_rules_that_say_the_same_are_asked_together():
    rules = [
        rule('Encoded PowerShell command', T, 3),
        rule('Encoded PowerShell command line', T, 2),
        rule('Mail link', T, 2),
    ]
    groups = hints.alike_rules(rules)
    assert [len(g) for g in groups] == [2, 1]
    assert [len(g) for g in hints.alike_rules([rules[0], rule('Encoded PowerShell command', T, 3, 'EDR')])] == [1, 1]


def test_the_queue_is_true(client):
    common.save_rules([rule('Dump', ONE, 3), rule('PS', T, 2), rule('Clear', 'T1070.001', 2)], 'x')
    q = review.of_set(common.S(), 'my-rules')
    assert (q['quick'], q['choice'], q['no_ways'], q['answered']) == ([ONE], [T], ['T1070.001'], [])


def test_the_report_never_advises_to_build_a_rule_that_waits_for_its_answer(client):
    common.save_rules([rule('Download cradle', T, 3)], 'x')
    logs(client)
    aid = assess(client, 'Paper Fox')
    answer(client, T, 'Download cradle', names()[0])
    common.save_rules([*common.my_rules('my-rules'), rule('Encoded PowerShell command line', T, 3)], 'x')
    client.post(f'/assess/{aid}/detection', data=form(client, f'/assess/{aid}/detection', 'tech-form'))
    res = result(aid)
    tech = next(t for t in res['techniques'] if t['id'] == T)
    assert tech['unanswered'] == ['SIEM: Encoded PowerShell command line']
    row = next(r for r in report.suggested_gaps(res) if r['techniques'] == T)
    assert row['recommendation'].startswith('First review the ways of SIEM: Encoded PowerShell command line. Then:')
    page = client.get(f'/assess/{aid}/results').text
    assert 'id="next-unanswered"' in page and 'out of date' not in page
    answer(client, T, 'Encoded PowerShell command line', 'PowerShell in‑memory execution')
    client.post(f'/assess/{aid}/detection', data=form(client, f'/assess/{aid}/detection', 'tech-form'))
    res = result(aid)
    assert 'unanswered' not in next(t for t in res['techniques'] if t['id'] == T)
    row = next(r for r in report.suggested_gaps(res) if r['techniques'] == T)
    assert 'First answer' not in row['recommendation'] and 'in‑memory' not in row['recommendation']


def test_paths_and_keys_with_a_space_are_one_piece_in_the_code_font():
    key = r'HKLM\Software\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
    assert str(common.code_text(f'the registry (e.g., {key})')) == f'the registry (e.g., <code>{key}</code>)'
    path = r'C:\Program Files (x86)\Tool\a.exe'
    assert str(common.code_text(f'runs {path} now')) == f'runs <code>{path}</code> now'


def test_the_number_of_a_rule_is_its_place_among_all_rules_of_the_attack(client):
    """The list above the third rule said "1 Use case 17", and the line under it "3 of 3"."""
    common.save_rules(
        [rule('Made with schtasks', TASK, 2), rule('Hidden one', TASK, 3), rule('Use case 17', TASK, 2)], 'x'
    )
    turns = lambda: re.findall(
        r'<li [^>]*>([^<]*)</li>', client.get(f'/rules/review?set=my-rules&t={TASK}&step=ways').text
    )
    assert [x[0] for x in turns()] == ['1', '2', '3']

    asks = review.questions(TASK, common.my_rules('my-rules'), {}, ['SIEM: Use case 17'])
    assert [(x['n'], x['of']) for x in asks] == [(3, 3)]
