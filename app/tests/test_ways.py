"""Detection by ways: MITRE's list, the page, the workbook, and the count that a run keeps beside DeTT&CT's score."""

import csv
import html
import io
import json
import os
import re
import zipfile

import pytest

from kashif.engine import runs as runsmod
from kashif.engine.attack import attack
from kashif.services import assessment as asm
from kashif.services import compare, myrules, rulesets, ways_excel, wizard
from kashif.services import report as rpt
from kashif.services import ways as wy
from kashif.web import common
from tests.conftest import CORE
from tests.formparse import form_fields
from tests.results import result, technique
from tests.shown import said, shown, table
from tests.test_rule_sets import IDS, assess, logs, rule, save

T = 'T1059.001'


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def names(tid=T):
    return [w['way'] for w in wy.catalogue(CORE)[tid]]


def pick(way, choice, *labels, **kw):
    if kw.get('new') is True:
        kw['new'] = labels
    return {'way': way, 'choice': choice, 'rules': list(labels), **kw}


def put(posted, name='my-rules'):
    s = common.S()
    out = wy.apply(CORE, attack(CORE), common.my_rules(name), rulesets.read_ways(s, name), posted)
    assert not out.errors, out.errors
    common.save_rules(out.rules, 'ways', name, ways=out.ways)
    return out


def fields(client, url, form='ways-form'):
    """The fields of a page's form as {name: [values]}, like a browser sends them."""
    page = client.get(url)
    assert page.status_code == 200, page.text[:300]
    return as_lists(form_fields(page.text, form))


def as_lists(pairs):
    out = {}
    for k, v in pairs:
        out.setdefault(k, []).append(v)
    return out


def choose(data, tid, way, *labels, reason='', new=(), repeats=''):
    """Set one way in the fields of the page, like a user does."""
    end = next(k for k, v in data.items() if k.startswith(f'way/{tid}/') and v == [way]).split('/', 1)[1]
    data.update(
        {f'rule/{end}': list(labels), f'new/{end}': list(new), f'reason/{end}': [reason], f'repeats/{end}': [repeats]}
    )


# ------------------------------------------------------------------ MITRE's list
def test_the_list_fits_attack_18_1_and_merges_two_spellings():
    ways, att = wy.catalogue(CORE), attack(CORE)
    assert len(ways) == 687 and sum(len(w) for w in ways.values()) == 1563
    assert set(att.techniques) - set(ways) == {'T1070.001', 'T1070.002', 'T1656', 'T1672'}
    assert not set(ways) - set(att.techniques)
    assert sum('space' in wy.norm(w) for w in names('T1036.006')) == 1
    assert sum('patchetw' in wy.norm(w) for w in names('T1562.006')) == 1
    assert names('T1567') == ['Upload to generic web service via HTTP POST']  # the file has "T1567 " with a space
    assert ways[T][0]['logs'] == ['Process Creation', 'Process Metadata']
    for ws in ways.values():
        assert all(w['way'] == w['way'].strip() and w['steps'] and all(w['steps']) for w in ws)
        assert all(x and ';' not in x and x != wy.NO_COMPONENT for w in ws for x in w['logs'])
        assert len({wy.norm(w['way']) for w in ws}) == len(ws)


def test_without_the_file_kashif_works_as_before(tmp_path):
    assert wy.catalogue(str(tmp_path)) == {}
    assert wy.result(str(tmp_path), {}, T) is None and wy.fingerprint(str(tmp_path), {}, [T]) == ''


# ------------------------------------------------------------------ choices
def test_one_choice_reviews_the_technique_and_nothing_else():
    rules = [rule('PS', T, 3)]
    out = wy.apply(CORE, attack(CORE), rules, {}, {T: [pick(names()[0], 'rule', 'SIEM: PS')]})
    assert not out.errors and out.changed == [T] and out.rules == rules
    assert [e['choice'] for e in out.ways[T]] == ['rule'] + ['none'] * (len(names()) - 1)
    r = wy.result(CORE, out.ways, T)
    assert (r['covered'], r['applicable']) == (1, len(names()))
    assert r['text'].startswith(f'Covered: {names()[0]} (SIEM: PS). Not covered: {names()[1]}')
    again = wy.apply(CORE, attack(CORE), rules, out.ways, {T: [pick(names()[0], 'rule', 'siem: ps')]})
    assert again.changed == [] and again.ways == out.ways
    assert wy.apply(CORE, attack(CORE), rules, {}, {T: [pick(n, '') for n in names()]}).changed == []


def test_what_cannot_happen_leaves_the_count():
    ns = names()
    out = wy.apply(CORE, attack(CORE), [], {}, {T: [pick(n, 'na') for n in ns]})
    r = wy.result(CORE, out.ways, T)
    assert (r['covered'], r['applicable']) == (0, 0) and r['text'].startswith('Not counted, not applicable: ')
    assert not wy.is_partly({'visibility': 4, 'detection': 3, 'ways': r})


def test_overlapping_ways_leave_the_count_and_are_named_apart():
    ns, rules = names(), [rule('PS', T, 3), rule('PS2', T, 1, 'EDR')]
    choices = [pick(ns[0], 'other', unnamed=True), pick(ns[1], 'rule', 'SIEM: PS', 'EDR: PS2'), pick(ns[2], 'na')]
    r = wy.result(CORE, wy.apply(CORE, attack(CORE), rules, {}, {T: choices}).ways, T)  # a file from before the names
    assert (r['covered'], r['applicable'], r['not_counted']) == (1, 2, 2)  # two rules on one way count once
    assert r['text'] == (
        f'Covered: {ns[1]} (EDR: PS2, SIEM: PS). Not covered: {ns[3]}. '
        f'Not counted, not applicable: {ns[2]}. '
        f'Not counted, duplicate: {ns[0]}.'
    )
    choices = [pick(ns[0], 'other', unnamed=True), *(pick(n, 'na') for n in ns[1:])]
    out = wy.apply(CORE, attack(CORE), [], {}, {T: choices})
    assert len(out.errors) == 1 and 'needs a way that is counted' in out.errors[0]


def test_a_repeat_names_the_way_it_repeats():
    """No named way, no save; and the named way must be counted itself."""
    ns, rules = names(), [rule('PS', T, 3)]
    do = lambda *cs, ways={}: wy.apply(CORE, attack(CORE), rules, ways, {T: list(cs)})
    says = lambda *cs: ' '.join(do(*cs).errors)
    assert 'duplicate of which way?' in says(pick(ns[0], 'other'))
    assert 'not a way of this technique' in says(pick(ns[0], 'other', repeats='nope'))
    assert 'duplicate of itself' in says(pick(ns[0], 'other', repeats=ns[0]))
    assert 'not counted either' in says(pick(ns[0], 'other', repeats=ns[1]), pick(ns[1], 'na'))
    assert 'not counted either' in says(pick(ns[0], 'other', repeats=ns[1]), pick(ns[1], 'other', repeats=ns[0]))
    out = do(pick(ns[0], 'other', repeats=ns[1].upper()), pick(ns[1], 'rule', 'SIEM: PS'), pick(ns[2], 'na'))
    assert not out.errors and out.ways[T][0] == {'way': ns[0], 'choice': 'other', 'repeats': ns[1]}
    assert wy.clean(out.ways) == out.ways == wy.follow_rules(out.ways, rules)
    r = wy.result(CORE, out.ways, T)
    assert r['text'].endswith(f'Counted as one with {ns[1]}: {ns[0]}.') and r['list'][0]['repeats'] == ns[1]
    assert wy.tally(r) == '1 of 2 ways; 1 duplicate; 1 not applicable'
    # the way it points to cannot be left out afterwards, and pointing to another way is a change
    assert 'not counted either' in ' '.join(do(pick(ns[1], 'na'), ways=out.ways).errors)
    other = do(pick(ns[0], 'other', repeats=ns[3]), ways=out.ways)
    assert other.changed == [T] and wy.fingerprint(CORE, other.ways, [T]) != wy.fingerprint(CORE, out.ways, [T])
    assert do(pick(ns[0], 'other'), ways=out.ways).changed == []
    assert not wy.mostly_left_out(wy.rows(CORE, out.ways, T))
    more = do(pick(ns[3], 'na'), ways=out.ways).ways
    assert wy.mostly_left_out(wy.rows(CORE, more, T))


def test_the_three_lines(client):
    """Labelled lines with their numbers, a shared rule named once, and the reason of each way that is left out."""
    t = 'T1053.005'
    ns, rules = names(t), [rule('Task', t, 3), rule('B', t, 1, 'EDR')]
    chosen = [pick(ns[0], 'other', repeats=ns[4]), pick(ns[1], 'na'), pick(ns[4], 'rule', 'SIEM: Task')]
    do = lambda *more: wy.result(CORE, wy.apply(CORE, attack(CORE), rules, {}, {t: [*chosen, *more]}).ways, t)
    covered, still_open, out = wy.lines(do(pick(ns[5], 'rule', 'SIEM: Task')))
    assert covered == {'kind': 'covered', 'label': 'Covered (2)', 'by': 'SIEM: Task', 'ways': [ns[4], ns[5]]}
    assert still_open['label'] == f'Not covered ({len(ns) - 4})' and out['label'] == 'Not counted (2)'
    assert out['ways'] == [f'{ns[0]} (duplicate of “{ns[4]}”)', f'{ns[1]} (not applicable)']
    assert wy.lines(do(pick(ns[5], 'rule', 'EDR: B')))[0]['ways'] == [f'{ns[4]} (SIEM: Task)', f'{ns[5]} (EDR: B)']
    alone = wy.lines(do())[0]
    assert alone['by'] == '' and alone['ways'] == [f'{ns[4]} (SIEM: Task)']
    macros = common.templates.get_template('_macros.html').module
    report = macros.ways(do(), True, 'note', 'in this environment')
    assert 'not applicable' in report and 'my environment' not in report
    # a run of the first version keeps its words, and gets no badge
    old = {'covered': 1, 'applicable': 2, 'text': 'Covered: a (r). Not covered: b.', 'list': []}
    assert '<b>1 of 2 ways has a rule.</b> Covered: a (r). Not covered: b.' in macros.ways(old)
    assert not macros.ways_badge(old).strip()


def test_the_hint_finds_the_repeats_and_never_decides(client):
    """Hinted only between a way with a confidence score and one without, in the 57 techniques where that fits.
    65 pairs: names that differ only in "Windows" are one (T1543.003)."""
    like = wy.alike(CORE)
    assert (len(like), sum(len(v) for v in like.values())) == (57, 130)
    ways = wy.catalogue(CORE)
    for t, pairs in like.items():
        by = {wy.norm(w['way']): w for w in ways[t]}
        for a, b in pairs.items():
            assert by[a]['scored'] != by[wy.norm(b)]['scored'] and wy.norm(pairs[wy.norm(b)]) == a
    assert like['T1021.002'][wy.norm('SMB Admin Share Access')] == 'SMB/Windows Admin Share Access'
    assert len(like['T1053.005']) == 6 and T not in like
    hinted = [n for v in like.values() for n in v]
    assert not any('icmp' in n and 'udp' in v[n] for v in like.values() for n in v) and len(hinted) == 130
    page = client.get('/rules/ways?q=T1021.002').text
    assert page.count('Possible duplicate') >= 2 and wy.rows(CORE, {}, 'T1021.002')[0]['choice'] == ''
    data = fields(client, '/rules/ways?q=T1021.002')
    client.post('/rules/ways?q=T1021.002', data={**data, 'reviewed/T1021.002': '1'})
    assert {e['choice'] for e in rulesets.read_ways(common.S())['T1021.002']} == {'none'}


def test_the_compare_window_asks_the_one_question_that_decides(client):
    """Real repeats differ in words and steps, so it does not ask for "the same steps"."""
    page = html.unescape(client.get('/rules/ways?show=all&q=T1053.005').text)
    window = page.split('id="way-compare"')[1].split('</dialog>')[0]
    assert 'Could a rule detect one and miss the other? Yes or not sure: keep both.' in window
    assert 'the one that covers more' in window and 'Swap' in window
    assert '<h3>Not counted</h3>' in window and '>Counted</label>' in window
    assert 'same order' not in page and 'Logs it needs' not in page and '<b>Logs:</b>' in page


def test_the_page_stays_short(client):
    """The explanation is folded once something is reviewed, and a rule without a way is what is worth saying."""
    common.save_rules([rule('PS', T, 3), rule('PS2', T, 1)], 'x')
    page = client.get(f'/rules/ways?q={T}').text
    assert 'Rules without a way: <b>SIEM: PS; SIEM: PS2<' in page
    put({T: [pick(names()[0], 'rule', 'SIEM: PS')]})
    page = client.get(f'/rules/ways?q={T}').text
    assert 'Rules without a way: <b>SIEM: PS2<' in page
    put({T: [pick(names()[1], 'rule', 'SIEM: PS2')]})
    assert 'Rules without a way' not in client.get(f'/rules/ways?q={T}').text
    ids = re.findall(r'id="w-([^"]+)"', client.get('/rules/ways?show=all').text)
    att = attack(CORE)
    at = [t['short'] for t in att.tactics]
    key = lambda t: (min(at.index(x) for x in att.techniques[t]['tactics']), t)
    assert ids == sorted(ids, key=key) and len(ids) == 40


def test_the_page_never_shows_a_bare_count_when_ways_were_left_out(client):
    t = 'T1053.005'
    ns = names(t)
    data = fields(client, f'/rules/ways?q={t}')
    for i in (0, 1, 2, 3, 6):
        choose(data, t, ns[i], reason='other', repeats=ns[4])
    page = client.post(f'/rules/ways?q={t}', data=data).text
    assert shown(page, 'ways', t) == f'0 of {len(ns) - 5}' and '; 5 duplicates' in page
    warn = r'<p class="box warn way-half">'
    assert re.search(warn, page) and not re.search(warn, client.get(f'/rules/ways?q={T}').text)
    data = fields(client, f'/rules/ways?q={t}')
    data[f'repeats/{t}/0'] = ['']  # the name taken away: nothing is lost, the old one stays
    client.post(f'/rules/ways?q={t}', data=data)
    assert rulesets.read_ways(common.S())[t][0]['repeats'] == ns[4]


def test_choices_from_before_several_rules_are_read_without_loss():
    """The form of the first version: one rule per way. Nothing changes: not the count, not whether results are out of date."""
    ns = names()
    old = {
        T: [
            {'way': ns[0], 'choice': 'rule', 'rule': ['EDR', 'Test']},
            {'way': ns[1], 'choice': 'none'},
            {'way': ns[2], 'choice': 'na'},
            {'way': ns[3], 'choice': 'none'},
            {'way': 'Mine', 'choice': 'none', 'own': True},
        ]
    }
    new = wy.clean(old)
    assert new[T][0] == {'way': ns[0], 'choice': 'rule', 'rules': [['EDR', 'Test']]} and new[T][1:] == old[T][1:]
    assert wy.clean(new) == new and wy.follow_rules(new, [rule('Test', T, 3, 'EDR')]) == new
    assert wy.count(wy.rows(CORE, new, T)) == (1, 4)
    assert wy.fingerprint(CORE, new, [T]) == 'ecf254e02eae3afb'  # what the first version stored in a run
    run = {'list': [{'way': ns[0], 'own': False, 'choice': 'rule', 'rule': 'EDR: Test'}]}
    now = {'list': [{'way': ns[0], 'own': False, 'choice': 'rule', 'rules': ['EDR: Test']}]}
    assert wy.comparable(run) == wy.comparable(now) and wy.comparable(None) is None


def test_a_rule_that_exists_is_never_tagged_but_a_new_one_is():
    rules = [rule('Mail', 'T1566.001', 3)]
    posted = {T: [pick(names()[0], 'rule', 'SIEM: Mail'), pick(names()[1], 'rule', 'EDR: New one', new=True)]}
    posted['T1047'] = [pick(names('T1047')[0], 'rule', 'EDR: New one')]
    out = wy.apply(CORE, attack(CORE), rules, {}, posted)
    assert not out.errors and out.rules[0] == rules[0]  # a new tag would change a score
    assert len(out.rules) == 2 and out.rules[1]['techniques'] == [T, 'T1047'] and out.rules[1]['score'] == 1
    assert out.rules[1]['system'] == 'EDR' and out.rules[1]['name'] == 'New one'
    assert myrules.split_label('Alert: odd logon') == ('Alert: odd logon', '')  # not a system: part of the name


@pytest.mark.parametrize(
    'choice, says',
    [
        (pick('Something else', 'none'), 'not in the list'),
        (pick('?', 'none', own=True), 'needs a name'),
        (pick('', 'rule', 'x', own=True), 'name of the own way'),
        (pick('PLACE', 'rule'), 'choose'),
        (pick('PLACE', 'rule', 'Not there'), 'there is no rule'),
        (pick('PLACE', 'maybe'), 'choose rules'),
        (pick('PLACE', 'na', 'x'), 'Take off the rule, or the reason'),
        (pick('PLACE', 'none', own=True), 'already'),
    ],
)
def test_wrong_choices_are_refused_with_a_reason(choice, says):
    choice['way'] = choice['way'].replace('PLACE', names()[0])
    out = wy.apply(CORE, attack(CORE), [], {}, {T: [choice]})
    assert len(out.errors) == 1 and says in out.errors[0] and T in out.errors[0]


def test_choices_follow_the_rules(client):
    common.save_rules([rule('PS', T, 3), rule('Other', T, 1)], 'x')
    put({T: [pick(names()[0], 'rule', 'SIEM: PS'), pick(names()[1], 'rule', 'SIEM: Other')]})
    form = {'name': 'PS renamed', 'system': 'EDR', 'techniques': T, 'score': '3', 'index': '0'}
    form['base'] = common.base_of('my-rules')
    assert client.post('/rules/save?set=my-rules', data=form, follow_redirects=False).status_code == 303
    entries = rulesets.read_ways(common.S())[T]
    assert entries[0]['rules'] == [['EDR', 'PS renamed']] and entries[1]['rules'] == [['SIEM', 'Other']]
    r = client.post('/rules/1/delete?set=my-rules', data={'base': common.base_of('my-rules')}, follow_redirects=False)
    assert r.status_code == 303
    entries = rulesets.read_ways(common.S())[T]
    assert entries[0]['choice'] == 'rule' and entries[1] == {'way': names()[1], 'choice': 'none'}


# ------------------------------------------------------------------ the page
def test_page_saves_only_what_was_chosen(client):
    common.save_rules([rule('PS', T, 3)], 'x')
    data = fields(client, '/rules/ways?q=T1059')
    before = common.base_of('my-rules')
    r = client.post('/rules/ways?q=T1059', data=data, follow_redirects=False)
    assert r.status_code == 303 and 'saved=0' in r.headers['location'] and common.base_of('my-rules') == before
    choose(data, T, names()[0], 'SIEM: PS')
    r = client.post('/rules/ways?q=T1059', data=data)
    assert r.status_code == 200 and 'id="ways-saved"' in r.text and shown(r, 'ways', T) == f'1 of {len(names())}'
    assert set(rulesets.read_ways(common.S())) == {T} and len(common.my_rules()) == 1


def test_own_way_is_marked_and_can_be_removed(client):
    data = fields(client, f'/rules/ways?q={T}')
    data.update({f'way/{T}/new': 'PowerShell from the build server', f'reason/{T}/new': 'na'})
    page = client.post(f'/rules/ways?q={T}', data=data).text
    assert '<span class="tag">own way</span>' in page
    assert 'own: true' in common.rulestore().read('my-rules')
    text = wy.result(CORE, rulesets.read_ways(common.S()), T)['text']
    assert text.endswith('Not counted, not applicable: PowerShell from the build server (own way).')
    data = fields(client, f'/rules/ways?q={T}')
    n = next(k for k, v in data.items() if v == ['PowerShell from the build server']).rsplit('/', 1)[1]
    client.post(f'/rules/ways?q={T}', data={**data, f'remove/{T}/{n}': '1'})
    assert [e['way'] for e in rulesets.read_ways(common.S())[T]] == names()


def test_two_windows_do_not_undo_each_other(client):
    first, second = fields(client, f'/rules/ways?q={T}'), fields(client, f'/rules/ways?q={T}')
    choose(first, T, names()[0], reason='na')
    assert client.post(f'/rules/ways?q={T}', data=first, follow_redirects=False).status_code == 303
    choose(second, T, names()[1], reason='na')
    r = client.post(f'/rules/ways?q={T}', data=second)
    assert r.status_code == 409 and 'changed in another window' in r.text
    again = as_lists(form_fields(r.text, 'ways-form'))
    assert client.post(f'/rules/ways?q={T}', data=again, follow_redirects=False).status_code == 303
    assert [e['choice'] for e in rulesets.read_ways(common.S())[T]][:3] == ['na', 'na', 'none']


def test_a_refused_page_keeps_what_was_typed_and_shows_what_is_saved(client):
    data = fields(client, f'/rules/ways?q={T}')
    end = f'{T}/0'
    data.update({f'add/{end}': ['Nobody knows it'], f'reason/{T}/1': ['na']})
    r = client.post(f'/rules/ways?q={T}', data=data)
    assert r.status_code == 422 and 'value="Nobody knows it"' in r.text and 'there is no rule' in r.text
    assert 'data-refused="yes"' in r.text and 'Not saved' in r.text
    assert re.search(r'way-count">Not reviewed', r.text) and 'one new version' not in r.text
    assert not common.rulestore().exists('my-rules')
    data = as_lists(form_fields(r.text, 'ways-form'))
    assert data[f'reason/{T}/1'] == ['na']
    data[f'addnew/{end}'] = ['1']  # the box for browsers without a script
    assert client.post(f'/rules/ways?q={T}', data=data, follow_redirects=False).status_code == 303
    assert [r['name'] for r in common.my_rules()] == ['Nobody knows it']
    assert [e['choice'] for e in rulesets.read_ways(common.S())[T]] == ['rule', 'na', 'none', 'none']


def test_a_repeat_is_offered_only_where_it_can_be_true(client):
    """T1003.001 has one way; leaving it out as a repeat would leave "0 of 0"."""
    options = lambda page, n, t: re.findall(
        r'<option value="(\w*)"', page[page.index(f'name="reason/{t}/{n}"') :].split('</select>')[0]
    )
    one = 'T1003.001'
    assert len(names(one)) == 1 and options(client.get(f'/rules/ways?q={one}').text, 0, one) == ['', 'na']
    page = client.get(f'/rules/ways?q={T}').text
    assert options(page, 0, T) == ['', 'na', 'other']
    assert '>Duplicate of</button>' in page and '>Not applicable</button>' in page and 'Count this way' not in page
    data = fields(client, f'/rules/ways?q={one}')
    choose(data, one, names(one)[0], reason='other')  # typed by hand: refused too
    assert client.post(f'/rules/ways?q={one}', data=data).status_code == 422


def test_leaving_a_way_out_never_takes_its_rule_off_silently(client):
    """Only the answer to the question (the field `drop`) takes a rule off."""
    common.save_rules([rule('PS', T, 3)], 'x')
    put({T: [pick(names()[0], 'rule', 'SIEM: PS')]})
    data, before = fields(client, f'/rules/ways?q={T}'), common.rulestore().read('my-rules')
    for rules in (['SIEM: PS'], []):  # without the script the tag is posted; with it the field is off
        data.update({f'rule/{T}/0': rules, f'reason/{T}/0': ['na']})
        r = client.post(f'/rules/ways?q={T}', data=data)
        assert r.status_code == 422 and 'Take off the rule, or the reason' in r.text
        assert as_lists(form_fields(r.text, 'ways-form'))[f'rule/{T}/0'] == ['SIEM: PS']
        assert common.rulestore().read('my-rules') == before
    data[f'drop/{T}/0'] = ['1']
    assert client.post(f'/rules/ways?q={T}', data=data, follow_redirects=False).status_code == 303
    assert rulesets.read_ways(common.S())[T][0] == {'way': names()[0], 'choice': 'na'} and len(common.my_rules()) == 1


def test_no_rule_at_all_is_said_with_one_tick(client):
    data = fields(client, f'/rules/ways?q={T}')
    client.post(f'/rules/ways?q={T}', data=data)
    assert rulesets.read_ways(common.S()) == {}
    client.post(f'/rules/ways?q={T}', data={**data, f'reviewed/{T}': '1'})
    assert [e['choice'] for e in rulesets.read_ways(common.S())[T]] == ['none'] * 4


def test_filters(client):
    listed = lambda q: re.findall(r'<section class="card way-card" id="w-([^"]+)"', client.get('/rules/ways?' + q).text)
    total = lambda q: int(re.search(r'id="ways-total">(\d+)', client.get('/rules/ways?' + q).text).group(1))
    assert total('show=all') == 691 and len(listed('show=all')) == 40 and len(listed('show=all&page=18')) == 11
    logs(client)  # Windows
    assert 400 < total('') < 691
    common.save_rules([rule('PS', T, 3), rule('Mail', 'T1566.001', 1)], 'x')
    # where to start: the techniques I have rules for, in the order of the report: by tactic, then by ID
    assert listed('') == ['T1566.001', T]
    assert listed('show=rules') == ['T1566.001', T] and listed('show=rules&tactic=initial-access') == ['T1566.001']
    put({T: [pick(names()[0], 'rule', 'SIEM: PS')]})
    assert listed('show=partly') == [T] and T not in listed('show=open&q=T1059')
    aid = assess(client, 'one')
    assert sorted(listed(f'show=all&threat=a:{aid}')) == sorted(IDS)
    scenario = common.tstore().list()[0]
    assert sorted(listed(f'show=all&threat=s:{scenario}')) == sorted(IDS)
    assert sorted(listed(f'threat=a:{aid}')) == sorted(listed(f'show=threat&threat=a:{aid}')) == sorted(IDS)
    page = client.get('/rules/ways?show=threat').text
    assert '>Threat <select' in page and f'value="a:{aid}"' in page and f'value="s:{scenario}"' in page
    assert listed('show=all&q=' + names('T1047')[0].replace(' ', '+'))  # the name of a way is found too


# ------------------------------------------------------------------ the workbook
def upload(client, table, name='ways.csv', set_name='my-rules'):
    buf = io.StringIO()
    csv.writer(buf).writerows(table)
    return client.post(f'/rules/upload?set={set_name}', files={'file': (name, buf.getvalue().encode())})


def confirm(client, page):
    url = re.search(r'action="(/rules/ways/upload/[^"]+)"', page.text).group(1)
    return client.post(url, data=dict(form_fields_of(page.text, url)), follow_redirects=False)


def form_fields_of(text, url):
    return [('base', re.search(r'name="base" value="([^"]*)"', text[text.index(url) :]).group(1))]


def test_page_and_workbook_save_the_same_file(client):
    for s in ('by-page', 'by-excel'):
        common.save_rules([rule('PS', T, 3), rule('Mail', 'T1566.001', 1)], 'x', s)
    ns, own = names(), 'My own way'
    data = fields(client, f'/rules/ways?set=by-page&q={T}')
    choose(data, T, ns[0], reason='other', repeats=ns[2])
    choose(data, T, ns[1], reason='na')
    choose(data, T, ns[2], 'SIEM: PS', 'SIEM: Brand new', 'SIEM: Mail', new=['SIEM: Brand new'])
    data.update({f'way/{T}/new': own})
    assert client.post(f'/rules/ways?set=by-page&q={T}', data=data, follow_redirects=False).status_code == 303

    r = client.get(f'/rules/ways.xlsx?set=by-excel&q={T}')
    table = myrules.xlsx_table(r.content)
    assert table[0] == ways_excel.HEAD and [row[3] for row in table[1:]] == ns
    table = [row + [''] * (len(table[0]) - len(row)) for row in table]
    table[1][ways_excel.REASON] = 'covered by another way of this technique'  # the words of before
    table[1][ways_excel.REPEATS] = ns[2].upper()
    table[2][ways_excel.REASON] = 'Cannot happen in my environment'
    table[3][ways_excel.RULES] = 'SIEM: Mail;SIEM: Brand new; siem: ps'
    table.append([T, '', '', own, 'my own'])
    page = upload(client, table, set_name='by-excel')
    assert page.status_code == 200 and 'id="ways-new-rules"' in page.text and '1 of 3' in page.text
    assert not rulesets.read_ways(common.S(), 'by-excel')  # nothing saved yet
    assert confirm(client, page).status_code == 303
    texts = [common.rulestore().read(s) for s in ('by-page', 'by-excel')]
    assert texts[0] == texts[1] and 'own: true' in texts[0] and f'repeats: {ns[2]}' in texts[0]

    # the workbook of the result says the same, and uploading it changes nothing
    data = client.get('/rules/ways.xlsx?set=by-excel&show=rules').content
    r = client.post('/rules/upload?set=by-excel', files={'file': ('w.xlsx', data)})
    assert r.status_code == 200 and 'id="ways-same"' in r.text


def test_the_workbook_counts_without_being_calculated():
    """LibreOffice and Excel's Protected View show the stored result of a formula."""
    ns, rules = names(), [rule('PS', T, 3)]
    chosen = [pick(ns[0], 'other', repeats=ns[2]), pick(ns[1], 'na'), pick(ns[2], 'rule', 'SIEM: PS')]
    ways = wy.apply(CORE, attack(CORE), rules, {}, {T: chosen}).ways
    data = ways_excel.workbook(CORE, attack(CORE), [T, 'T1047'], rules, ways, 'x')
    sheet = zipfile.ZipFile(io.BytesIO(data)).read('xl/worksheets/sheet2.xml').decode()
    stored = [int(v) for v in re.findall(r'</f><v>(\d+)</v>', sheet)]
    n = len(names('T1047'))
    assert stored == [4, 1, 1, 2, 0, n, 0, 0, 0, n]


def test_the_first_workbook_still_uploads_and_empty_cells_mean_no_rule(client):
    common.save_rules([rule('PS', T, 3), rule('a; b', T, 1)], 'x')
    ns, head = names(), ['technique', 'way', 'whose way', 'my rule']
    old = [
        head,
        [T, ns[0], 'MITRE', 'SIEM: PS'],
        [T, ns[1], 'MITRE', 'Not applicable'],
        [T, ns[2], 'MITRE', 'SIEM: a; b'],
    ]
    assert confirm(client, upload(client, [*old, [T, ns[3], 'MITRE', '']])).status_code == 303
    entries = rulesets.read_ways(common.S())[T]
    assert [e['choice'] for e in entries] == ['rule', 'na', 'rule', 'none'] and entries[2]['rules'] == [
        ['SIEM', 'a; b']
    ]
    head = ['technique', 'way', 'my rules', 'not counted']
    assert confirm(client, upload(client, [head, [T, ns[0], '', ''], [T, ns[1], '', '']])).status_code == 303
    assert [e['choice'] for e in rulesets.read_ways(common.S())[T]] == ['none', 'none', 'rule', 'none']
    # a workbook from before a repeat had a name; and one of now
    assert (
        confirm(client, upload(client, [head, [T, ns[0], '', 'Covered by another way of this technique']])).status_code
        == 303
    )
    assert rulesets.read_ways(common.S())[T][0] == {'way': ns[0], 'choice': 'other'}
    now = [*head, 'repeats this way']
    r = upload(client, [now, [T, ns[1], '', 'Repeats another way of this technique', '']])
    assert r.status_code == 422 and 'duplicate of which way?' in r.text
    r = upload(client, [now, [T, ns[2], 'SIEM: PS', '', ns[0]]])
    assert r.status_code == 422 and 'Take off the rule' in r.text
    r = upload(client, [head, [T, ns[0], '', 'because']])
    assert r.status_code == 422 and 'is not a reason' in r.text


# ------------------------------------------------------------------ a rule states the ways it detects
def rule_form(client, url):
    return fields(client, url, 'rule-form')


def test_the_rule_form_lists_the_ways_and_saves_them(client):
    piece = client.get(f'/rules/form-ways?t={T},T1566.001,T9999').text
    assert piece.count('<fieldset') == 2 and all(n in piece for n in names()) and '<b>Logs:</b>' in piece
    form = {'name': 'PS', 'system': 'SIEM', 'techniques': f'{T} T1566.001', 'score': '3', 'base': ''}
    form |= {'shown': [T, 'T1566.001'], f'detects/{T}': [names()[1], names()[2]], f'other/{T}': 'From our build server'}
    page = client.post('/rules/save?set=my-rules', data=form)
    assert page.status_code == 200 and shown(page, 'ways', T) == '3 of 5'
    assert shown(page, 'ways_of_rule', T) == '3'
    assert len(re.findall(r'T1566\.001</span>\s*<a class="no-way"[^>]*>Not reviewed', page.text)) == 1  # in the table
    assert 'Review ways' in page.text.split('id="saved-ways"')[1].split('</span>')[0]  # and one line above it
    saved = rulesets.read_ways(common.S())
    assert set(saved) == {T} and [e['choice'] for e in saved[T]] == ['none', 'rule', 'rule', 'none', 'rule']
    assert saved[T][4] == {'way': 'From our build server', 'choice': 'rule', 'rules': [['SIEM', 'PS']], 'own': True}

    # a second rule for the same way: counted once, both named
    form = {'name': 'PS2', 'system': 'EDR', 'techniques': T, 'score': '1', 'base': common.base_of('my-rules')}
    client.post('/rules/save?set=my-rules', data={**form, 'shown': T, f'detects/{T}': names()[1]})
    r = wy.result(CORE, rulesets.read_ways(common.S()), T)
    assert (r['covered'], r['applicable']) == (3, 5) and f'{names()[1]} (EDR: PS2, SIEM: PS)' in r['text']
    # The rule's own number, and apart from it the technique's count from all rules, as a link to the Ways page
    row = client.get('/rules?set=my-rules').text.split('<b>PS2</b>')[1].split('</tr>')[0]
    assert shown(row, 'ways_of_rule', T) == '1' and shown(row, 'ways', T) == '3 of 5'
    assert '1 of 5' in said(row) and 'all rules: 3 of 5' in said(row)
    link = re.search(r'href="(/rules/review[^"]+)"', row).group(1).replace('&amp;', '&')
    assert 'change=1' in link and 'EDR: PS2' in client.get(link).text

    # edit: the ticks are there, saved again nothing changes, and a technique taken off takes its ways along
    before = common.rulestore().read('my-rules')
    form = rule_form(client, '/rules/0/edit?set=my-rules')
    assert form[f'detects/{T}'] == [names()[1], names()[2], 'From our build server']
    client.post('/rules/save?set=my-rules', data=form)
    assert common.rulestore().read('my-rules') == before
    form = rule_form(client, '/rules/0/edit?set=my-rules')
    form.update({'techniques': ['T1566.001'], 'shown': ['T1566.001'], 'name': ['PS mail']})
    asks = client.post('/rules/save?set=my-rules', data=form)  # it says what will be cleared, and saves nothing yet
    assert asks.status_code == 200 and common.rulestore().read('my-rules') == before
    client.post('/rules/save?set=my-rules', data={**form, 'clear': T})
    assert [e['choice'] for e in rulesets.read_ways(common.S())[T]] == ['none', 'rule', 'none', 'none', 'none']
    assert wy.of_rule(rulesets.read_ways(common.S()), rule('PS mail', T, 1)) == {}


def test_ticking_a_way_that_is_not_counted_counts_it_again(client):
    common.save_rules([rule('PS', T, 3)], 'x')
    put({T: [pick(names()[0], 'other', repeats=names()[1]), pick(names()[1], 'none')]})
    form = rule_form(client, '/rules/0/edit?set=my-rules')
    assert f'detects/{T}' not in form and f'duplicate of “{names()[1]}”' in client.get('/rules/0/edit').text
    client.post('/rules/save?set=my-rules', data={**form, f'detects/{T}': names()[0]})
    assert rulesets.read_ways(common.S())[T][0]['choice'] == 'rule'


def test_a_refused_rule_keeps_its_ticks_and_the_button_without_a_script(client):
    form = {'name': '', 'techniques': T, 'score': '3', 'base': '', 'shown': T, f'detects/{T}': names()[1]}
    r = client.post('/rules/save?set=my-rules', data=form)
    assert r.status_code == 422 and as_lists(form_fields(r.text, 'rule-form'))[f'detects/{T}'] == [names()[1]]
    r = client.post('/rules/save?set=my-rules', data={'techniques': 'T1047', 'show_ways': '1'})
    assert r.status_code == 200 and names('T1047')[0] in r.text and not common.rulestore().exists('my-rules')


def test_a_copy_of_a_rule_detects_the_same_ways(client):
    common.save_rules([rule('PS', T, 3)], 'x')
    put({T: [pick(names()[1], 'rule', 'SIEM: PS')]})
    client.post('/rules/0/duplicate?set=my-rules')
    assert rulesets.read_ways(common.S())[T][1]['rules'] == [['SIEM', 'PS'], ['SIEM', 'PS (copy)']]


def rules_file(client, *lines):
    buf = io.StringIO()
    csv.writer(buf).writerows([['name', 'system', 'techniques', 'score', 'note', 'ways'], *lines])
    return client.post('/rules/upload?set=my-rules', files={'file': ('rules.csv', buf.getvalue().encode())})


def test_a_rules_file_can_have_a_column_for_ways(client):
    ns = names()
    r = rules_file(client, ['PS', 'SIEM', f'{T} T1566.001', 2, '', f'{ns[1]}; {T}: {ns[2]}'], ['B', '', T, 1, '', ''])
    assert r.status_code == 200 and ns[1] in r.text, r.text[-600:]
    token = re.search(r'/rules/upload/([0-9a-f]+)', r.text).group(1)
    assert client.post(f'/rules/upload/{token}?set=my-rules', follow_redirects=False).status_code == 303
    assert wy.of_rule(rulesets.read_ways(common.S()), rule('PS', T, 2)) == {T: [ns[1], ns[2]]}
    before = common.rulestore().read('my-rules')
    r = rules_file(client, ['PS', 'SIEM', f'{T} T1566.001', 2, '', ''])  # an empty cell leaves the ways as they are
    client.post(re.search(r'(/rules/upload/[0-9a-f]+)', r.text).group(1) + '?set=my-rules')
    assert common.rulestore().read('my-rules') == before
    for cell, says in (('typo', 'is not a way of'), (f'T1047: {ns[1]}', 'does not have this technique')):
        r = rules_file(client, ['PS', 'SIEM', T, 2, '', cell])
        assert r.status_code == 422 and 'Row 2' in r.text and says in r.text and '/rules/upload/' + 'a' not in r.text
    r = client.post('/rules/upload', files={'file': ('example.csv', client.get('/rules/example.csv').content)})
    assert r.status_code == 200 and 'Open malicious file/attachment' in r.text


def test_a_technique_mitre_lists_no_way_for_is_not_unfinished(client):
    """Said in plain text everywhere, counted nowhere as not reviewed, one row in the workbook; a way of the
    user's own makes it a technique like any other."""
    n, att = 'T1070.001', attack(CORE)
    assert sorted(t for t in att.techniques if wy.none_listed(CORE, t)) == [n, 'T1070.002', 'T1656', 'T1672']
    common.save_rules([rule('Log cleared', n, 3), rule('PS', T, 3)], 'x')
    page = client.get('/rules').text
    assert page.count('No ways listed') == 1 and page.count('>Not reviewed</a>') == 1
    card = client.get(f'/rules/ways?show=all&q={n}').text
    assert (
        'way-count">No ways listed<' in card and 'class="no-way"' not in card and 'way-count">Not reviewed' not in card
    )
    assert f'id="w-{n}"' in card and f'id="w-{n}"' not in client.get(f'/rules/ways?show=open&q={n}').text

    # the workbook: one row, which uploads again and changes nothing; an own way typed there is saved
    data = client.get('/rules/ways.xlsx?show=rules').content
    table = myrules.xlsx_table(data)
    mine = [x for x in table if x[0] == n]
    assert len(mine) == 1 and mine[0][3] == '' and mine[0][8].startswith('MITRE lists no ways')
    r = client.post('/rules/upload', files={'file': ('w.xlsx', data)})
    assert r.status_code == 200 and n not in rulesets.read_ways(common.S())
    head = ['technique', 'way', 'whose way', 'my rules', 'not counted']
    assert (
        confirm(client, upload(client, [head, [n, 'wevtutil', 'my own', 'SIEM: Log cleared', '']])).status_code == 303
    )
    assert wy.result(CORE, rulesets.read_ways(common.S()), n)['covered'] == 1
    assert 'No ways listed' not in client.get('/rules').text


def test_results_and_report_do_not_ask_for_ways_that_do_not_exist(client, tmp_path):
    techs = [technique(T, ways=['SIEM: PS']), technique('T1070.001'), technique('T1486')]
    (tmp_path / 'output').mkdir()
    (tmp_path / 'output' / 'assessment.json').write_text(json.dumps(result(techs)))
    res = asm.load_result(str(tmp_path), CORE)
    assert [bool(t.get('no_ways')) for t in res['techniques']] == [False, True, False]
    assert (res['ways']['of'], res['ways']['none']) == (2, 1)
    texts = rpt.generated(res)
    assert '(reviewed for 1 of 2 techniques; no ways listed for 1 more)' in texts['summary']
    assert 'reviewed for 1 of 2 techniques; no ways listed for 1 more.' in texts['detection_lead']


def test_the_results_ask_for_the_ways_nobody_reviewed(client):
    """One line with the number and a link; the report button stays."""
    logs(client)
    common.save_rules([rule('PS', T, 3)], 'x')
    aid = assess(client, 'one')
    save(client, aid)
    url, name = f'/assess/{aid}/results', attack(CORE).name
    ids = [
        x['id']
        for x in asm.load_result(runsmod.Run(common.S(), wizard.get(common.S(), aid)['run']).dir, CORE)['techniques']
    ]
    assert len(ids) == 3
    review = lambda page: re.search(r'<div>Ways not reviewed: (\d+)</div>\s*<a [^>]*?href="([^"]+)"', page)
    page = html.unescape(client.get(url).text)
    assert review(page)[1] == '3' and all(name(t) in page for t in ids)
    assert review(page)[2] == f'/rules/review?set=my-rules&threat=a:{aid}'
    assert client.get(review(page)[2]).status_code == 200
    other, third = (t for t in ids if t != T)
    put({T: [pick(names()[0], 'rule', 'SIEM: PS')], third: [pick(names(third)[0], 'none')]})
    page = html.unescape(client.get(url).text)
    assert 'id="create-report"' in page
    assert review(page).groups() == ('1', f'/rules/ways?set=my-rules&show=all&q={other}#w-{other}')
    put({other: [pick(names(other)[0], 'none')]})
    page = client.get(url).text
    assert 'Ways not reviewed' not in page.split('id="next-panel"')[1].split('</section>')[0]


def test_the_links_of_the_rules_table_lead_to_the_question_or_to_the_answers(client):
    """A technique without an answer opens as a question (web/review.py); an answered one opens there too, with its
    answer. On the ways page a tagged rule without a way can be placed with one press (ways.js)."""
    common.save_rules([rule('A <b>"q"</b>', T, 2), rule('B', T, 2)], 'x')
    links = lambda: [
        html.unescape(x)
        for x in re.findall(r'<a class="[^"]*(?:no-way|way-link)[^"]*" href="([^"]+)"', client.get('/rules').text)
    ]
    ask = f'/rules/review?set=my-rules&t={T}&r='  # each link names the rule it asks about
    assert len(set(links())) == 2 and all(x.startswith(ask) for x in links())
    assert client.get(links()[0]).status_code == 200
    card = client.get(f'/rules/ways?set=my-rules&show=all&q={T}').text
    free = json.loads(html.unescape(re.search(r'class="no-way" data-rules="([^"]*)"', card).group(1)))
    assert f'id="w-{T}"' in card and free == ['SIEM: A <b>"q"</b>', 'SIEM: B']
    put({T: [pick(names()[0], 'rule', 'SIEM: B')]})
    first, second = links()
    assert first.startswith(ask) and second.startswith(ask) and second.endswith('&change=1')
    assert re.search(r'name="catch/0" value="1" checked', client.get(second).text)


def test_the_check_of_a_file_says_what_each_rule_has_in_ways(client):
    """A new rule has none "as they are"; a wrong name is shown as it was typed."""
    common.save_rules([rule('Known', T, 2)], 'x')
    first = names()[0]
    table = (
        f'name,system,techniques,score,ways\nA,SIEM,{T},2,{first}\nB,,{T},2,by magic\nC,,{T},2,\nKnown,SIEM,{T},2,\n'
    )
    page = client.post('/rules/upload?set=my-rules', files={'file': ('r.csv', table.encode())})
    rows = re.findall(r'<tr class="[^"]*"><td>(.*?)</tr>', page.text, re.S)
    cells = [html.unescape(re.sub(r'<[^>]+>', ' ', r.split('<td')[4].split('>', 1)[1])).split() for r in rows]
    assert [' '.join(c) for c in cells] == [f'{T} {first}', 'by magic', 'Not reviewed', 'no change']


def test_my_rules_stays_in_the_table_when_another_set_is_made(client):
    rows = lambda: list(dict.fromkeys(re.findall(r'<a href="/rules\?set=([^"]+)">', client.get('/rules').text)))
    assert rows() == ['my-rules']
    client.post('/rules/new', data={'name': 'second'})
    assert rows() == ['my-rules', 'second'] and client.get('/rules?set=my-rules').status_code == 200
    assert [x['name'] for x in rulesets.listing(common.S())] == ['second']  # an empty one is not offered to assessments
    common.save_rules([rule('PS', T, 3)], 'x')
    client.post('/items/rules/my-rules/delete')
    assert rows() == ['second']  # deleted on purpose


def test_workbook_problems_are_named_by_row(client):
    head = ['technique', 'way', 'whose way', 'my rule']
    lines = [
        head,
        [T, names()[0], 'MITRE', 'x'],
        [T, names()[0], 'MITRE', 'x'],
        ['', 'a', '', 'x'],
        [T, 'typo', '', 'No rule'],
    ]
    r = upload(client, lines)
    assert r.status_code == 422 and 'Row 3' in r.text and 'Row 4' in r.text and 'typo' in r.text
    assert 'ways/upload/' not in r.text
    r = upload(client, [head, ['T0000', 'a', '', 'No rule']])
    assert 'T0000 does not exist in ATT' in r.text


# ------------------------------------------------------------------ rule sets
def test_new_set_can_take_over_not_applicable_only(client):
    assert 'id="copy-na"' not in client.get('/rules').text
    common.save_rules([rule('PS', T, 3)], 'x')
    ns = names()
    put({T: [pick(ns[0], 'rule', 'SIEM: PS'), pick(ns[1], 'na'), pick('Mine', 'na', own=True)]})
    assert 'my-rules (2)' in client.get('/rules').text
    r = client.post('/rules/new', data={'name': 'customer-b', 'copy_na': 'my-rules'}, follow_redirects=False)
    assert r.status_code == 303 and common.my_rules('customer-b') == []
    copied = rulesets.read_ways(common.S(), 'customer-b')
    assert copied == {T: [{'way': ns[1], 'choice': 'na'}, {'way': 'Mine', 'choice': 'na', 'own': True}]}
    assert wy.result(CORE, copied, T) is None  # not reviewed until the other ways have a choice
    client.post('/rules/new', data={'name': 'customer-c'})
    assert rulesets.read_ways(common.S(), 'customer-c') == {}


def test_duplicate_and_download_keep_the_ways(client):
    common.save_rules([rule('PS', T, 3)], 'x')
    put({T: [pick(names()[0], 'rule', 'SIEM: PS'), pick('Mine', 'none', own=True)]})
    want = rulesets.read_ways(common.S())
    client.post('/items/rules/my-rules/duplicate')
    copy = next(n for n in common.rulestore().list() if n != 'my-rules')
    assert rulesets.read_ways(common.S(), copy) == want
    client.post('/rules/new', data={'name': 'elsewhere'})
    data = client.get('/rules/download').content
    page = client.post('/rules/upload?set=elsewhere', files={'file': ('my-rules.yaml', data)})
    assert 'id="upload-ways"' in page.text
    token = re.search(r'/rules/upload/([0-9a-f]+)', page.text).group(1)
    client.post(f'/rules/upload/{token}?set=elsewhere')
    assert common.rulestore().read('elsewhere') == common.rulestore().read('my-rules')


def test_a_file_without_ways_is_written_as_before():
    text = myrules.dump({'rules': [rule('PS', T, 3)]})
    assert 'ways' not in text and myrules.dump(myrules.load(text)) == text


# ------------------------------------------------------------------ the run and everything that reads it
def outputs(run):
    """Every file DeTT&CT wrote in a run, without the times it writes into them."""
    out = {}
    for root, _, files in os.walk(os.path.join(run.dir, 'output')):
        for f in files:
            if f != 'assessment.json':
                p = os.path.join(root, f)
                out[os.path.relpath(p, run.dir)] = open(p, 'rb').read()
    return out


def with_and_without_ways(client):
    """The same assessment calculated before anybody answered about ways, and after: (assessment, (run, result, page, scores file) of
    both)."""
    logs(client)
    common.save_rules([rule('PS', T, 3), rule('Mail', 'T1566.001', 1)], 'x')
    aid = assess(client, 'one')
    doc = save(client, aid)
    s = common.S()
    old = runsmod.Run(s, doc['run'])
    a = asm.load_result(old.dir, CORE)
    page_before = client.get(f'/assess/{aid}/results').text
    scores_before = common.tfstore().read(doc['techniques'])

    put(
        {
            T: [pick(names()[0], 'rule', 'SIEM: PS')],
            'T1566.001': [pick(n, 'rule', 'SIEM: Mail') for n in names('T1566.001')],
        }
    )
    scores_after = common.tfstore().read(doc['techniques'])
    stale = client.get(f'/assess/{aid}/results').text
    step3 = client.get(f'/assess/{aid}/detection').text
    doc = save(client, aid)
    new = runsmod.Run(s, doc['run'])
    b = asm.load_result(new.dir, CORE)
    page = client.get(f'/assess/{aid}/results').text
    return aid, (old, a, page_before, scores_before), (new, b, page, scores_after), (stale, step3)


def test_scores_totals_and_dettect_output_stay_the_same(client):
    aid, (old, a, page_a, scores_a), (new, b, page_b, scores_b), _ = with_and_without_ways(client)
    assert '"ways"' not in json.dumps(a)  # written exactly like a run from before the ways
    assert scores_a == scores_b
    strip = lambda r: {
        **{k: v for k, v in r.items() if k != 'ways'},
        'techniques': [{k: v for k, v in t.items() if k != 'ways'} for t in r['techniques']],
    }
    assert strip(a) == strip(b) and outputs(old) == outputs(new)
    assert b['ways'] == {
        'reviewed': 2,
        'covered': 1 + len(names('T1566.001')),
        'applicable': len(names()) + len(names('T1566.001')),
        'not_counted': 0,
        'full': 1,
        'partly': 1,
    }
    assert any(i['source'] == 'rules/my-rules.yaml' for i in new.meta()['inputs'])
    # and on the pages: the same scores, and the ways beside them
    for k in ('avg_visibility', 'avg_detection', 'visible_not_detected'):
        assert shown(page_a, k) == shown(page_b, k), k
    for k in ('visibility', 'detection'):
        assert table(page_a, k) == table(page_b, k) != {}, k
    assert (
        table(page_a, 'ways') == {}
        and shown(page_b, 'ways_all') == f'{b["ways"]["covered"]} of {b["ways"]["applicable"]}'
    )
    n = len(names('T1566.001'))
    assert table(page_b, 'ways') == {T: f'1 of {len(names())}', 'T1566.001': f'{n} of {n}'}
    r = client.post(f'/assess/{aid}/report', follow_redirects=False)
    printed = client.get(r.headers['location'].split('?')[0] + '/print').text
    assert shown(printed, 'ways', T) == f'1 of {len(names())}'
    c = compare.compare(old, new)
    assert {'what': 'ways with a rule', 'a': '–', 'b': b['ways']['covered']} in c['totals']
    assert {r['id'] for r in c['rows']} == {T, 'T1566.001'}
    assert client.get(f'/runs/compare?a={old.id}&b={new.id}').status_code == 200


def test_the_pages_and_the_report_speak_of_ways_only_after_an_answer(client):
    aid, (old, a, page, _), (new, b, page_b, _), (stale, step3) = with_and_without_ways(client)
    assert 'ways-line' not in page and 'data-k="ways_all"' not in page and 'id="stale"' not in page
    report_before = rpt.generated(a)
    assert 'id="stale"' in stale and len(table(step3, 'ways')) == 2
    assert 'id="stale"' not in page_b

    # the four places
    page = page_b
    assert 'data-k="ways_all"' in page and 'id="next-partly"' in page and 'ot reviewed' in page
    assert 'Techniques with a rule and open ways: 1' in page
    assert 'show=threat&amp;threat=a:' in page and 'summary-list' not in page
    assert 'ways-line' in client.get(f'/runs/{new.id}').text and 'ways-line' not in client.get(f'/runs/{old.id}').text
    r = client.post(f'/assess/{aid}/report', follow_redirects=False)
    name = r.headers['location'].rsplit('/', 1)[1]
    printed = client.get(f'/reports/{name}/print').text
    assert f'<b>Not covered ({len(names()) - 1}):</b>' in printed and ' ways</span>' in printed
    texts = rpt.generated(b)
    assert texts['detection_lead'].startswith(report_before['detection_lead'])
    assert 'With a rule, ways open' in texts['gaps_intro'] and 'ways open' not in report_before['gaps_intro']
    gaps_a, gaps_b = rpt.suggested_gaps(a), rpt.suggested_gaps(b)
    # the same row, which now also asks for the ways nobody reviewed, and one for the partly covered technique
    ask = {
        **gaps_a[0],
        'recommendation': 'Review its ways first. ' + gaps_a[0]['recommendation'],
    }
    assert gaps_b[:-1] == [ask] and gaps_b[-1]['techniques'] == T

    # a report keeps what was true in its run
    put({T: [pick(n, 'na') for n in names()]})
    assert client.get(f'/reports/{name}/print').text == printed


def test_expert_run_counts_the_ways_of_the_matching_set_only(client):
    logs(client)
    common.save_rules([rule('PS', T, 3)], 'x')
    aid = assess(client, 'one')
    file = save(client, aid)['techniques']
    put({T: [pick(names()[0], 'rule', 'SIEM: PS')]})
    s = common.S()
    assert rulesets.pair_of(s, file) == ('logs', 'my-rules') and rulesets.pair_of(s, 'logs.nope') == ('', '')
    assert 'ways-line' in client.get(f'/techniques/{file}').text
    assert wizard.ways_fingerprint(s, wizard.get(s, aid))
