"""The map on Home. Every state of the page comes from a data folder that is filled through the pages, with invented data."""

import html
import os
import re

import pytest

from kashif.engine import runs as runsmod
from kashif.engine.attack import attack
from kashif.services import datasources as dsf
from kashif.services import lightmap, rulesets, states, techview, words
from kashif.services import machines as mc
from kashif.web import common
from tests.shown import all_of, said, shown
from tests.test_rule_sets import assess, rule, save

NO_NUMBER = ('techniques', 'well', 'little', 'watch', 'dark', 'records', 'cannot', 'unsaved')
# three machine groups; the kiosks have no log at all
GROUPS = {
    'sys-0-name': 'workstations',
    'sys-0-platform': 'Windows',
    'sys-1-name': 'servers',
    'sys-1-platform': 'Windows',
}


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


@pytest.fixture
def started(monkeypatch):
    """The runs that were started, as [(kind, title)]."""
    out, real = [], runsmod.start
    monkeypatch.setattr(
        runsmod, 'start', lambda run, *a, **kw: out.append((run.meta()['kind'], run.id)) or real(run, *a, **kw)
    )
    return out


def set_of(client, name='head-office', logs=('Process Creation', 'Command Execution'), **more):
    form = {'name': name, 'quality': '3', 'sys-0-name': 'workstations', 'sys-0-platform': 'Windows', **more}
    r = client.post('/datasources/new', data={**form, 'ds': list(logs)}, follow_redirects=False)
    assert r.status_code == 303, r.text[-600:]


def two_groups(client):
    """Process Creation comes from the workstations only; the servers have another log."""
    set_of(client, logs=['Process Creation', 'User Account Authentication'], **GROUPS)
    st = common.store()
    doc = dsf.load(st.read('head-office'))
    for d in doc['data_sources']:
        on = {'Process Creation': 'workstations', 'User Account Authentication': 'servers'}[d['data_source_name']]
        entries = d['data_source'] if isinstance(d['data_source'], list) else [d['data_source']]
        entries[0]['applicable_to'] = [on]
        d['data_source'] = entries[:1]
    st.save_version('head-office', dsf.dump(doc), 'one group each')


def calculate(client, name='head-office'):
    r = client.post('/map/calculate', data={'logs': name}, follow_redirects=False)
    assert (r.status_code, r.headers['location']) == (303, '/')
    return client.get('/')


def squares(page):
    """[(technique, classes, text)] of the map."""
    block = page.text.split('id="map">')[1].split('class="legend"')[0]
    found = re.findall(r'<[ab] class="([^"]*)"[^>]*? data-t="([^"]+)"[^>]*? aria-label="([^"]*)"', block)
    return [(t, c, html.unescape(x)) for c, t, x in found]


def counted(page):
    """The numbers of the headline, and the same from states.py."""
    s = common.S()
    logs, rules = lightmap.pair(s)
    done = lightmap.find(s, logs).done
    run = runsmod.Run(s, done['id'])
    with open(os.path.join(run.dir, 'output', 'techniques.yaml')) as f:
        text = f.read()
    of_set = rulesets.read(s, rules)
    groups = mc.of(dsf.load(common.store().read(logs)))
    view = techview.view(s.core, text, groups, os.path.join(run.dir, 'output', 'datasources-layer.json'), of_set)
    return states.count(states.of_view(view, of_set).values()), view


# ---------------------------------------------------------------- the states of Home
def test_day_one_every_technique_in_the_dark_and_no_number(client, started):
    page = client.get('/')
    here = squares(page)
    assert {t for t, _, _ in here} == set(attack(common.S().core).techniques) and {c for _, c, _ in here} == {'v0'}
    assert all(all_of(page, k) == [] for k in NO_NUMBER)
    words_ = said(page.text.split('<main')[1].split('id="do-next"')[0])
    assert 'No log sources' in words_
    assert not re.search(r'\d', re.sub(r'T\d{4}(\.\d{3})?', '', words_)), 'no number before anybody said anything'
    assert 'id="say-logs"' in page.text and 'action="/sample/load"' in page.text and started == []


def test_not_calculated_yet_is_grey_and_has_one_button(client, started):
    set_of(client)
    page = client.get('/')
    here = squares(page)
    assert {c for _, c, _ in here} == {'vn'} and {t for t, _, _ in here} == {
        t for t, i in attack(common.S().core).techniques.items() if 'Windows' in i['platforms']
    }
    assert words.NOT_CALCULATED.label in said(page) and '>Calculate' in page.text
    assert all(all_of(page, k) == [] for k in NO_NUMBER) and started == []


def test_first_logs_the_headline_the_squares_and_the_table_say_the_same(client):
    set_of(client)
    page = calculate(client)
    n, _ = counted(page)
    assert said(page.text.split('<h1>')[1].split('</h1>')[0]) == 'Map'
    assert all(shown(page, k) == str(n[k]) for k in ('well', 'little', 'dark', 'techniques')) and n['with_rule'] == 0
    here = squares(page)
    assert len({t for t, _, _ in here}) == n['techniques'] < len(here)
    assert n['well'] + n['little'] + n['dark'] == n['techniques']
    assert len({t for t, c, _ in here if c == 'v0'}) == n['dark'] and 0 < n['dark'] < n['techniques']
    table = client.get(html.unescape(re.search(r'href="([^"]+)" id="map-table"', page.text)[1]))
    assert set(re.findall(r'<tr id="(T[\d.]+)"', table.text)) == {t for t, _, _ in here}
    assert all(shown(table, k) == str(n[k]) for k in ('well', 'little', 'dark'))


def test_every_look_is_one_state_and_counts_as_the_headline_does(client):
    """Watched, records only, no score, cannot fire (no log; and a rule only where no log is), seen on some machine groups."""
    two_groups(client)
    page = calculate(client)
    _, view = counted(page)
    sight = {t['id']: states.of(t, False) for t in view['techniques']}
    on = lambda group: [
        t['id'] for t in view['techniques'] if [g['group'] for g in t['groups'] if g['visibility']['score']] == [group]
    ]
    dark = [t for t, s in sight.items() if s.sight == states.DARK]
    pc, auth = on('workstations'), on('servers')
    common.save_rules(
        [
            rule('Watches', pc[0], 3),
            rule('Writes down', pc[1], 0),
            rule('No score', pc[2], -1),
            rule('No log at all', dark[0], 4),
            dict(rule('Wrong machines', auth[0], 5), applies_to=['workstations']),
            dict(rule('Right machines', auth[1], 1), applies_to=['servers']),
        ],
        'x',
    )
    page = client.get('/')
    n, _ = counted(page)
    look = {t: (c, x) for t, c, x in squares(page)}
    assert look[pc[0]][0] == 'vp ft watch' and look[pc[1]][0] == 'vp ft records' and look[pc[2]][0] == 'vp ft unsaved'
    assert (
        look[dark[0]][0] == 'v0 ft cannot' and look[auth[0]][0] == 'vp ft cannot' and look[auth[1]][0] == 'vp ft watch'
    )
    assert (n['watch'], n['records'], n['unsaved'], n['cannot']) == (2, 1, 1, 5)
    for name in ('with_rule', 'records', 'cannot', 'no_score', 'dark', 'well', 'little'):
        assert all_of(page, name) == [str(n[name])], name
    both = {t for t, (c, _) in look.items() if c.startswith('vp')}
    assert n['you_see'] == len(both) + n['seen'] and n['some'] == len(both)
    for name in ('watch', 'records', 'unsaved'):
        assert len({t for t, (c, _) in look.items() if c.endswith(f'ft {name}')}) == n[name], name
    # five rules cannot fire on at least one machine group; the foot of a square says it when the rule can fire on none
    assert len({t for t, (c, _) in look.items() if c.endswith('ft cannot')}) == 2
    # the square says it in words: one line per machine group, then the rules, then where a rule cannot fire
    assert re.fullmatch(
        r'.+, T[\d.]+\. workstations \d \w+\. servers no logs\. Rule: Watches \(not on servers: no logs\)\.',
        look[pc[0]][1],
    ), look[pc[0]][1]
    assert 'Rule: No score (no score; not on servers: no logs)' in look[pc[2]][1]
    assert look[dark[0]][1].endswith('Rule: No log at all (no logs on workstations, servers).')
    assert look[auth[0]][1].endswith('Rule: Wrong machines (no logs on workstations).')
    # each filter of the table has the number of the figures
    base = html.unescape(re.search(r'href="([^"]+)" id="map-table"', page.text)[1])
    for name in ('dark', 'some', 'seen', *states.RULES):
        rows = re.findall(r'<tr id="(T[\d.]+)"', client.get(f'{base}&show={name}').text)
        assert len(rows) == n[name], name
    # the squares and their table name each group; only the counts by parent techniques, at the foot, are DeTT&CT's for all groups
    assert 'ogether' not in client.get(base).text.split('<main')[1].split('id="cov-files"')[0]


def test_a_technique_with_visibility_4_and_0_is_half_hatched_and_seen(client):
    two_groups(client)
    page = calculate(client)
    n, view = counted(page)
    t = next(
        t for t in view['techniques'] if {g['visibility']['score'] or 0 for g in t['groups']} >= {0} and t['visibility']
    )
    assert {a: c for a, c, _ in squares(page)}[t['id']] == 'vp' and n['some'] >= 1
    # the same rule on numbers made here: 4 on one group, 0 on the other
    groups = [
        {'group': g, 'visibility': {'score': v}, 'detection': {'saved': False}, 'from_rules': None}
        for g, v in (('a', 4), ('b', 0))
    ]
    assert states.count([states.of({'groups': groups}, False)])['you_see'] == 1


def test_home_and_rules_never_say_detection_score(client):
    set_of(client)
    common.save_rules([rule('One', 'T1059.001', 3)], 'x')
    page = calculate(client)
    assert 'detection score' not in said(page).lower()
    table = client.get(html.unescape(re.search(r'href="([^"]+)" id="map-table"', page.text)[1]))
    assert '3 Good' in said(table) and 'detection score' not in said(table).lower()


# ---------------------------------------------------------------- old numbers, and what starts a run
def edit(name='head-office', quality=4):
    st = common.store()
    text = st.read(name)
    st.save_version(name, re.sub(r'timeliness: \d', f'timeliness: {quality}', text, count=1), f'quality {quality}')


def test_twenty_edits_and_one_press_are_one_run(client, started):
    set_of(client)
    calculate(client)
    assert [k for k, _ in started] == ['coverage']
    for i in range(20):
        edit(quality=1 + i % 2)
        assert client.get('/').status_code == 200
    assert len(started) == 1
    old = client.get('/')
    assert 'id="old-numbers"' in old.text
    page = calculate(client)
    assert len(started) == 2 and 'id="old-numbers"' not in page.text
    calculate(client)
    assert len(started) == 2, 'the map fits already: nothing to calculate'


def test_old_numbers_are_in_the_past_tense_with_their_day(client):
    set_of(client)
    common.save_rules([rule('One', 'T1059.001', 3)], 'x')
    n = shown(calculate(client), 'little')
    edit()
    page = client.get('/')
    body = page.text.split('<main')[1]
    assert shown(page, 'little') == n and re.search(r'\d+ \w+ 20\d\d', said(body))
    assert 'class="field past"' in body and 'Outdated: 1 log edited' in said(body)
    assert not any(re.search(r'\b20\d\d\b', x) for _, _, x in squares(page))  # the page says the day once
    assert body.count('action="/map/calculate"') == 1 and re.search(r'>Update( \(about \d+ s\))?</button>', body)


def test_a_change_during_the_run_leaves_old_numbers(client, monkeypatch):
    set_of(client)
    real = runsmod.start

    def and_somebody_saves(run, work, background):
        edit()
        return real(run, work, background=background)

    monkeypatch.setattr(runsmod, 'start', and_somebody_saves)
    page = calculate(client)
    assert 'id="old-numbers"' in page.text


def test_a_second_press_while_it_works_starts_nothing(client, monkeypatch):
    set_of(client)
    made = []
    monkeypatch.setattr(
        runsmod, 'start', lambda run, work, background: run.update(status='running') or made.append(run) or run
    )
    page = calculate(client)
    assert 'id="map-running"' in page.text and '/map/calculate' not in page.text and 'http-equiv="refresh"' in page.text
    calculate(client)
    client.post('/coverage', data={'file': 'head-office'})
    assert len(made) == 1
    r = client.post('/coverage', data={'file': 'head-office', 'system': 'workstations'}, follow_redirects=False)
    assert r.status_code == 303 and len(made) == 2, 'one machine group is another question'


def test_a_failed_calculation_says_so_and_keeps_the_old_map(client, monkeypatch):
    set_of(client)
    before = shown(calculate(client), 'little')
    edit()
    monkeypatch.setattr('kashif.engine.dettect.failed', lambda rc, out: True)
    page = calculate(client)
    assert 'id="map-failed"' in page.text and shown(page, 'little') == before and '>Update' in page.text


def test_saving_twenty_rules_starts_nothing_and_home_counts_them(client, started):
    set_of(client)
    page = calculate(client)
    seen = [t for t, c, _ in dict.fromkeys(squares(page)) if c.startswith('v') and c != 'v0'][:20]
    seen = list(dict.fromkeys(seen))
    for i, t in enumerate(seen):
        form = {
            'base': common.base_of('my-rules'),
            'name': f'Rule {i}',
            'system': 'SIEM',
            'techniques': t,
            'score': '2',
        }
        r = client.post('/rules/save', data=form, follow_redirects=False)
        assert r.status_code == 303, said(r)[-500:]
    assert len(started) == 1 and len(seen) >= 15
    assert shown(client.get('/'), 'with_rule') == str(len(seen)) and len(started) == 1


def test_opening_pages_starts_nothing(client, started):
    set_of(client)
    for url in ('/', '/coverage', '/datasources', '/datasources/head-office', '/rules', '/more', '/runs'):
        assert client.get(url).status_code == 200
    assert started == []


# ---------------------------------------------------------------- the pair, the list of assessments, one number everywhere
def test_the_pair_is_remembered_and_a_deleted_set_is_forgotten(client):
    set_of(client)
    set_of(client, 'branch-office')
    common.save_rules([rule('One', 'T1059.001', 3)], 'x', 'other-rules')
    client.post('/map/pair', data={'logs': 'branch-office', 'rules': 'other-rules'})
    page = client.get('/')
    assert '<b>branch-office</b>' in page.text and '<b>other-rules</b>' in page.text
    client.post('/items/datasources/branch-office/delete')
    client.post('/items/rules/other-rules/delete')
    page = client.get('/')
    assert '<b>head-office</b>' in page.text and page.status_code == 200
    r = client.post('/map/pair', data={'logs': '../x', 'rules': 'nothing'}, follow_redirects=False)
    assert r.status_code == 303 and '<b>head-office</b>' in client.get('/').text


def test_a_renamed_set_keeps_its_map(client):
    set_of(client)
    n = shown(calculate(client), 'little')
    client.post('/items/datasources/head-office/rename', data={'new': 'main-office'})
    page = client.get('/')
    assert '<b>main-office</b>' in page.text and shown(page, 'little') == n and 'id="old-numbers"' not in page.text


def test_home_shows_the_saved_numbers_of_each_assessment(client):
    set_of(client)
    common.save_rules([rule('One', 'T1059.001', 3)], 'x')
    aid = assess(client, 'one', 'head-office')
    page = client.get('/assessments')  # the Map had this list too, until each thing got one place
    assert all_of(page, 'well') == [] and f'/items/assessments/{aid}/delete' in page.text
    save(client, aid)
    page, results = client.get('/assessments'), client.get(f'/assess/{aid}/results')
    for name in ('well', 'with_rule'):
        assert shown(page, name, aid) == shown(results, name), name


def test_a_visibility_set_by_hand_is_not_on_the_map_and_the_page_says_so(client):
    set_of(client)
    common.save_rules([rule('One', 'T1059.001', 3)], 'x')
    save(client, assess(client, 'one', 'head-office'))
    assert 'id="map-by-hand"' not in calculate(client).text
    s = common.S()
    name = rulesets.technique_file('head-office', 'my-rules')
    st = common.tfstore()
    text = st.read(name)
    changed = text.replace('auto_generated: true', 'auto_generated: false', 1)
    assert changed != text and lightmap.by_hand(s, 'head-office', 'my-rules') == 0
    st.save_version(name, changed, 'by hand')
    page = client.get('/')
    assert 'Visibility set by hand in assessments: 1' in said(page)
