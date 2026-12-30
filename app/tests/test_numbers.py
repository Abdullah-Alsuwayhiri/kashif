"""The numbers are DeTT&CT's, and what stands beside them says how far they go: several machine groups, a rule for some machines only,
groups without log sources, techniques for machines the user does not have, several tactics, rules that only log. Invented data."""

import json
import os
import subprocess
import sys

import pytest

from kashif.engine import runs as runsmod
from kashif.engine.attack import attack
from kashif.engine.core import catalogue
from kashif.services import assessment as asm
from kashif.services import datasources as dsf
from kashif.services import machines, numbers, rulesets
from kashif.services import report as rpt
from kashif.services import ways as wy
from kashif.services import wizard as wz
from kashif.storage.store import Store
from kashif.web import common
from tests.conftest import CORE, DETTECT
from tests.shown import shown, table

IDS = ['T1566.001', 'T1059.001', 'T1003.001', 'T1053.005']
SYSMON = [
    'Process Creation',
    'Command Execution',
    'Process Access',
    'File Creation',
    'OS API Execution',
    'Script Execution',
]
SYSMON += [
    'Application Log Content',
    'Network Traffic Content',
    'Network Traffic Flow',
    'Scheduled Job Creation',
    'File Modification',
]
WS, SRV = {'name': 'workstations', 'platforms': ['Windows']}, {'name': 'servers', 'platforms': ['Windows']}


@pytest.fixture(autouse=True)
def _wait(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def logs(systems, applies, name='logs', quality=3):
    """Log sources on named machine groups: applies = {log source: [groups]}."""
    doc = dsf.build(name, list(applies), systems, quality=quality, applies=applies)
    Store(common.S()).create(name, dsf.dump(doc), 'test')


def two_groups():
    """The workstations have every log source for Windows, the servers have three of them."""
    every = catalogue(CORE).names_for_platforms({'Windows'})
    logs([WS, SRV], {n: ['workstations', 'servers'] if n in SYSMON[:3] else ['workstations'] for n in every})


def rule(name, tid, score, *groups):
    return {
        'name': name,
        'system': 'SIEM',
        'techniques': [tid],
        'score': score,
        'note': '',
        'applies_to': list(groups) or ['all'],
    }


def assessed(client, ids=IDS, scores=None):
    """The results of an assessment of these techniques, with the scores the rules fill in; (assessment, run, results)."""
    r = client.post('/assess/new/build', data={'group_name': 'Invented', 'technique': ids}, follow_redirects=False)
    aid = r.headers['location'].split('/')[2]
    client.post(f'/assess/{aid}/logs', data={'file': 'logs'})
    from tests.formparse import as_dict, form_fields

    data = as_dict(form_fields(client.get(f'/assess/{aid}/detection').text, 'tech-form'))
    r = client.post(f'/assess/{aid}/detection', data=data, follow_redirects=False)
    assert r.status_code == 303, r.text[-3000:]
    run = runsmod.Run(common.S(), wz.get(common.S(), aid)['run'])
    assert run.meta()['status'] == 'done', run.meta().get('error')
    return aid, run, asm.load_result(run.dir, CORE)


def by_id(res):
    return {t['id']: t for t in res['techniques']}


def ways_of(tid, *rules, only=()):
    """Every way of a technique has these rules."""
    ws = wy.catalogue(CORE)[tid]
    e = {'choice': 'rule', 'rules': [['SIEM', r] for r in rules]} if rules else {'choice': 'none'}
    return {tid: [{'way': w['way'], **e, **({'machines': list(only)} if only else {})} for w in ws]}


# ------------------------------------------------------------------ the score is DeTT&CT's own
def test_two_machine_groups_give_the_score_of_plain_dettect(client, tmp_path):
    two_groups()
    aid, run, res = assessed(client)
    # the same file through DeTT&CT itself, without Kashif: ds -y, then v -l
    work = tmp_path / 'plain'
    (work / 'output').mkdir(parents=True)
    (work / 'logs.yaml').write_text(Store(common.S()).read('logs'))
    stix = os.path.join(CORE, 'attack', 'stix-18.1')
    tool = [sys.executable, os.path.join(DETTECT, 'dettect.py')]
    go = lambda *a: subprocess.run([*tool, *a, '--local-stix-path', stix], cwd=work, capture_output=True, check=True)
    go('ds', '-fd', 'logs.yaml', '-y')
    made = next(p for p in (work / 'output').iterdir() if p.suffix == '.yaml')
    go('v', '-ft', f'output/{made.name}', '-l', '-of', 'plain')
    layer = json.loads((work / 'output' / 'plain.json').read_text())
    plain = {t['techniqueID']: t.get('score') or 0 for t in layer['techniques']}
    mine = {t: x['visibility'] for t, x in by_id(res).items()}
    assert mine == {t: plain.get(t, 0) for t in IDS}
    groups = {t: {g: e['score'] for e in x['visibility_groups'] for g in e['groups']} for t, x in by_id(res).items()}
    apart = [t for t in IDS if groups[t] and mine[t] < max(s or 0 for s in groups[t].values())]
    assert apart, groups  # there is a technique for which the highest group would have been a different number
    x = by_id(res)[apart[0]]
    text = f'({asm.groups_text(x["visibility_groups"])})'
    page = client.get(f'/assess/{aid}/results').text
    assert shown(page, 'visibility_groups', x['id']) == text
    assert {t: int(s) for t, s in table(page, 'visibility').items()} == mine
    # before the run, step 2 shows the same number
    rows, _ = wz.visibility_rows(common.S(), wz.get(common.S(), aid), attack(CORE))
    assert {r['id']: r['vis'] for r in rows} == mine
    page = client.get(f'/assess/{aid}/logs').text
    assert f'workstations {groups[apart[0]]["workstations"]}' in shown(page, 'visibility_groups', x['id'])
    assert {t: int(s) for t, s in table(page, 'visibility').items()} == mine
    report = client.post(f'/assess/{aid}/report', follow_redirects=False).headers['location']
    assert shown(client.get(f'{report}/preview'), 'visibility_groups', x['id']) == text


@pytest.mark.parametrize('scores', [[3, 1], [3, 0], [4, 1], [2, 1, 4], [5, -1], [-1, -1], [0, -1], [], [1, 2], [3, 2]])
def test_the_rule_for_several_scores_is_dettects(scores):
    sys.path.insert(0, DETTECT)
    code = (
        'import sys, json; sys.path.insert(0, sys.argv[1]); import datetime, generic\n'
        'o = [{"score_logbook": [{"date": datetime.date(2025, 1, 1), "score": s}]} for s in json.loads(sys.argv[2])]\n'
        'print(generic.calculate_score(o), generic.calculate_score(o, zero_value=-1))'
    )
    out = subprocess.run(
        [sys.executable, '-c', code, DETTECT, json.dumps(scores)], capture_output=True, text=True, cwd=DETTECT
    )
    assert out.stdout.split() == [
        str(numbers.dettect_score(scores)),
        str(numbers.dettect_score(scores, -1)),
    ], out.stderr


def test_percentages_are_worked_out_by_hand():
    assert numbers.average([4, 3, 2, 0], 4) == 56  # 9 of 16
    assert numbers.average([-1, 0, 5, 2], 5) == 35  # 7 of 20: -1 counts as 0
    assert numbers.average([], 5) is None and numbers.show(None) == 'nothing to count' and numbers.show(0) == '0%'


# ------------------------------------------------------------------ a rule for some machines only
def env(rules, *systems, tid='T1003.001'):
    doc = {'systems': [{'applicable_to': s['name'], 'platform': s['platforms']} for s in systems]}
    return wy.Env.of(rules, machines.of(doc), attack(CORE))


def test_a_rule_for_some_machines_covers_a_way_partly():
    tid = 'T1003.001'
    linux = {'name': 'linux-servers', 'platforms': ['Linux']}
    rules = [
        rule('A', tid, 4, 'workstations'),
        rule('B', tid, 3, 'servers'),
        rule('C', tid, 3, 'linux-servers'),
        rule('D', tid, 0),
    ]
    e = env(rules, WS, SRV, linux)
    count = lambda ways: (r := wy.result(CORE, ways, tid, e), (r['covered'], r.get('some', 0), r['applicable']))[1]
    n = len(wy.catalogue(CORE)[tid])
    assert count(ways_of(tid, 'A')) == (0, n, n)
    assert count(ways_of(tid, 'A', 'B')) == (
        n,
        0,
        n,
    )  # together they reach every group with the platform of the technique
    assert count(ways_of(tid, 'C')) == (0, 0, n)  # it runs only where the technique cannot happen
    assert count(ways_of(tid, 'D')) == (0, 0, n)  # Score 0 gives no alert
    assert count(ways_of(tid, 'A', only=['workstations'])) == (n, 0, n)  # the way can only happen there, says the user
    assert count(ways_of(tid, 'A', only=['servers'])) == (0, 0, n)
    r = wy.result(CORE, ways_of(tid, 'A'), tid, e)
    assert (r['covered'], r['some']) == (0, n)


def test_a_rule_for_some_machines_in_words():
    tid = 'T1003.001'
    n, e = len(wy.catalogue(CORE)[tid]), env([rule('A', tid, 4, 'workstations'), rule('D', tid, 0)], WS, SRV)
    r = wy.result(CORE, ways_of(tid, 'A'), tid, e)
    assert wy.tally(r).startswith(f'0 of {n} way') and f'{n} on some machines only' in wy.tally(r)
    assert wy.lines(r)[0]['label'] == f'Partly covered ({n})' and 'workstations only' in wy.lines(r)[0]['ways'][0]
    assert 'records only' in wy.lines(wy.result(CORE, ways_of(tid, 'D'), tid, e))[0]['ways'][0]


def test_a_rule_for_workstations_only_in_the_results_and_the_report(client):
    two_groups()
    tid = 'T1003.001'
    rulesets.save(common.S(), [rule('Dump', tid, 4, 'workstations')], 'x', ways=ways_of(tid, 'Dump'))
    aid, run, res = assessed(client)
    x = by_id(res)[tid]
    assert x['detection'] == -1 and x['limited'] == {'rules': ['SIEM: Dump'], 'groups': ['workstations'], 'all': False}
    assert (
        x['ways']['covered'] == 0
        and x['ways']['some'] == len(x['ways']['list'])
        and x['ways']['list'][0]['at'] == ['workstations']
    )
    assert res['totals']['no_detection'] == len(IDS) - 1 and res['totals']['some_machines'] == 1
    assert tid not in [t['id'] for t in asm.next_steps(res)['no_rule']]
    page = client.get(f'/assess/{aid}/results').text
    assert (
        f'data-k="detection" data-t="{tid}"' not in page
        and shown(page, 'ways', tid) == f'0 of {x["ways"]["applicable"]}'
    )


def test_a_rule_for_workstations_only_is_said_on_the_page_and_in_the_gaps(client):
    two_groups()
    tid = 'T1003.001'
    rulesets.save(common.S(), [rule('Dump', tid, 4, 'workstations')], 'x', ways=ways_of(tid, 'Dump'))
    aid, _, res = assessed(client)
    page = client.get(f'/assess/{aid}/results').text
    assert 'workstations only' in page and 'Some machines only' in page
    gaps = rpt.suggested_gaps(res)
    mine = [g for g in gaps if tid in g['techniques']]
    assert [g['gap'] for g in mine] == ['Rule on workstations only.'] and 'servers' in mine[0]['recommendation']
    assert tid not in ''.join(g['techniques'] for g in gaps if rpt.NO_RULE in g['gap'])


def test_a_rule_for_every_group_of_the_technique_counts_fully(client):
    """The log sources know one group for Windows: a rule for that group misses no machine. A rule for another group does."""
    linux = {'name': 'linux-servers', 'platforms': ['Linux']}
    logs([WS, linux], {n: ['workstations'] for n in SYSMON})
    dump, log_ = rule('Dump', 'T1003.001', 4, 'Workstations'), rule('Script', 'T1059.001', 3, 'workstations')
    rulesets.save(
        common.S(), [dump, log_, rule('Task', 'T1053.005', 2, 'servers')], 'x', ways=ways_of('T1003.001', 'Dump')
    )
    aid, run, res = assessed(client)
    x = by_id(res)
    # LSASS and Task Scheduler: Windows only
    assert (
        x['T1003.001']['detection'] == 4 and 'limited' not in x['T1003.001'] and x['T1003.001']['score_from'] == 'rules'
    )
    assert x['T1003.001']['ways']['covered'] == x['T1003.001']['ways']['applicable'] and not x['T1003.001']['ways'].get(
        'some'
    )
    assert x['T1053.005']['detection'] == -1 and x['T1053.005']['limited']['groups'] == ['servers']
    assert shown(client.get(f'/assess/{aid}/results'), 'detection', 'T1003.001') == '4'
    # the same rules when the other group has Windows too: they miss machines, and stay out of the score
    logs([WS, SRV], {n: ['workstations'] for n in SYSMON}, name='logs2')
    st = Store(common.S())
    st.save_version('logs', st.read('logs2').replace('name: logs2', 'name: logs'), 'a second group for Windows')
    aid, run, res = assessed(client)
    x = by_id(res)['T1003.001']
    assert x['ways']['covered'] == 0 and x['limited'] == {
        'rules': ['SIEM: Dump'],
        'groups': ['Workstations'],
        'all': False,
    }


def test_a_rule_that_misses_no_machine_is_not_called_limited(client):
    linux = {'name': 'linux-servers', 'platforms': ['Linux']}
    logs([WS, linux], {n: ['workstations'] for n in SYSMON})
    rules = [rule('Dump', 'T1003.001', 4, 'Workstations'), rule('Task', 'T1053.005', 2, 'servers')]
    rulesets.save(common.S(), rules, 'x', ways=ways_of('T1003.001', 'Dump'))
    aid, _, res = assessed(client)
    row = client.get(f'/assess/{aid}/results').text.split('<tr id="T1003.001"')[1].split('</tr>')[0]
    assert ' only' not in row and shown(client.get(f'/assess/{aid}/results'), 'detection', 'T1003.001') == '4'
    texts = rpt.generated(res)
    assert 'T1003.001' not in texts['detection_lead'] and 'T1003.001' not in str(rpt._limited_rows(res))


@pytest.mark.parametrize(
    'runs_on,entry,here,yes',
    [
        (['all'], ['all'], [], True),
        (['ws'], ['all'], ['WS'], True),
        (['ws', 'srv'], ['all'], ['ws', 'srv'], True),
        (['ws', 'other'], ['all'], ['ws'], True),
        (['ws'], ['all'], ['ws', 'srv'], False),
        (['ws'], ['all'], [], False),  # the groups are not known, or none has the platform
        (['ws'], ['ws'], ['ws', 'srv'], True),
        (['ws'], ['ws', 'srv'], ['ws', 'srv'], False),
    ],
)
def test_a_rule_counts_when_it_misses_no_machine(runs_on, entry, here, yes):
    from kashif.services import myrules

    assert myrules.covers(rule('R', 'T1003.001', 3, *runs_on), entry, here) is yes


def test_the_ways_page_says_where_a_way_can_happen(client):
    from tests.formparse import as_dict, form_fields

    two_groups()
    tid = 'T1003.001'
    rulesets.save(common.S(), [rule('Dump', tid, 4, 'servers')], 'x', ways=ways_of(tid, 'Dump'))
    url = f'/rules/ways?show=all&q={tid}'
    page = client.get(url).text
    assert 'Only on some machine groups' in page and 'servers only' in page
    fields = form_fields(page, 'ways-form')
    first = next(k for k, _ in fields if k.startswith('way/')).removeprefix('way/')
    n = len(wy.catalogue(CORE)[tid])
    assert (
        client.post(url, data=as_dict([*fields, (f'only/{first}', 'servers')]), follow_redirects=False).status_code
        == 303
    )
    saved = rulesets.read_ways(common.S())[tid]
    assert [e.get('machines') for e in saved].count(['servers']) == 1
    r = wy.result(CORE, {tid: saved}, tid, rulesets.env(common.S(), 'my-rules'))
    assert (r['covered'], r.get('some', 0)) == (1, n - 1)
    # saving the page as it is changes nothing, and taking the tick off is a change
    fields = form_fields(client.get(url).text, 'ways-form')
    head = common.rulestore().head('my-rules')
    client.post(url, data=as_dict(fields))
    assert common.rulestore().head('my-rules') == head
    client.post(url, data=as_dict([f for f in fields if not f[0].startswith('only/')]))
    assert not any(e.get('machines') for e in rulesets.read_ways(common.S())[tid])


# ------------------------------------------------------------------ what the averages leave out
def test_a_group_without_log_sources_is_named_beside_the_number(client):
    linux = {'name': 'linux-servers', 'platforms': ['Linux']}
    logs([WS, linux], {n: ['workstations'] for n in SYSMON})
    ids = ['T1059.001', 'T1003.001', 'T1053.003', 'T1059.002']  # cron: Linux and macOS; AppleScript: macOS only
    aid, run, res = assessed(client, ids)
    assert res['no_logs'] == ['linux-servers']
    line = 'No logs: linux-servers (not in this number).'
    texts = rpt.generated(res)
    assert (
        line in texts['visibility_lead']
        and line in texts['summary']
        and 'All 4 techniques' not in texts['visibility_lead']
    )
    page = client.get(f'/assess/{aid}/results').text
    assert 'No logs' in page and 'linux-servers' in page
    # AppleScript can only happen on macOS, and there is no such machine group
    assert [t['id'] for t in res['techniques'] if t.get('no_machines')] == ['T1059.002'] and res['totals'][
        'counted'
    ] == 3
    assert 'Not counted: 1 of 4, for macOS: no such machine group' in page
    assert 'Not counted: 1 of 4, for macOS' in texts['visibility_lead'] and 'T1059.002' not in str(
        asm.next_steps(res)['no_data']
    )
    x = by_id(res)
    counted = [x[t]['visibility'] for t in ids if t != 'T1059.002']
    assert res['totals']['visibility_pct'] == round(100 * sum(counted) / 12)
    step2 = client.get(f'/assess/{aid}/logs').text
    assert 'for macOS: no such machine group' in step2 and shown(step2, 'techniques') == '3'


def test_a_threat_for_other_machines_only_has_no_percentage(client):
    logs([WS], {n: ['all'] for n in SYSMON})
    rulesets.save(common.S(), [rule('R', 'T1059.002', 2)], 'x')
    aid, run, res = assessed(client, ['T1059.002', 'T1059.001'])
    left = [{**t, 'no_machines': True, 'platforms': ['macOS']} for t in res['techniques']]
    totals, _ = asm._summary(left, [], 1, [])
    assert totals['visibility_pct'] is None and totals['counted'] == 0


def test_a_report_without_a_percentage_says_nothing_to_count(client):
    logs([WS], {n: ['all'] for n in SYSMON})
    rulesets.save(common.S(), [rule('R', 'T1059.002', 2)], 'x')
    _, _, res = assessed(client, ['T1059.002', 'T1059.001'])
    left = [{**t, 'no_machines': True, 'platforms': ['macOS']} for t in res['techniques']]
    totals, _ = asm._summary(left, [], 1, [])
    text = rpt.generated({**res, 'techniques': left, 'totals': totals})
    assert 'Average visibility: nothing to count' in text['visibility_lead'] and '0%' not in text['summary']


# ------------------------------------------------------------------ tactics, and where a score came from
def test_a_technique_is_counted_under_each_of_its_tactics(client):
    logs([WS], {n: ['all'] for n in SYSMON})
    aid, run, res = assessed(client, ['T1053.005', 'T1003.001'])
    assert by_id(res)['T1053.005']['tactics'] == ['Execution', 'Persistence', 'Privilege Escalation']
    assert [(p['tactic'], p['n']) for p in res['per_tactic']] == [
        *(('Execution', 1), ('Persistence', 1), ('Privilege Escalation', 1), ('Credential Access', 1)),
    ]
    assert res['totals']['techniques'] == 2
    svg = asm.matrices(res, CORE)['visibility']
    assert svg.count('data-id="T1053.005"') == 3 and ' of 2 techniques' in svg and ' of 4 techniques' not in svg


def test_the_results_say_where_a_score_came_from(client):
    logs([WS], {n: ['all'] for n in SYSMON})
    rulesets.save(common.S(), [rule('Low', IDS[1], 1), rule('High', IDS[1], 4), rule('Log', IDS[2], 0)], 'x')
    aid, run, res = assessed(client)
    x = by_id(res)
    assert x[IDS[1]]['detection'] == 4 and x[IDS[1]]['score_from'] == 'rules' and x[IDS[2]]['score_from'] == 'rules'
    assert x[IDS[0]]['score_from'] == ''
    assert asm._score_from([{'score': 3, 'location': ['SIEM: Low']}], [{'rules': ['SIEM: Low'], 'score': 1}]) == 'hand'
    assert asm._score_from([], []) == ''


def test_the_page_and_the_note_name_the_origin_of_a_score(client):
    logs([WS], {n: ['all'] for n in SYSMON})
    rulesets.save(common.S(), [rule('Low', IDS[1], 1), rule('High', IDS[1], 4), rule('Log', IDS[2], 0)], 'x')
    aid, _, res = assessed(client)
    page = client.get(f'/assess/{aid}/results').text
    assert 'highest rule' in page and 'records only' in page.lower()
    note = rpt.generated(res)['scoring_note']
    assert 'reviewing each rule' not in note and 'highest rule' in note and 'by hand' in note


def test_one_way_in_the_catalogue_is_said():
    tid = next(t for t, ws in wy.catalogue(CORE).items() if len(ws) == 1)
    r = wy.result(CORE, ways_of(tid, 'A'), tid)
    assert wy.tally(r) == '1 of 1 way; one way listed'


def test_the_results_file_has_a_schema_and_older_ones_still_open(client):
    logs([WS], {n: ['all'] for n in SYSMON})
    aid, run, res = assessed(client)
    path = os.path.join(run.dir, 'output', 'assessment.json')
    with open(path) as f:
        now = json.load(f)
    assert now['schema'] == asm.SCHEMA
    root = os.path.join(os.path.dirname(__file__), '..', '..', 'docs', 'ASSESSMENT_JSON.md')
    if os.path.exists(root):  # not in the test image
        with open(root) as f:
            text = f.read()
        fields = {*now, *now['totals'], *now['per_tactic'][0], *(k for t in now['techniques'] for k in t)}
        assert [k for k in sorted(fields) if f'`{k}`' not in text] == []
    for k in ('schema', 'machine_groups', 'no_logs'):  # a file of an earlier version
        now.pop(k)
    for t in now['techniques']:
        for k in ('tactics', 'visibility_groups', 'detection_groups', 'score_from'):
            t.pop(k)
    now['totals'].pop('counted')
    now['totals'].pop('some_machines')
    with open(path, 'w') as f:
        json.dump(now, f)
    page = client.get(f'/assess/{aid}/results')
    assert page.status_code == 200 and 'id="older-numbers"' in page.text
    report = client.post(f'/assess/{aid}/report', follow_redirects=False).headers['location']
    assert client.get(f'{report}/preview').status_code == 200 and client.get(f'/runs/{run.id}').status_code == 200


def test_coverage_takes_the_score_of_the_layer(client):
    two_groups()
    r = client.post('/coverage', data={'file': 'logs'}, follow_redirects=False)
    run = runsmod.Run(common.S(), r.headers['location'].rsplit('/', 1)[1])
    with open(os.path.join(run.dir, 'output', 'coverage.json')) as f:
        scores = json.load(f)['scores']
    with open(os.path.join(run.dir, 'output', 'visibility-layer.json')) as f:
        layer = {t['techniqueID']: t.get('score') or 0 for t in json.load(f)['techniques']}
    assert scores['T1059.001'] == layer['T1059.001'] and {t: s for t, s in scores.items() if s != layer.get(t, 0)} == {}
