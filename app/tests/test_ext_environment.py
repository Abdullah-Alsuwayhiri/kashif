"""The logic of the Environment report on the invented environment of tests/ext_env.py. Every answer below was worked out by hand from
that file, before the program gave one. W = workstations, S = servers."""

import importlib.util
import json
import os
import re

import pytest

from kashif.services import rulesets, states, techview
from kashif.services.ext import data
from kashif.web import common
from tests import ext_env as env
from tests import lab
from tests.ext_print import printed
from tests.test_numbers import SRV, SYSMON, WS, _wait, logs, rule  # noqa: F401 (_wait is a fixture)
from tests.test_techview import map_run

FOLDER = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'kashif', 'plugins_builtin', 'environment-report')
WRITE, EXTEND = 'Write rule', 'Extend rule: servers'
PART = 'Weak visibility: check that the logs show the step the rule needs.'

# technique: (list, tags), and why. The only tag is "a weak log"; the rest a row says in words (test_what_a_row_says_in_words)
BY_HAND = {
    # logs and a rule with the score 0: the rule writes it down and tells nobody
    'T1059.001': ('records', []),
    # a rule for all machines and no saved detection score: the rule decides the place
    'T1105': ('watch', []),
    # W has a rule with a score, S has logs and no rule
    'T1003.001': ('part', []),
    # W has a rule with a score, S has neither a log nor a rule: W sees it, so it is not "not visible"
    'T1021.002': ('part', []),
    # W has logs and no rule, S is in the dark: "logs, no rule" comes before "in the dark". Its log has quality 1, and nobody reviewed it
    'T1566.001': ('no_rule', []),
    # both collected logs are weak (Command Execution: device completeness 1; Module Load: timeliness 1, retention 2)
    'T1047': ('weak', ['weak log']),
    # visibility 2 by hand and no collected log: "every log is weak" is not true of an empty list
    'T1055': ('watch', []),
    # the logs are not known: never "every log is weak"
    'T1112': ('watch', []),
    # one of two logs is weak
    'T1053.005': ('watch', ['weak log']),
    # quality 1 that nobody reviewed is not weak
    'T1204.002': ('watch', []),
    # a rule for all machines, and no log anywhere: not visible, and in the list of the rules without logs too
    'T1486': ('dark', []),
    # a technique with a sub-technique that a rule watches (T1059.003; T1059.001 only records)
    'T1059': ('no_rule', []),
    'T1059.003': ('watch', []),
    # logs without a rule, and the list of logs is not known
    'T1071': ('no_rule', []),
    'T1091': ('no_rule', []),
    # visibility 1 and a weak log: both are said, the weak log only as a tag
    'T1083': ('no_rule', ['weak log']),
    # it can happen on servers only, and there is no log
    'T1190': ('dark', []),
    'T1078': ('dark', []),
    # W has a rule, S has visibility 1 and no rule
    'T1070': ('part', []),
    # a rule without a score
    'T1018': ('no_score', []),
    'T1082': ('no_rule', []),
    'T1016': ('no_rule', []),
    'T1033': ('no_rule', []),
    # the only rule is for a machine group that is not in these log sources: a rule names it, so it is not "no rule"
    'T1057': ('cannot', []),
    'T1007': ('no_rule', []),
}


def logic():
    spec = importlib.util.spec_from_file_location('environment_report', os.path.join(FOLDER, 'report.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(tmp_path, parts, **params):
    folder = tmp_path / f'in{len(list(tmp_path.iterdir()))}'
    env.write(folder, parts, env.PARAMS | params)
    return logic().build(folder)


def table(answer, table_id):
    return next((b['rows'] for s in answer['sections'] for b in s['blocks'] if b.get('id') == table_id), [])


def ids(answer, table_id):
    return [r['t'] for r in table(answer, table_id)]


def advice(answer, table_id):
    """{technique: what to do}: the short words of its row, without what opens."""
    return {r['t']: r['do'] if isinstance(r['do'], str) else r['do']['text'] for r in table(answer, table_id)}


def words(answer, section_id):
    """The texts of a section, without its tables."""
    s = next(s for s in answer['sections'] if s['id'] == section_id)
    out = []
    for b in s['blocks']:
        out += [b['text']] if 'text' in b else b.get('items', [])
        if b['type'] == 'figure' and 'value' in b:
            out.append(f'{b["value"]} {b["label"]}')
    return out


@pytest.fixture
def answer(tmp_path):
    return run(tmp_path, env.parts())


LISTS = ('no_rule', 'part', 'records', 'no_score', 'dark', 'weak', 'watch', 'cannot')


def test_every_technique_is_where_the_hand_made_answer_puts_it(answer):
    assert set(BY_HAND) == set(env.TECHNIQUES)
    got = {r['t']: (x, [w for _, w in r.get('tags', [])]) for x in reversed(LISTS) for r in table(answer, x)}
    for tid, want in BY_HAND.items():
        assert got[tid] == want, tid
    # the sum: 9 + 3 + 1 + 1 + 3 + 1 + 6 + 1 = 25. T1486 stands in two lists: no log shows it, and its rule cannot fire
    assert ids(answer, 'cannot') == ['T1486', 'T1057']
    every = [t for x in LISTS for t in ids(answer, x) if (x, t) != ('cannot', 'T1486')]
    assert [len(ids(answer, x)) for x in LISTS] == [9, 3, 1, 1, 3, 1, 6, 2] and len(every) == len(set(every)) == 25
    # the numbers of the Map for this environment, worked out by hand in ext_env.py
    for name in ('no_rule', 'records', 'dark', 'cannot'):
        assert len(ids(answer, name)) == env.COUNTS[name], name
    assert sorted(ids(answer, 'all')) == sorted(every)


def test_the_order_of_logs_no_rule(answer):
    """More ATT&CK groups first; among the three with 20 the one with a published rule, then by ID; the parent with 40 groups last."""
    assert ids(answer, 'no_rule') == [
        *('T1071', 'T1083', 'T1082', 'T1016', 'T1033', 'T1566.001', 'T1091', 'T1007', 'T1059'),
    ]
    assert ids(answer, 'part') == ['T1003.001', 'T1021.002', 'T1070']


def test_start_here_has_its_own_order(answer):
    """Visibility 3 or 4 first: T1091 with one group stands above T1071 with fifty, which has visibility 1."""
    rows = table(answer, 'start')
    assert [r['t'] for r in rows] == [
        *('T1059.001', 'T1082', 'T1016', 'T1033', 'T1566.001', 'T1003.001', 'T1057', 'T1018', 'T1091', 'T1007'),
    ]
    assert words(answer, 'start')[-1] == 'Weak visibility, used by more groups: T1071, T1083, T1070'
    assert all(set(r) == {'t', 'v', 'used', 'p', 'do'} for r in rows)  # the numbers stand in the cells


def test_start_here_after_the_good_ones(tmp_path):
    """With fewer than ten techniques of visibility 3 or 4 the others follow, and there is nothing left to say below."""
    parts = env.parts()
    pair = parts['scores']['pairs'][0]
    gone = {'T1082', 'T1016', 'T1033', 'T1007'}
    pair['techniques'] = [t for t in pair['techniques'] if t['id'] not in gone]
    answer = run(tmp_path, parts)
    assert ids(answer, 'start') == [
        *('T1059.001', 'T1566.001', 'T1003.001', 'T1057', 'T1018', 'T1091', 'T1071', 'T1083', 'T1070', 'T1059')
    ]
    assert not [x for x in words(answer, 'start') if 'Weak visibility' in x]


def test_techniques_with_no_tactic_but_discovery_come_last_in_start_here_only(tmp_path):
    parts = env.parts()
    before = ids(run(tmp_path, parts), 'no_rule')
    for t in parts['reference.attack']['techniques']:
        if t['id'] in ('T1082', 'T1016', 'T1033', 'T1059.001'):
            t['tactics'] = ['Discovery', 'Execution'] if t['id'] == 'T1059.001' else ['Discovery']
    answer = run(tmp_path, parts)
    # the three move behind all others, the one with a second tactic stays; T1071 and the others with visibility 1 or 2 move up
    assert ids(answer, 'start') == [
        *('T1059.001', 'T1566.001', 'T1003.001', 'T1057', 'T1018', 'T1091', 'T1007', 'T1071', 'T1083', 'T1070')
    ]
    assert any(
        'Techniques of Discovery only come last: they look like normal activity.' in x for x in words(answer, 'numbers')
    )
    assert ids(answer, 'no_rule') == before


def test_a_mark_stands_only_on_rows_with_a_weak_log(answer):
    """And a table without a mark has no column for it."""
    assert {w for x in LISTS for r in table(answer, x) for _, w in r.get('tags', [])} == {'weak log'}
    heads = {
        b['id']: [c['key'] for c in b['columns']]
        for s in answer['sections']
        for b in s['blocks']
        if b['type'] == 'table'
    }
    assert 'tags' in heads['watch'] and 'tags' not in heads['cannot'] and 'tags' not in heads['dark']
    assert 'st' not in heads['no_rule']  # the visibility says it already


def test_what_to_do_is_short_and_says_something_in_every_row(answer):
    do = advice(answer, 'no_rule') | advice(answer, 'part') | advice(answer, 'records') | advice(answer, 'no_score')
    add = 'Add logs'
    assert do.pop('T1071') == 'Check logs'  # visibility 1, and which logs it needs is not known
    assert do.pop('T1083') == add and do.pop('T1070') == f'{add}. Then extend rule: servers'
    assert do.pop('T1003.001') == EXTEND and do.pop('T1018') == 'Set score' and do.pop('T1021.002') == add
    assert len(do) == 8 and set(do.values()) == {WRITE}
    more = {r['t']: r['do']['more'] for r in table(answer, 'no_rule')}
    assert more['T1071'] == f'{PART} Missing logs: not known.'
    assert more['T1083'] == f'{PART} Logs: Command Execution. Missing logs: OS API Execution, Script Execution.'
    need = {r['t']: (r['which'], r['on'], r['need']) for r in table(answer, 'cannot')}
    assert need == {
        'T1486': ('SIEM: Mass encryption', 'workstations, servers', 'Cloud Storage Modification, File Modification'),
        'T1057': ('SIEM: Process list on kiosks', 'kiosks', 'No such machine group'),
    }


def test_what_a_row_says_in_words(answer):
    """What was a tag until 1.2.0 stands in the row that opens, or in the file with all techniques."""
    more = {r['t']: r['do']['more'] for x in ('no_rule', 'records', 'no_score') for r in table(answer, x)}
    assert more['T1059.001'].endswith('Rule records only (score 0).')
    assert more['T1018'].endswith('Rule without score.')
    assert more['T1059'].endswith('Sub-techniques with a rule: 1.')
    says = {r['t']: r['st'] for r in table(answer, 'all')}
    assert says['T1055'].endswith('Visibility by hand, no log.')


def test_a_row_says_what_is_so_on_each_machine_group(answer):
    says = {r['t']: r['st'] for r in table(answer, 'all')}
    assert says['T1003.001'] == 'workstations: rule (SIEM: LSASS on workstations). servers: visible, no rule.'
    assert says['T1021.002'] == 'workstations: rule (SIEM: Share on workstations). servers: no logs, no rule.'
    assert says['T1059.001'] == 'workstations: visible, rule records only (SIEM: PowerShell is written down).'


def test_the_first_lines(answer):
    """In the dark on every group: T1486, T1190, T1078. On some only: T1021.002, T1566.001. Watched on W and not on S: T1003.001, T1021.002,
    T1070; watched everywhere: the list of 6, and T1047."""
    lines = words(answer, 'about')
    assert lines[-1] == 'Rules without logs: 2' and lines[-2] == 'Logs not reviewed: 1 of 5'
    notes = [b for b in answer['sections'][0]['blocks'] if b['type'] == 'note']
    assert [(b['level'], b.get('opens'), b.get('action')) for b in notes] == [
        ('warning', None, 'review'),
        ('warning', 'cannot', None),
    ]
    assert lines[:5] == [
        f'{env.COUNTS["well"]} Visible',
        f'{env.COUNTS["little"]} Weak visibility',
        '3 Not visible',
        '10 With a rule',
        '25 techniques',
    ]
    assert lines[5].startswith('Some machines only: 2')
    text = ' '.join(words(answer, 'numbers'))
    for line in (
        'calculated on 2026-01-02. Scores: saved in an assessment.',
        'Visible: visibility 3 or 4, on the best machine group. Weak visibility: 1 or 2. Not visible: 0.',
        'With a rule: a rule with a score of 1 or more, and its log. No rule was tested.',
        'Techniques: 25. Not counted, no such machine group: 7.',
        'Visible, no rule: 9. Rule on some machines: 3. Records only: 1. Rule without score: 1. Not visible: 3.',
        'With a rule, weak logs only: 1. With a rule, all machines: 6.',
        'Rules without logs: 2. Of these, also in a list above: 1.',
        'With a rule, all machines: with a weak log: 1, with a log not reviewed: 1.',
        'Some machines only, in any list: 2.',
    ):
        assert line in text
    # the first page is open, all after it is closed, and how the lists add up comes last
    assert [s['id'] for s in answer['sections'] if not s['closed']] == ['about', 'start', 'add']
    assert [s['id'] for s in answer['sections']][:4] == ['about', 'start', 'add', 'no_rule']
    assert answer['sections'][-1]['id'] == 'numbers' and [s['id'] for s in answer['sections'] if s.get('new_page')] == [
        'no_rule'
    ]


def test_the_logs(answer, tmp_path):
    """Command Execution on W is used by T1047 and T1053.005, Module Load by T1047; T1204.002 uses the log nobody reviewed. In the dark on
    every group are T1486, T1190 and T1078: two of them need File Modification."""
    rows = table(answer, 'fix')
    assert [(r['log']['log'], r['low'], r['n']) for r in rows] == [
        ('Command Execution', 'device completeness 1', [['workstations', 2]]),
        ('Module Load', 'timeliness 1, retention 2', [['workstations', 1]]),
    ]
    assert [(r['log']['log'], r['n']) for r in table(answer, 'new')] == [('File Creation', [['workstations', 1]])]
    want = [('File Modification', 2)]
    want += [(x, 1) for x in ('Application Log Content', 'Cloud Storage Modification')]
    want += [(x, 1) for x in ('Logon Session Creation', 'User Account Authentication')]
    assert [(r['log']['log'], r['n']) for r in table(answer, 'add')] == want
    # what counts as weak is a choice
    strict, wide = (run(tmp_path, env.parts(), weak=x) for x in ('1', '3'))
    assert [r['low'] for r in table(strict, 'fix')] == ['device completeness 1', 'timeliness 1']
    both = [
        r for r in table(wide, 'fix') if r['log']['log'] == 'Command Execution'
    ]  # one row for one log, with its machine groups
    assert (
        len(both) == 1 and [g for g, _ in both[0]['n']] == ['servers', 'workstations'] and 'servers: ' in both[0]['low']
    )


def test_when_nobody_reviewed_a_log_and_when_everybody_did(tmp_path):
    new = run(tmp_path, env.parts(reviewed=False))
    assert 'Logs not reviewed: 5 of 5' in words(new, 'about')
    assert len(table(new, 'start')) == 10 and set(advice(new, 'start').values()) == {
        WRITE,
        EXTEND,
        'Set score',
    }
    assert not any(r.get('tags') for x in ('start', 'all', *LISTS) for r in table(new, x)) and not table(new, 'fix')
    # what no rule uses stands closed at the end, in one line
    unused = next(b for s in new['sections'] for b in s['blocks'] if b.get('id') == 'new_unused')
    assert unused['show'] == 'closed' and unused['title'] == f'Without a rule: {len(unused["rows"])}'
    done = run(tmp_path, env.parts(reviewed=True))
    assert not any('not reviewed' in x for x in words(done, 'about')) and not table(done, 'new')


def test_the_words(answer, tmp_path):
    from kashif.services.words import BANNED

    text = json.dumps(answer, ensure_ascii=False)
    assert '%' not in text
    for said in (text, printed(answer, env.parts())):
        assert not [w for w in BANNED if f' {w} ' in said.lower()]


def test_without_scores_it_says_how_to_get_them(tmp_path):
    parts = env.parts()
    parts['scores']['pairs'] = []
    got = run(tmp_path, parts)
    assert len(got['sections']) == 1 and [b['type'] for b in got['sections'][0]['blocks']] == ['text']
    assert 'Calculate it on the map' in words(got, 'none')[0]


def test_from_the_map_and_after_a_change(tmp_path):
    parts = env.parts()
    made = parts['scores']['pairs'][0]['made']
    made |= {'from': 'map', 'log_sources_changed_since': True}
    lines = words(run(tmp_path, parts), 'about')
    assert 'Outdated: logs changed' in lines
    assert 'Visibility: from the map, calculated on 2026-01-02.' in words(run(tmp_path, parts), 'numbers')[0]


# ------------------------------------------------------------------ with Kashif's own data
def real(tmp_path, log_set, rule_set):
    s = common.S()
    parts = data.build(s, [p for p in data.PARTS if p != data.SEARCH_TEXT], data.pair(s, log_set, rule_set))
    params = {'environment': {'log_sources': log_set, 'rules': rule_set}}
    return parts, run(tmp_path, parts, **params)


def test_the_lab(client, tmp_path):
    lab.build(client)
    parts, answer = real(tmp_path, 'lab-logs', 'lab-rules')
    # each has a rule with a score of 1 or more for all machines, and visibility 3 or 4: watched, never "weak", for nobody reviewed a log
    assert sorted(ids(answer, 'watch')) == ['T1003.001', 'T1021.002', 'T1053.005', 'T1059.001']
    every = [t for x in LISTS for t in ids(answer, x)]
    assert len(every) == len(set(every)) == len(parts['scores']['pairs'][0]['techniques'])
    assert re.search(r'Logs not reviewed: (\d+) of \1\b', ' '.join(words(answer, 'about')))
    assert len(table(answer, 'start')) == 10 and set(advice(answer, 'start').values()) == {WRITE}
    assert not [r for r in table(answer, 'start') if 'tags' in r]


def test_it_agrees_with_the_map_and_with_the_logs_that_would_add_most(client, tmp_path):
    """Two groups with few logs. In the dark on the map = every machine group is in the dark here, with or without a rule."""
    logs([WS, SRV], {n: ['workstations', 'servers'] if n in SYSMON[:2] else ['workstations'] for n in SYSMON[:4]})
    rules = [
        *(
            rule('PS', 'T1059.001', 3),
            rule('Dump', 'T1003.001', 2, 'workstations'),
            rule('Nothing sees it', 'T1200', 2),
        ),
        *(rule('Records', 'T1105', 0), rule('No score', 'T1018', -1)),
    ]
    rulesets.save(common.S(), rules, 'x')
    run_ = map_run(client, 'logs')
    parts, answer = real(tmp_path, 'logs', 'my-rules')
    view = parts['scores']['pairs'][0]
    n = states.count(states.of_view(view, rules).values())
    shown = [int(x.split()[0]) for x in words(answer, 'about')[:4]]
    assert view['counts'] == n  # counted in one place
    assert shown == [n['well'], n['little'], n['dark'], n['with_rule']] and n['dark'] > 10 and n['some'] > 0
    assert f'Some machines only: {n["some"]}' in words(answer, 'about')[5]
    assert any(f'in any list: {n["some"]}.' in x for x in words(answer, 'numbers'))
    # each list with a name of the Map has the number of the Map, and every technique is in one of them
    for name in ('no_rule', 'part', 'records', 'no_score', 'dark'):
        assert len(ids(answer, name)) == n[name] > 0, name
    assert sum(len(ids(answer, x)) for x in ('part', 'weak', 'watch')) == n['with_rule']
    every = [t for x in LISTS if x != 'cannot' for t in ids(answer, x)]
    left = [t for t in ids(answer, 'cannot') if t not in every]
    assert len(every) == len(set(every)) and len(every) + len(left) == n['techniques']
    # a rule cannot fire on at least one machine group: the number, the list and the data are one
    assert n['cannot'] == len(ids(answer, 'cannot')) == len({x['technique'] for x in view['cannot_fire']})
    # the page with every technique in a table counts the same logs
    page = client.get(f'/coverage/result/{run_.id}').text
    body = re.search(r'(?s)<table[^>]*id="add-most".*?</table>', page)[0]
    cells = re.findall(r'(?s)<td[^>]* data-head="(?:Log|Techniques not visible)"><div>(.*?)</div>', body)
    clean = lambda x: re.sub(r'(?s)<small>.*?</small>|<[^>]+>', '', x).strip()
    most = {clean(a): int(clean(b)) for a, b in zip(cells[::2], cells[1::2], strict=True)}
    mine = {r['log']['log']: r['n'] for r in table(answer, 'add_all')}
    assert most and {k: mine.get(k) for k in most} == most
    assert min(most.values()) >= max((v for k, v in mine.items() if k not in most), default=0)
    assert [r['n'] for r in table(answer, 'add')] == sorted(mine.values(), reverse=True)[:5]
    assert techview.ALL not in [g['group'] for t in view['techniques'] for g in t['groups']]


def test_the_sample_for_plugin_authors_is_this_environment():
    for name, doc in env.parts().items():
        with open(os.path.join(env.SAMPLE, f'{name}.json'), encoding='utf-8') as f:
            assert json.load(f) == doc, f'{name}: run python -m tests.ext_env'
