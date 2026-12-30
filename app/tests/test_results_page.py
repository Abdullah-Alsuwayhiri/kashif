"""Step 4 of an assessment: the headline, the cells, the filters and the table come from services/states.py and say the same number."""

import json
import re

import pytest

from kashif.engine.attack import attack
from kashif.services import machines, rulesets, states, techview, threatmap
from kashif.web import common

from .conftest import CORE
from .shown import shown
from .test_numbers import WS, _wait, assessed, logs, rule  # noqa: F401

SRV = {'name': 'servers', 'platforms': ['Windows']}
KIOSK = {'name': 'kiosks', 'platforms': ['Windows']}
CELL = re.compile(r'<a class="kc (v[pn\d][ b\d]*)" href="#(T[\d.]+)" title="([^"]*)"')


def many(n=67):
    """n techniques for Windows, always the same."""
    att = attack(CORE)
    return sorted(t for t, x in att.techniques.items() if 'Windows' in x['platforms'])[::5][:n]


@pytest.fixture()
def big(client):
    """67 techniques on three machine groups with different logs, and rules on all, on one group, without a score and with the score 0."""
    ws, srv = ['workstations'], ['servers']
    logs(
        [WS, SRV, KIOSK],
        {
            'Process Creation': ws + srv,
            'Command Execution': ws,
            'File Modification': ws,
            'File Creation': ws + srv,
            'Windows Registry Key Modification': ws,
            'Network Connection Creation': srv,
            'Script Execution': ws + srv + ['kiosks'],
        },
    )
    ids = many()
    rules = [rule(f'R{i}', t, i % 5, *(ws if i % 3 == 0 else ())) for i, t in enumerate(ids[::2])]
    rules.append(rule('No score', ids[1], -1))
    rulesets.save(common.S(), rules, 'x')
    aid, run, res = assessed(client, ids)
    return aid, run, res, rules


def drawn(page):
    text = page.text.split('id="cells"')[1].split('<div class="legend"')[0]
    return {t: g for g, t, _ in CELL.findall(text)}


def test_headline_cells_filters_and_table_say_one_number(client, big):
    aid, run, res, rules = big
    view, used = threatmap.of_run(CORE, run, res)
    assert sorted(r['name'] for r in used) == sorted(r['name'] for r in rules)
    cells = threatmap.cells(CORE, view, used, saved=True)
    n = states.count(c.state for c in cells)
    assert n['techniques'] == 67 == res['totals']['counted'] and n['dark'] and n['some'] and n['watch'] and n['records']
    page = client.get(f'/assess/{aid}/results')
    assert [shown(page, k) for k in ('well', 'little', 'techniques')] == [str(n['well']), str(n['little']), '67']
    assert n['well'] + n['little'] == n['you_see']
    assert [shown(page, k) for k in ('with_rule', 'dark', 'records', 'some')] == [
        str(n[k]) for k in ('with_rule', 'dark', 'records', 'some')
    ]
    found = drawn(page)
    looks = lambda start: sum(g.startswith(start) for g in found.values())
    assert len(found) == 67 and looks('v0') == n['dark'] and looks('vp') == n['some']
    assert sum(looks(f'v{i}') for i in range(1, 5)) == n['seen']
    numbers = {t['id']: t['visibility'] for t in res['techniques']}
    for c in cells:  # DeTT&CT's number: on the cell, in the table and in the file of the run
        assert c.number == numbers[c.id] and shown(page, 'visibility', c.id) == str(numbers[c.id])
    for key, _ in threatmap.FILTERS:
        want = {c.id for c in cells if states.is_in(c.state, key)}
        assert len(want) == n[key], key
        if want:
            some = client.get(f'/assess/{aid}/results?show={key}')
            assert set(drawn(some)) == want and shown(some, 'well') == str(n['well']), key
            table = some.text.split('id="tech-table"')[1].split('</table>')[0]
            assert set(re.findall(r'<tr id="(T[\d.]+)"', table)) == want, key


def test_one_machine_group_changes_the_cells_and_no_other_number(client, big):
    aid, run, res, _ = big
    whole = client.get(f'/assess/{aid}/results')
    view, used = threatmap.of_run(CORE, run, res)
    by_id = {t['id']: {g['group']: g for g in t['groups']} for t in view['techniques']}
    page = client.get(f'/assess/{aid}/results?group=servers')
    for k in ('well', 'little', 'with_rule', 'dark', 'avg_visibility', 'avg_detection'):
        assert shown(page, k) == shown(whole, k)
    found = drawn(page)
    assert set(found) == {t for t, x in by_id.items() if 'servers' in x}
    for t, g in found.items():
        assert g == f'v{by_id[t]["servers"]["visibility"]["score"] or 0}'
    assert drawn(client.get(f'/assess/{aid}/results?compare=1')) == drawn(whole)
    strip = client.get(f'/assess/{aid}/results?compare=1').text
    assert strip.count('<span class="strip">') >= 1 and '<span class="strip">' not in whole.text


def test_seen_on_one_group_and_nothing_on_two_is_half_hatched_and_not_dark(client, big):
    """The scores 1, 0, 0: DeTT&CT's one number is 0, and one machine group still sees it."""
    _, run, res, _ = big
    groups = [{'name': n, 'platforms': ['Windows']} for n in ('a', 'b', 'c')]
    log = lambda s: [{'date': '2026-01-01', 'score': s, 'comment': '', 'auto_generated': True}]
    doc = {
        'version': 1.2,
        'file_type': 'technique-administration',
        'name': 'x',
        'platform': ['all'],
        'techniques': [
            {
                'technique_id': 'T1059.001',
                'technique_name': 'PowerShell',
                'detection': [],
                'visibility': [
                    {'applicable_to': [g['name']], 'comment': '', 'score_logbook': log(s)}
                    for g, s in zip(groups, (1, 0, 0), strict=True)
                ],
            }
        ],
    }
    here = [machines.Machines(g['name'], frozenset(['windows'])) for g in groups]
    view = threatmap.only(techview.view(CORE, json.dumps(doc), here), ['T1059.001'])
    (c,) = threatmap.cells(CORE, view, (), saved=True)
    assert (c.ground, c.number, c.state.sight) == ('vp b1', 0, states.SOME)
    assert states.count([c.state])['dark'] == 0


def test_no_sentence_says_which_colour_is_more(client, big):
    text = client.get(f'/assess/{big[0]}/results').text.casefold()
    assert not re.search(r'(dark|light)er (is|means|=)', text)


def test_the_three_matrices_are_there_and_unchanged(client, big):
    from kashif.services import assessment as asm

    aid, run, res, _ = big
    page = client.get(f'/runs/{run.id}').text
    assert 'id="matrices"' in page
    for key, svg in asm.matrices(res, CORE).items():
        assert str(svg) in page, key


def test_old_numbers_are_not_said_in_the_present(client, big):
    st = common.store()
    st.save_version('logs', st.read('logs') + '\n# changed\n', 'changed')
    page = client.get(f'/assess/{big[0]}/results')
    stale = page.text.split('id="stale"')[1].split('</form>')[0]
    assert 'Outdated' in stale and '>Update</button>' in stale


def test_step_3_does_not_call_a_technique_dark_that_is_in_no_count(client):
    """T1583.001 happens before an attacker reaches a machine. The result leaves it out, so step 3 says "not counted" too."""
    logs([WS], {'Process Creation': ['workstations']})
    rulesets.save(common.S(), [rule('One', 'T1059.001', 3)], 'x')
    aid, _, _ = assessed(client, ['T1059.001', 'T1583.001', 'T1110.003'])
    page = client.get(f'/assess/{aid}/detection').text
    short = dict(re.findall(r'<li data-for="(T[\d.]+)".*?<span data-short>(.*?)</span>', page, re.S))
    assert short['T1583.001'] == 'not counted' and short['T1110.003'] == 'not visible', short
    assert page.count('data-left-out') == 1 and 'PRE' in page
    result = client.get(f'/assess/{aid}/results')
    assert shown(result, 'techniques') == '2' and all(shown(result, k) in '01' for k in ('well', 'little'))
