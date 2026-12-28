"""Use-case checklists of earlier versions: they still upload, and update or remove the rules they listed."""

import csv
import io
import re

from kashif.engine.attack import attack
from kashif.services import checklist as ckl
from kashif.services import myrules, ways_excel
from tests.conftest import CORE
from tests.oracles import old_checklist as checklist

H = checklist.HEAD
SIGMA = 'Sigma rule'


def _aid(client):
    r = client.post(
        '/assess/new/build',
        data={'group_name': 'Register threat', 'technique': ['T1566.001', 'T1059.001', 'T1583.001']},
        follow_redirects=False,
    )
    return r.headers['location'].split('/')[2]


def _upload(client, lines):
    buf = io.StringIO()
    csv.writer(buf).writerows(lines)
    r = client.post('/rules/upload', files={'file': ('register.csv', buf.getvalue().encode())})
    assert r.status_code == 200, re.sub(r'<[^>]+>', ' ', r.text)[-900:]
    token = re.search(r'/rules/upload/([A-Za-z0-9_-]+)', r.text).group(1)
    return r, client.post(f'/rules/upload/{token}', follow_redirects=False)


def test_rows_are_attack_analytics_then_sigma_rules_for_my_platforms():
    att = attack(CORE)
    rows = checklist.rows(CORE, att, ['T1566.001', 'T1059.001', 'T9999'], ['Windows'])
    kinds = [r['kind'] for r in rows if r['for technique'] == 'T1566.001']
    assert kinds[0] == checklist.AN and SIGMA in kinds and kinds == sorted(kinds, key=[checklist.AN, SIGMA].index)
    an = [r for r in rows if r['kind'] == checklist.AN]
    assert all(
        r['platform'] == 'Windows' and r['what to look for'] and r['logs needed'] for r in an
    )  # no macOS/Linux rows
    assert all(r['note'].startswith(('ATT&CK AN', 'SigmaHQ ')) and r['score'] == 1 and r['have it'] == '' for r in rows)
    assert len({r['note'] for r in rows}) == len(rows)
    every = checklist.rows(CORE, att, ['T1566.001'])
    assert {r['platform'] for r in every if r['kind'] == checklist.AN} >= {'Windows', 'Linux', 'macOS'}


def test_register_round_trip_mark_update_and_unmark(client):
    table = checklist.table(['sigma'])
    assert table[0] == H
    data = io.StringIO()
    csv.writer(data).writerows(table)
    _, errors = myrules.parse_upload('c.csv', data.getvalue().encode())
    assert errors and 'have it' in errors[0]  # nothing marked yet: nothing is added
    kind, tech = H.index('kind'), H.index('for technique')
    an = next(row for row in table[1:] if row[kind] == checklist.AN and row[tech] == 'T1059.001')
    sg = [row for row in table[1:] if row[kind] == SIGMA and row[tech] == 'T1059.001'][:2]
    mark = lambda row, system: ['yes', row[1], system, *row[3:]]
    own = ['yes', 'Our own macro rule', 'SIEM', 'T1566.001', '2', '', 'all']
    prev, done = _upload(client, [H, mark(an, 'EDR'), mark(sg[0], 'EDR'), mark(sg[1], 'EDR'), own, *table[1:5]])
    assert done.status_code == 303 and 'id="register-removals"' not in prev.text
    rules = myrules.load(client.get('/rules/download').text)['rules']
    assert len(rules) == 4 and sorted({x['score'] for x in rules}) == [1, 2]

    # a new download shows what is marked, and lists the user's own rule
    again = checklist.table(['sigma'])
    marked = [row for row in again[1:] if row[0] == 'yes']
    assert len(marked) == 4 and {row[kind] for row in marked} == {checklist.AN, SIGMA, checklist.OWN}
    assert all(row[2] in ('EDR', 'SIEM') for row in marked)

    # the user moves one rule to the SIEM and takes the "yes" off another: one updated, one removed
    lines = [H]
    for row in again[1:]:
        if row[1] == sg[0][1]:
            row = ['yes', row[1], 'SIEM', *row[3:]]
        elif row[1] == sg[1][1]:
            row = ['', *row[1:]]
        lines.append(row)
    prev, done = _upload(client, lines)
    assert 'id="register-removals"' in prev.text and done.status_code == 303
    rules = myrules.load(client.get('/rules/download').text)['rules']
    names = {(x['name'], x['system']) for x in rules}
    assert len(rules) == 3 and (sg[0][1], 'SIEM') in names and (sg[0][1], 'EDR') not in names
    assert sg[1][1] not in {n for n, _ in names} and ('Our own macro rule', 'SIEM') in names


def test_the_old_addresses_give_the_ways(client):
    assert client.get('/rules/checklist/a-nope.xlsx').status_code == 404
    aid = _aid(client)
    one = myrules.xlsx_table(client.get(f'/rules/checklist/{aid}.xlsx').content)
    assert one[0] == ways_excel.HEAD and {row[0] for row in one[1:]} == {'T1566.001', 'T1059.001', 'T1583.001'}
    every = myrules.xlsx_table(client.get('/rules/register.xlsx?scope=all').content)
    assert every[0] == ways_excel.HEAD and len(every) > 1000


def test_a_plain_rules_file_never_removes_anything():
    rules = [
        {
            'name': 'x',
            'system': 'EDR',
            'techniques': ['T1059.001'],
            'score': 1,
            'note': 'SigmaHQ abc',
            'applies_to': ['all'],
        }
    ]
    plain = b'name,system,techniques,score,note\nx,EDR,T1059.001,1,SigmaHQ abc\n'
    assert ckl.removals('r.csv', plain, rules) == []
    reg = b'have it,name,system,techniques,score,note\n,x,,T1059.001,1,SigmaHQ abc\nyes,y,EDR,T1059.001,1,\n'
    assert [r['name'] for r in ckl.removals('r.csv', reg, rules)] == ['x']
