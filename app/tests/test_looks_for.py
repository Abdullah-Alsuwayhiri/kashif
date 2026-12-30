"""What a rule looks for (its search, or a note): optional, saved with the rule, shown beside the question, used for the hints, and never
in anything that leaves the machine with the results. Invented data."""

import html
import os
import re
import subprocess

import pytest

from kashif.engine.attack import attack
from kashif.services import myrules as mr
from kashif.services import ways_excel
from kashif.web import common
from tests.formparse import form_fields
from tests.test_rule_sets import logs, rule
from tests.test_ways import as_lists

T = 'T1059.001'
CANARY = 'zq7canary'
SEARCH = (
    f'index=win {CANARY} <script>alert("x")</script> powershell.exe\n  -EncodedCommand | where user!="svc" {{{{7*7}}}}'
)


def add(client, text=SEARCH, name='Script', **kw):
    form = {
        'name': name,
        'system': 'SIEM',
        'techniques': T,
        'score': '3',
        'applies_to': 'all',
        'looks_for': text,
        'base': common.base_of('my-rules'),
    }
    r = client.post('/rules/save?set=my-rules', data={**form, **kw}, follow_redirects=False)
    assert r.status_code == 303, r.text[-600:]


def upload(client, table, filename='r.csv'):
    page = client.post(
        '/rules/upload?set=my-rules', files={'file': (filename, table if isinstance(table, bytes) else table.encode())}
    )
    m = re.search(r'action="(/rules/(?:ways/)?upload/[^"?]+)\?set=', page.text)
    if m:
        base = re.search(r'name="base" value="([^"]*)"', page.text)
        r = client.post(
            m.group(1) + '?set=my-rules', data={'base': base.group(1) if base else ''}, follow_redirects=False
        )
        assert r.status_code == 303, r.text[-600:]
    return page


def saved():
    return {r['name']: r.get('looks_for') for r in common.my_rules('my-rules')}


def test_the_form_saves_shows_and_clears_it(client):
    add(client)
    assert saved() == {'Script': SEARCH}
    form = as_lists(form_fields(client.get('/rules/0/edit?set=my-rules').text, 'rule-form'))
    assert form['looks_for'] == [SEARCH]
    client.post('/rules/save?set=my-rules', data={**form, 'looks_for': ''})
    assert saved() == {'Script': None} and 'looks_for' not in common.rulestore().read('my-rules')


def test_the_column_is_optional_and_an_old_file_keeps_the_text(client):
    upload(client, f'name,tool,techniques,score,Search\nA,SIEM,{T},2,first {CANARY}\nB,SIEM,{T},2,\n')
    assert saved() == {'A': f'first {CANARY}', 'B': None}
    upload(client, f'name,system,techniques,score,note,applies_to\nA,SIEM,{T},4,x,\nB,SIEM,{T},4,x,\n')  # an old file
    assert saved() == {'A': f'first {CANARY}', 'B': None} and {r['score'] for r in common.my_rules('my-rules')} == {4}
    upload(client, f'name,tool,techniques,score,query,search\nA,SIEM,{T},2,one,two\nB,SIEM,{T},2,,\n')
    assert saved() == {'A': 'one\ntwo', 'B': None}
    page = upload(client, f'name,tool,techniques,score,looks for\nA,SIEM,{T},2,{"x" * 32_001}\n')
    assert 'is longer than 32,000 characters' in page.text and saved()['A'] == 'one\ntwo'
    for text in (mr.example_csv().encode(), mr.example_xlsx()):
        rows, errors = mr.parse_upload('x.csv' if text[:2] != b'PK' else 'x.xlsx', text)
        assert not errors and all(r['looks_for'] for r in rows)


@pytest.mark.parametrize(
    'text',
    [SEARCH, '=cmd|x!A1', '- a: b # c\n\n\n  \'q\' "w" \\ \u2028 é 中 😀\tend', '---\n...\n%YAML', '*x &y !!python/x'],
)
def test_any_text_comes_back_as_it_was(client, text):
    add(client, text)
    assert saved() == {'Script': text}
    down = client.get('/rules/download?set=my-rules').content
    client.post('/rules/0/delete?set=my-rules', data={'base': common.base_of('my-rules')})
    assert saved() == {}
    upload(client, down, 'my-rules.yaml')
    assert saved() == {'Script': text}
    book = client.get('/rules/ways.xlsx?set=my-rules&show=all&q=' + T).content
    sheet = mr.xlsx_table(book, ways_excel.RULES_SHEET)
    assert [x[1] for x in sheet if x[0] == 'SIEM: Script'] == [text]


def test_control_characters_are_left_out(client):
    add(client, 'a\x00b\x1b[31m\u202ec\r\nd')
    assert saved() == {'Script': 'ab[31mc\nd'}


def test_the_workbook_brings_it_too(client):
    common.save_rules([rule('A', T, 2), rule('B', T, 2)], 'x')
    book = client.get('/rules/ways.xlsx?set=my-rules&show=all&q=' + T).content
    assert 'No changes' in upload(client, book, 'w.xlsx').text
    rules = [{**r, 'looks_for': SEARCH} if r['name'] == 'B' else r for r in common.my_rules('my-rules')]
    core = common.S().core  # the workbook as it is after the user wrote into the cell
    typed = ways_excel.workbook(core, attack(core), [T], rules, {}, 'x')
    page = upload(client, typed, 'w.xlsx')
    assert 'Search text changed: <b>SIEM: B' in page.text or (
        'Search text changed: SIEM: B' in page.text and saved() == {'A': None, 'B': SEARCH}
    )


def test_it_stands_beside_the_question_and_makes_the_hints_and_ticks_nothing(client):
    common.save_rules([rule('Rule 17', T, 3)], 'x')
    page = client.get(f'/rules/review?set=my-rules&t={T}&step=ways').text
    assert 'Closest to the rule' not in page and 'Compare with the search of the rule' in page
    common.save_rules([{**rule('Rule 17', T, 3), 'looks_for': SEARCH}], 'x')
    page = client.get(f'/rules/review?set=my-rules&t={T}&step=ways').text
    assert '<script>alert' not in page and html.escape('<script>alert("x")</script>', quote=False) in page.replace(
        '&#34;', '"'
    )
    assert '{{7*7}}' in page and 'Closest to the rule' in page
    ticks = [k for k, _ in form_fields(page, 'rv-form') if k.startswith('catch/')]
    assert (
        ticks == [] and 'id="rv-text"' not in page
    )  # nothing is ticked for the user, and there is nothing left to paste


def test_it_is_in_nothing_that_leaves_with_the_results(client, caplog, monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    logs(client)
    common.save_rules([{**rule('Script', T, 3), 'looks_for': SEARCH, 'note': 'n'}], 'x')
    from tests.test_numbers import assessed

    aid, run, _ = assessed(client)
    for root, _, files in os.walk(run.dir):
        for f in files:
            with open(os.path.join(root, f), 'rb') as fh:
                assert CANARY.encode() not in fh.read(), (root, f)
    data = common.S().data
    for folder in ('techniques', 'reports', 'assessments', 'datasources', 'threats'):
        for f in os.listdir(os.path.join(data, folder)) if os.path.isdir(os.path.join(data, folder)) else []:
            assert CANARY not in open(os.path.join(data, folder, f), encoding='utf-8').read(), f
    r = client.post(f'/assess/{aid}/report', follow_redirects=False)
    assert r.status_code == 303
    pages = [
        f'/assess/{aid}/results',
        f'/assess/{aid}/detection',
        r.headers.get('location') or '/reports',
        f'/runs/{run.id}',
    ]
    for url in pages:
        assert CANARY not in client.get(url).text, url
    # pages of errors, and the log
    bad = client.post('/rules/upload?set=my-rules', files={'file': ('r.csv', f'{SEARCH},{T}\nx,y\n'.encode())})
    assert bad.status_code == 422 and 'The first row must be' in bad.text and CANARY not in bad.text
    path = os.path.join(data, 'rules', 'my-rules.yaml')
    good = open(path).read()
    with open(path, 'w') as f:
        f.write(good.replace('version: 1', 'version: 1\nversion: 1') + f'looks_for: {CANARY}\n  : [')
    for url in ('/rules', '/rules?set=my-rules', '/rules/review?set=my-rules'):
        assert CANARY not in client.get(url, headers={'accept': 'text/html'}).text
        assert CANARY not in client.get(url).text
    with open(path, 'w') as f:
        f.write(good)
    assert CANARY not in client.post('/rules/review/fits', json={'text': CANARY}).text
    assert CANARY not in caplog.text
    messages = subprocess.run(
        ['git', '-C', data, 'log', '--format=%B'], capture_output=True, text=True, check=True
    ).stdout
    assert 'Upload' in messages or 'x' in messages
    assert CANARY not in messages
