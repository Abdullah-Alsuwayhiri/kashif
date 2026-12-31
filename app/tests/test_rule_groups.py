"""The machine groups of rules in a file: a name is never cut, guessed or added. Until 1.2.0 "linux servers" became "linux" and "servers"."""

import csv
import html
import io
import os
import re
import zipfile

import pytest
from ruamel.yaml import YAML

from kashif.engine.attack import attack
from kashif.services import myrules as mr
from kashif.services import rule_groups as rg
from kashif.services import rules_excel
from kashif.web import common
from tests import lab
from tests.conftest import CORE, FIXTURES
from tests.formparse import form_fields
from tests.test_ways import as_lists

ARABIC = 'خوادم الملفات'
GROUPS = [
    ('workstations', ['Windows']),
    ('linux servers', ['Linux']),
    ('domain controllers', ['Windows']),
    ('Berlin, old', ['Windows']),
    (ARABIC, ['Windows']),
]
NAMES = [
    'Berlin, old',
    'domain controllers',
    'linux servers',
    'workstations',
    ARABIC,
]  # as the form and the template list them


def logs(client, groups=GROUPS, name='logs'):
    lab.add_logs(client, name, groups, ['Process Creation', 'Logon Session Creation'])


def table(*rows):
    buf = io.StringIO()
    csv.writer(buf).writerows(rows)
    return buf.getvalue().encode()


def old(*groups, tid='T1059.001'):
    """A file with the one column of before: a rule for each cell."""
    return table(
        ['name', 'tool', 'techniques', 'score', 'machine groups'],
        *([f'Rule {i}', 'SIEM', tid, 2, g] for i, g in enumerate(groups, 1)),
    )


def upload(client, data, name='r.csv', rule_set='my-rules'):
    return client.post(f'/rules/upload?set={rule_set}', files={'file': (name, data)})


def asks(page):
    """{question: its ticked groups} and the names it asks about."""
    fields = as_lists(
        form_fields(
            '<form id="save-form">' + ''.join(re.findall(r'<input[^>]*form="save-form"[^>]*>', page.text)) + '</form>',
            'save-form',
        )
    )
    listed = fields.pop('question', [])
    return {q: fields.get(q, []) for q in listed}


def save(client, page, answers=None):
    action = html.unescape(re.search(r'action="(/rules/upload/[0-9a-f]{16}\?[^"]+)" id="save-form"', page.text)[1])
    ticks = asks(page) | (answers or {})
    return client.post(action, data={'question': list(ticks), **ticks}, follow_redirects=False)


def saved(rule_set='my-rules'):
    return {r['name']: r['applies_to'] for r in common.my_rules(rule_set)}


# ---------------------------------------------------------------- the old column
def test_a_name_with_a_space_is_one_name(client):
    logs(client)
    cells = ['linux servers', 'LINUX  Servers', 'workstations, linux servers', 'workstations;Domain Controllers',
             'workstations|linux servers', 'workstations\nlinux servers', '', 'ALL', f'{ARABIC}, workstations',
             'Berlin, old', 'workstations, berlin, OLD, linux servers']  # fmt: skip
    page = upload(client, old(*cells))
    assert page.status_code == 200 and not asks(page) and 'Which machine groups?' not in page.text
    assert save(client, page).status_code == 303
    assert list(saved().values()) == [
        ['linux servers'],
        ['linux servers'],
        ['workstations', 'linux servers'],
        ['workstations', 'domain controllers'],
        ['workstations', 'linux servers'],
        ['workstations', 'linux servers'],
        ['all'],
        ['all'],
        [ARABIC, 'workstations'],
        ['Berlin, old'],
        ['workstations', 'Berlin, old', 'linux servers'],
    ]


def test_an_unknown_name_in_20_rules_is_one_question(client):
    logs(client)
    page = upload(client, old(*['Servers', 'servers'] * 10, 'workstations'))
    assert asks(page) == {'g:servers': []} and '<summary>20 rules</summary>' in page.text
    assert all(f'<li>Rule {i} <span' in page.text for i in range(1, 21)) and '<li>Rule 21 <span' not in page.text
    r = save(client, page)  # no answer: nothing is saved, and the line that needs it says so
    assert r.status_code == 422 and not saved()
    assert '<tr class="missing">' in r.text and 'Pick at least one' in r.text and r.text.count('autofocus') == 1
    assert save(client, r, {'g:servers': ['linux servers', 'domain controllers']}).status_code == 303
    assert all(saved()[f'Rule {i}'] == ['linux servers', 'domain controllers'] for i in range(1, 21))
    assert saved()['Rule 21'] == ['workstations']


def test_groups_written_in_a_row_are_ticked_but_asked(client):
    logs(client)
    page = upload(client, old('workstations linux servers', 'linux workstations', f'{ARABIC} WORKSTATIONS'))
    assert asks(page) == {
        'g:workstations linux servers': ['linux servers', 'workstations'],
        'g:linux workstations': [],
        f'g:{ARABIC} workstations': ['workstations', ARABIC],
    }
    r = save(client, page, {'g:workstations linux servers': ['workstations']})
    assert r.status_code == 422 and not saved()
    assert asks(r)['g:workstations linux servers'] == ['workstations']  # nothing that was ticked is lost
    assert asks(r)[f'g:{ARABIC} workstations'] == ['workstations', ARABIC]
    assert r.text.count('class="missing"') == 1
    assert save(client, r, {'g:linux workstations': ['all', 'linux servers']}).status_code == 303
    assert saved() == {'Rule 1': ['workstations'], 'Rule 2': ['all'], 'Rule 3': ['workstations', ARABIC]}


def test_an_answer_that_is_no_machine_group_is_no_answer(client):
    logs(client)
    r = save(client, upload(client, old('servers')), {'g:servers': ['servers', '<b>x']})
    assert r.status_code == 422 and not saved() and '<b>x' not in r.text


def test_a_name_beside_known_ones_keeps_them(client):
    logs(client)
    page = upload(client, old('workstations, servers'))
    assert save(client, page, {'g:servers': ['workstations', 'linux servers']}).status_code == 303
    assert saved() == {'Rule 1': ['workstations', 'linux servers']}


def test_no_machine_groups_yet(client):
    up = client.get('/rules/upload').text
    assert 'No machine groups yet. Add them in <a href="/datasources">Log sources</a>' in up
    assert client.get('/rules/template.csv').text.lstrip('\ufeff').startswith('Name,Techniques,Score,Runs on: all,Tool')
    page = upload(client, old('linux servers', ''))
    assert 'id="groups-first"' in page.text and 'id="rules-confirm"' not in page.text and 'linux servers' in page.text
    token = re.search(r'/rules/upload/([0-9a-f]{16})', page.text)[1]
    r = client.post(
        f'/rules/upload/{token}?set=my-rules', data={'question': 'g:linux servers', 'g:linux servers': 'all'}
    )
    assert r.status_code == 422 and not saved()  # the groups come first
    logs(client)  # the file waited: after the groups are there it has no question any more
    page = client.get(f'/rules/upload/{token}?set=my-rules')
    assert page.status_code == 200 and not asks(page) and 'groups-first' not in page.text
    assert save(client, page).status_code == 303
    assert saved() == {'Rule 1': ['linux servers'], 'Rule 2': ['all']}
    assert 'No machine groups yet' not in client.get('/rules/upload').text


def test_a_group_added_meanwhile_is_in_the_list_and_ticks_stay(client):
    logs(client, GROUPS[:2])
    page = upload(client, old('servers', 'mail servers', 'kiosks'))
    token = re.search(r'/rules/upload/([0-9a-f]{16})', page.text)[1]
    logs(client, [('mail servers', ['Linux']), ('web servers', ['Linux'])], 'more')
    form = {'question': ['g:servers', 'g:mail servers', 'g:kiosks'], 'g:servers': ['linux servers']}
    again = client.post(f'/rules/upload/{token}/groups?set=my-rules', data=form)
    assert again.status_code == 200 and asks(again) == {'g:servers': ['linux servers'], 'g:kiosks': []}
    assert 'value="web servers"' in again.text and 'Pick at least one' not in again.text


def test_a_file_that_waits_too_long_must_be_uploaded_again(client):
    for r in (
        client.get('/rules/upload/0123456789abcdef'),
        client.post('/rules/upload/0123456789abcdef/groups'),
        client.post('/rules/upload/0123456789abcdef'),
    ):
        assert r.status_code == 410 and 'Upload the file again.' in r.text


# ---------------------------------------------------------------- the template
def test_the_template_has_a_column_for_every_group(client):
    logs(client)
    book = client.get('/rules/template.xlsx').content
    head = ['Name', 'Techniques', 'Score', 'Runs on: all', *(f'Runs on: {g}' for g in NAMES)]
    head += ['Tool (optional)', 'Note (optional)', 'Search (optional)']
    assert mr.xlsx_table(book) == [head]  # a heading and nothing else
    assert client.get('/rules/template.csv').content.decode('utf-8-sig') == table(head).decode().replace('\r\n', '\n')
    assert client.get('/rules/example.xlsx').status_code == client.get('/rules/example.csv').status_code == 200
    with zipfile.ZipFile(io.BytesIO(book)) as z:
        rules, help_ = (z.read(f'xl/worksheets/sheet{i}.xml').decode() for i in (1, 2))
        assert re.findall(r'<sheet name="([^"]+)"', z.read('xl/workbook.xml').decode()) == ['Rules', 'Help']
    assert all('rightToLeft="0"' in x for x in (rules, help_)) and 'state="frozen"' in rules
    assert '<formula1>"yes"</formula1>' in rules and '<formula1>"5,4,3,2,1,0,-1"</formula1>' in rules
    note = '5 Excellent, 4 Very good, 3 Good, 2 Fair, 1 Basic, 0 Forensics / context, -1 None'
    assert f'prompt="{note}"' in rules and '<sheetProtection' in help_ and '<sheetProtection' not in rules
    said = str(mr.xlsx_table(book, 'Help'))
    assert 'Two examples' in said and 'Ways' not in said and 'DeTT' not in said


def test_the_examples_of_the_help_are_right():
    for name, tids, score, tool, note, search in rules_excel.EXAMPLES:
        row = {'name': name, 'techniques': tids, 'score': score, 'system': tool, 'note': note, 'looks_for': search}
        assert mr.check(row, attack(CORE))[1] == []


def filled(*rows, groups=NAMES):
    """A template with these rows: (name, technique, score, machine groups, tool, note, search)."""
    heads = rules_excel.heads(groups)
    on = lambda r: ['yes' if h.removeprefix('Runs on: ') in r[3] else '' for h in heads if h.startswith('Runs on')]
    return table(heads, *([*r[:3], *on(r), *r[4:]] for r in rows))


def test_the_same_rules_in_the_form_and_in_the_template_give_the_same_file_and_scores(client):
    logs(client)
    rules = [
        ('Shell', 'T1059.001', 3, ['workstations'], 'EDR', '', ''),
        ('Shell on the others', 'T1059.001', 1, ['Berlin, old', 'domain controllers', ARABIC], 'EDR', '', '=a\nb'),
        ('Service', 'T1543.003', 2, ['linux servers', 'workstations'], 'SIEM', 'note', ''),
        ('Login', 'T1078', 4, ['all'], 'SIEM', '', ''),
    ]
    for name in ('typed', 'sent'):
        client.post('/rules/new', data={'name': name})
    for name, tid, score, on, tool, note, search in rules:
        fields = as_lists(form_fields(client.get('/rules/add?set=typed').text, 'rule-form'))
        fields |= {'name': name, 'techniques': tid, 'score': str(score), 'applies_to': on}
        fields |= {'system': tool, 'note': note, 'looks_for': search}
        assert client.post('/rules/save?set=typed', data=fields, follow_redirects=False).status_code == 303
    assert save(client, upload(client, filled(*rules), rule_set='sent')).status_code == 303
    store = common.rulestore()
    assert store.read('typed') == store.read('sent')
    found = {}
    for name in ('typed', 'sent'):
        lab.assess(client, name, 'logs', name, ['T1059.001', 'T1543.003', 'T1078'])
        doc = YAML(typ='safe').load(common.tfstore().read(f'logs.{name}'))
        found[name] = {
            t['technique_id']: [
                (d['applicable_to'], d['score_logbook'][0]['score'], d['location']) for d in t['detection']
            ]
            for t in doc['techniques']
        }
    assert found['typed'] == found['sent'] and any(s > 0 for t in found['sent'].values() for _, s, _ in t)


def test_nothing_marked_is_a_question_and_all_counts_over_a_group(client):
    logs(client)
    page = upload(
        client, filled(('A', 'T1078', 1, []), ('B', 'T1078', 1, ['all', 'workstations']), ('C', 'T1078', 1, []))
    )
    assert asks(page) == {'r:2': [], 'r:4': []} and 'No machine group marked' in page.text
    r = save(client, page, {'r:2': ['all']})
    assert r.status_code == 422 and asks(r) == {'r:2': ['all'], 'r:4': []} and not saved()
    assert save(client, r, {'r:4': [ARABIC]}).status_code == 303
    assert saved() == {'A': ['all'], 'B': ['all'], 'C': [ARABIC]}


def test_a_column_of_a_group_that_is_gone_is_an_unknown_name(client):
    logs(client)
    page = upload(client, filled(('A', 'T1078', 1, ['kiosks']), groups=['kiosks', 'workstations']))
    assert asks(page) == {'g:kiosks': []}


def test_a_cell_that_is_neither_yes_nor_empty_is_an_error_and_comes_back_as_it_was(client):
    logs(client)
    heads = rules_excel.heads(['workstations'])
    row = lambda name, everywhere, some: [name, 'T1078', 1, everywhere, some, '', '', '']
    page = upload(client, table(heads, row('A', '', 'maybe'), row('B', 'no', 'YES'), row('C', '', '')))
    assert page.status_code == 422 and '“Runs on: workstations”: write “yes”' in html.unescape(page.text)
    assert asks(page) == {'r:4': []}  # a wrong row is left out, so nobody asks about it
    assert save(client, page, {'r:4': ['all']}).status_code == 303 and saved() == {'B': ['workstations'], 'C': ['all']}


def test_the_rows_left_out_keep_the_columns_of_the_template(client):
    """A row with nothing marked must not come back as a rule for all machines."""
    logs(client)
    page = upload(
        client, filled(('Good', 'T1078', 1, ['all']), ('Bad', 'T0', 1, []), ('Bad 2', 'T0', 1, ['Berlin, old']))
    )
    book = client.get(re.search(r'/rules/upload/left-out/[0-9a-f]+\.xlsx', page.text)[0]).content
    rows, errors = mr.parse_upload('x.xlsx', book)
    assert not errors and [rg.of_row(r, NAMES)[:2] for r in rows] == [([], True), (['Berlin, old'], False)]


def test_a_file_that_libreoffice_saved(client):
    """The template, filled in and saved with LibreOffice 7.4."""
    logs(client)
    with open(os.path.join(FIXTURES, 'rules_libreoffice.xlsx'), 'rb') as f:
        page = upload(client, f.read(), 'rules.xlsx')
    assert page.status_code == 200 and asks(page) == {'r:5': []}
    assert save(client, page, {'r:5': ['linux servers']}).status_code == 303
    assert saved() == {
        'Mail link clicked': ['all'],
        'Shell started by an office app': ['linux servers', 'workstations'],
        'Dump of a password store': ['domain controllers', ARABIC],
        'New service': ['linux servers'],
    }
    rules = {r['name']: r for r in common.my_rules('my-rules')}
    assert [r['score'] for r in rules.values()] == [1, 2, 3, 2]
    assert rules['Shell started by an office app']['looks_for'] == '=parent is office\nand child is a shell'


# ---------------------------------------------------------------- a file of Kashif, and what is saved already
def test_a_rule_set_file_keeps_its_names(client):
    logs(client)
    rule = {'system': '', 'techniques': ['T1078'], 'score': 1, 'note': ''}
    names = [['linux servers'], ['Berlin, old', 'WORKSTATIONS'], ['linux', 'servers'], ['all']]
    text = mr.dump({'rules': [{**rule, 'name': f'R{i}', 'applies_to': g} for i, g in enumerate(names)]})
    page = upload(client, text.encode(), 'set.yaml')
    assert asks(page) == {'g:linux': [], 'g:servers': []}
    done = save(client, page, {'g:linux': ['linux servers'], 'g:servers': ['linux servers']})
    assert done.status_code == 303
    assert list(saved().values()) == [['linux servers'], ['Berlin, old', 'WORKSTATIONS'], ['linux servers'], ['all']]


def test_rules_that_are_saved_with_a_cut_name_are_counted_and_shown(client):
    logs(client)
    rule = {'system': '', 'techniques': ['T1078'], 'score': 1, 'note': ''}
    cut = [
        {**rule, 'name': 'Cut', 'applies_to': ['linux', 'servers']},
        {**rule, 'name': 'Half', 'applies_to': ['workstations', 'servers']},
    ]
    fine = [
        {**rule, 'name': 'Fine', 'applies_to': ['Linux Servers']},
        {**rule, 'name': 'Everywhere', 'applies_to': ['all']},
    ]
    common.save_rules([*cut, *fine], 'x')
    before = common.rulestore().read('my-rules')
    page = client.get('/rules').text
    line = re.search(r'<p id="unknown-groups">.*?</p>', page)[0]
    assert 'tab=groups"><b>2</b></a>' in line and 'data-tab="groups"' not in page
    shown = client.get('/rules?set=my-rules&tab=groups').text
    assert (
        '<b>Cut</b>' in shown
        and '<b>Half</b>' in shown
        and '<b>Fine</b>' not in shown
        and '<b>Everywhere</b>' not in shown
    )
    assert (
        'not in any log sources: linux, servers</small>' in shown and 'not in any log sources: servers</small>' in shown
    )
    assert common.rulestore().read('my-rules') == before
    common.save_rules(fine, 'x')
    assert 'unknown-groups' not in client.get('/rules').text


def test_words_that_are_groups():
    groups = ['linux', 'linux servers', 'servers', 'mail servers']
    assert rg.words_as_groups('linux servers', groups) == ['linux servers']  # the longest name first
    assert rg.words_as_groups('Linux mail servers', groups) == ['linux', 'mail servers']
    assert rg.words_as_groups('linux kiosks', groups) == rg.words_as_groups('', groups) == []


# ---------------------------------------------------------------- a log-source file without machine groups
@pytest.mark.parametrize('systems', ['systems:', 'systems: []', ''])
def test_log_sources_without_machine_groups_get_a_sentence(client, systems):
    logs(client)
    text = common.store().read('logs')
    start, end = text.index('systems:'), text.index('data_sources:')
    bad = f'{text[:start]}{systems}\n{text[end:]}'.encode()
    for data in ({'name': 'bad'}, {'into': 'logs'}):
        r = client.post('/datasources/upload', data=data, files={'file': ('bad.yaml', bad)})
        assert r.status_code == 422 and 'Traceback' not in r.text and 'The file has no machine groups' in r.text
    assert common.store().list() == ['logs']
