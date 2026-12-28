"""My rules: add/edit/delete (versioned), upload CSV/Excel with preview and validation, prefill.
Oracle for the prefill: oracles/fill_detection.py (the manual step)."""

import html
import os
import re

from ruamel.yaml import YAML

from kashif.engine.attack import attack
from kashif.services import myrules as mr
from tests.conftest import CORE, SAMPLES
from tests.formparse import as_dict, form_fields

RULES_CSV = os.path.join(SAMPLES, 'sample-rules-email.csv')


def text(r):
    return html.unescape(r.text)


def upload(client, name, data):
    r = client.post('/rules/upload', files={'file': (name, data)})
    return r, text(r)


def confirm(client, page):
    token = re.search(r'action="/rules/upload/([0-9a-f]{16})\?set=my-rules"', page).group(1)
    return client.post(f'/rules/upload/{token}', follow_redirects=False)


def saved_rules(data_dir):
    return YAML(typ='safe').load((data_dir / 'rules' / 'my-rules.yaml').read_text())['rules']


def test_empty_state_and_cards(client):
    t = text(client.get('/rules'))
    assert 'No rules yet' in t and 'id="rules-add"' in t and 'id="rules-upload"' in t
    assert 'How good is your detection of this attack?' in t


def test_add_edit_delete_versioned(client, data_dir):
    f = as_dict(form_fields(client.get('/rules/add').text, 'rule-form'))
    f.update(
        name='Office spawns shell', system='EDR', techniques='t1204.002, T1059.001', score='2', note='parent Office'
    )
    r = client.post('/rules/save', data=f, follow_redirects=False)
    assert r.status_code == 303, text(r)[-800:]
    assert saved_rules(data_dir) == [
        {
            'name': 'Office spawns shell',
            'system': 'EDR',
            'techniques': ['T1204.002', 'T1059.001'],
            'score': 2,
            'note': 'parent Office',
            'applies_to': ['all'],
        }
    ]
    t = text(client.get('/rules'))
    assert 'Office spawns shell' in t and 'Malicious File' in t and '2 – Fair' in t
    # edit
    f = as_dict(form_fields(client.get('/rules/0/edit').text, 'rule-form'))
    assert f['techniques'] == 'T1204.002 T1059.001' and f['score'] == '2'
    f['score'] = '3'
    assert client.post('/rules/save', data=f, follow_redirects=False).status_code == 303
    assert saved_rules(data_dir)[0]['score'] == 3
    # stale page is refused
    r = client.post('/rules/save', data=f, follow_redirects=False)
    assert r.status_code == 422 and 'changed in another window' in text(r)
    # delete
    base = re.search(r'name="base" value="([0-9a-f]+)"', client.get('/rules/0/delete').text).group(1)  # confirm page
    assert client.post('/rules/0/delete', data={'base': base}, follow_redirects=False).status_code == 303
    assert saved_rules(data_dir) == []
    hist = text(client.get('/rules'))
    assert 'Add rule: EDR: Office spawns shell' in hist and 'Delete rule: EDR: Office spawns shell' in hist


def test_add_rejects_unknown_revoked_and_bad_score(client, data_dir):
    f = as_dict(form_fields(client.get('/rules/add').text, 'rule-form'))
    f.update(name='x', techniques='T9999 T1086 1566', score='7')
    r = client.post('/rules/save', data=f)
    t = text(r)
    assert r.status_code == 422
    assert 'T9999 does not exist in ATT&CK 18.1.' in t and 'T1086 was replaced by T1059.001 (PowerShell).' in t
    assert "'1566' is not a technique ID" in t
    assert "detection score must be a whole number from -1 to 5 (got '7')" in t
    assert not (data_dir / 'rules' / 'my-rules.yaml').exists()


def test_upload_sample_csv_preview_then_save(client, data_dir):
    data = open(RULES_CSV, 'rb').read()
    r, t = upload(client, 'sample-rules-email.csv', data)
    assert r.status_code == 200, t[-1500:]
    assert '12 row(s)' in t and t.count('✓ new') == 12
    assert not (data_dir / 'rules' / 'my-rules.yaml').exists()  # nothing saved before confirming
    assert confirm(client, r.text).status_code == 303
    rules = saved_rules(data_dir)
    assert len(rules) == 12 and rules[4] == {
        'name': 'Office application starts a script interpreter',
        'system': 'EDR',
        'techniques': ['T1204.002', 'T1059.001'],
        'score': 3,
        'note': 'Fictional sample rule',
        'applies_to': ['all'],
    }
    assert rules[5]['name'] == 'Encoded PowerShell command line' and rules[5]['applies_to'] == ['workstations']
    # same file again: replaces, adds nothing
    r, t = upload(client, 'sample-rules-email.csv', data)
    assert t.count('updates an existing rule') == 12
    confirm(client, r.text)
    assert len(saved_rules(data_dir)) == 12


def test_upload_rejects_rows_and_says_what_to_fix(client, data_dir):
    bad = b'name;system;techniques;score;note\nok rule;QRadar;T1566.001;2;\nbad id;QRadar;T1566.999 X1;1;\nno score;;T1204;;\n'
    r, t = upload(client, 'rules.csv', bad)
    assert r.status_code == 422 and 'Nothing was saved.' in t and '2 with problems' in t
    assert 'Row 3: T1566.999 does not exist in ATT&CK 18.1.' in t
    assert "Row 3: 'X1' is not a technique ID" in t
    assert "Row 4: detection score must be a whole number from -1 to 5 (got '')" in t
    assert 'id="rules-confirm"' not in r.text and not (data_dir / 'rules' / 'my-rules.yaml').exists()
    r, t = upload(client, 'rules.csv', b'rule,id\nx,T1566\n')
    assert 'The first row must be the column names' in t
    r, t = upload(client, 'rules.xls', b'\xd0\xcf')
    assert 'Old Excel files (.xls) are not supported' in t
    r, t = upload(client, 'dup.csv', b'name,system,techniques,score\nA,Q,T1566,1\na,q,T1204,2\n')
    assert '2 with problems' in t and '✓ new' not in t


def test_a_rule_that_is_in_the_file_twice_is_marked_on_every_row(client, data_dir):
    """Both rows are a problem, and each names the other by its row number in the file."""
    table = 'name,system,techniques,score\nA,SIEM,T1566,1\n\nB,EDR,T1204,2\na,siem,T1204,2\n,,,\nA,SIEM,T9999,1\nC,,T1566,1\n'
    r, t = upload(client, 'dup.csv', table.encode())
    assert r.status_code == 422 and '5 row(s)' in t and '3 with problems' in t and t.count('✓ new') == 2
    assert 'Row 2: the same rule as rows 5 and 7.' in t and 'Row 5: the same rule as rows 2 and 7.' in t
    # One message with both reasons
    assert (
        t.count('Nothing was saved.') == 1 and 'One row has a mistake. 3 rows name a rule that is in the file more' in t
    )
    assert 'Row 7: T9999' in t and 'Row 7: the same rule as rows 2 and 5.' in t and 'Row 4:' not in t


def test_the_correct_rows_can_be_saved_without_the_wrong_ones(client, data_dir):
    """Only when the user chooses it; the others come back as a workbook that says why."""
    table = 'name,system,techniques,score,note\nGood,SIEM,T1566,1,\nBad,EDR,T1566 X1,9,=1+1\nTwice,,T1204,2,\nTwice,,T1204,3,\nAlso good,EDR,T1204,2,\n'
    r, t = upload(client, 'mixed.csv', table.encode())
    assert r.status_code == 422 and 'Save the 2 correct rows and leave out 3' in t and 'id="rules-confirm"' not in t
    assert not (data_dir / 'rules' / 'my-rules.yaml').exists()  # nothing without the choice
    link = re.search(r'/rules/upload/left-out/[0-9a-f]{16}\.xlsx', t).group(0)
    done = confirm(client, r.text)
    assert done.status_code == 303 and [x['name'] for x in saved_rules(data_dir)] == ['Good', 'Also good']
    after = text(client.get(done.headers['location']))
    assert '2 added, 0 updated, 3 left out' in after and link in after
    book = client.get(link).content
    head, *left = mr.xlsx_table(book)
    assert head == [*mr.EXAMPLE_HEAD, 'why it was left out', 'row in your file']
    assert [(x[0], x[9]) for x in left] == [('Bad', '3'), ('Twice', '4'), ('Twice', '5')]
    assert (
        left[0][2:5] == ['T1566 X1', '9', '=1+1']
        and "'X1' is not a technique ID" in left[0][8]
        and "got '9'" in left[0][8]
    )
    assert left[1][8] == 'the same rule as row 5. Keep one row per rule.'
    # the workbook uploads as it is once it is corrected: the two columns more do no harm
    r, t = upload(client, 'rules-left-out.xlsx', book)
    assert 'Save the' not in t and '3 with problems' in t  # nothing correct in it yet
    assert client.get('/rules/upload/left-out/0123456789abcdef.xlsx').status_code == 410


def test_an_old_id_is_explained_and_the_new_one_offered(client, data_dir):
    """Replaced, retired, another domain and unknown are four things; an ID changes only when the user says so."""
    att = attack(CORE)
    assert att.replaced['T1086'] == 'T1059.001' and att.replaced['T1073'] == 'T1574.001'  # the second one in two steps
    assert set(att.replaced.values()) <= set(att.techniques) and not set(att.replaced) & set(att.retired)
    assert att.why_not('T1064') == 'T1064 (Scripting) is retired, no replacement.'
    assert att.why_not('T0800').endswith('is a technique of ATT&CK for ICS, not of Enterprise.')
    assert att.why_not('T9999') == 'T9999 does not exist in ATT&CK 18.1.'
    r, t = upload(client, 'old.csv', b'name,techniques,score\nA,T1086 T1059.001,1\nB,T1064,1\nC,T1073 T1566,1\n')
    assert 'Row 2: T1086 was replaced by T1059.001 (PowerShell).' in t and 'Row 3: T1064 (Scripting) is retired' in t
    assert '2 rows use IDs that ATT&CK replaced' in t and 'correct row' not in t
    r = client.post(re.search(r'/rules/upload/[0-9a-f]{16}/new-ids\?set=my-rules', r.text).group(0))
    t = text(r)
    assert (
        'T1059.001 instead of T1086, as you chose' in t
        and 'id="new-ids"' not in t
        and 'T1064 (Scripting) is retired' in t
    )
    assert not (data_dir / 'rules' / 'my-rules.yaml').exists()
    assert 'Save the 2 correct rows and leave out 1' in t and confirm(client, r.text).status_code == 303
    assert [x['techniques'] for x in saved_rules(data_dir)] == [['T1059.001'], ['T1574.001', 'T1566']]


def test_row_numbers_are_those_of_excel(client):
    """An .xlsx file does not store empty rows; the numbers in the messages are still the ones Excel shows."""
    import io

    import xlsxwriter

    buf = io.BytesIO()
    book = xlsxwriter.Workbook(buf, {'in_memory': True})
    sheet = book.add_worksheet()
    for i, line in ((0, ['name', 'techniques', 'score']), (1, ['A', 'T1566', '1']), (6, ['B', 'nothing', '1'])):
        sheet.write_row(i, 0, line)
    book.close()
    assert "Row 7: 'NOTHING' is not a technique ID" in upload(client, 'gaps.xlsx', buf.getvalue())[1]


def test_example_files_parse_back(client):
    csv_ = client.get('/rules/example.csv')
    xl = client.get('/rules/example.xlsx')
    assert csv_.status_code == xl.status_code == 200 and xl.content[:2] == b'PK'
    att = attack(CORE)
    for name, data in (('e.csv', csv_.content), ('e.xlsx', xl.content)):
        rows, errors = mr.parse_upload(name, data)
        assert not errors
        checked = mr.validate_rows(rows, att)
        assert [e for _, e in checked] == [[], []]
        assert [r for r, _ in checked] == [mr.check(r, att)[0] for r in mr.EXAMPLE_ROWS]
    r, t = upload(client, 'e.xlsx', xl.content)
    assert r.status_code == 200 and t.count('✓ new') == 2


def test_prefill_highest_score_and_labels():
    rules = [
        {'name': 'A', 'system': 'QRadar', 'techniques': ['T1566.001'], 'score': 1},
        {'name': 'B', 'system': '', 'techniques': ['T1566.001', 'T1204'], 'score': 3},
        {'name': 'C', 'system': 'EDR', 'techniques': ['T1204.002'], 'score': 2},
    ]
    p = mr.prefill(rules, ['T1566.001', 'T1204', 'T1204.001'])
    assert p == {
        'T1566.001': {'score': 3, 'rules': ['QRadar: A', 'B'], 'other': []},
        'T1204': {'score': 3, 'rules': ['B'], 'other': []},
    }


def test_sample_rules_prefill_equals_fill_detection(tmp_path):
    """Kashif's prefill from the sample rules gives exactly the scores and 'location' lists that
    scripts/fill_detection.py (the manual step) writes into a technique file."""
    import subprocess
    import sys

    rows, errors = mr.parse_upload('x.csv', open(RULES_CSV, 'rb').read())
    rules = [r for r, e in mr.validate_rows(rows, attack(CORE))]
    ids = sorted({t for r in rules for t in r['techniques']})
    src = tmp_path / 'in.yaml'
    src.write_text(
        'version: 1.2\nfile_type: technique-administration\nname: x\ndomain: enterprise-attack\nplatform: [all]\ntechniques:\n'
        + ''.join(f'- technique_id: {t}\n  technique_name: x\n  detection: []\n  visibility: []\n' for t in ids)
    )
    p = subprocess.run(
        [
            sys.executable,
            os.path.join(os.path.dirname(__file__), 'oracles', 'fill_detection.py'),
            str(src),
            str(tmp_path / 'out.yaml'),
            RULES_CSV,
        ],
        capture_output=True,
        text=True,
    )
    assert p.returncode == 0, p.stdout + p.stderr
    out = YAML(typ='safe').load((tmp_path / 'out.yaml').read_text())
    manual = {
        t['technique_id']: (t['detection'][0]['score_logbook'][0]['score'], t['detection'][0]['location'])
        for t in out['techniques']
        if t['detection']
    }
    pre = mr.prefill(rules, ids)
    assert {t: (v['score'], v['rules']) for t, v in pre.items() if v['rules']} == manual
    assert any(v['other'] for v in pre.values())  # a rule for some machines only is shown, not counted


def test_where_the_rule_runs_is_the_name_of_the_field_and_the_column(client):
    """ "system" is only a group of machines; files with the old column name still upload."""
    form, page, up = (text(client.get(u)) for u in ('/rules/add', '/rules', '/rules/upload'))
    assert '<label>Tool<input name="system"' in form and 'The tool: SIEM, EDR, …' in form
    assert client.get('/rules/example.csv').text.startswith('name,tool,techniques,score')
    assert '<code>tool</code>' in up and '<th>System</th>' not in page + up
    for i, head in enumerate(('system', 'where the rule runs', 'Where it runs', 'tool')):
        r, t = upload(client, 'r.csv', f'name,{head},techniques,score\nR{i},EDR,T1566.001,2\n'.encode())
        assert r.status_code == 200 and '<th>Tool</th>' in t
        assert confirm(client, r.text).status_code == 303
    page = text(client.get('/rules'))
    assert '<th>Tool <button' in page and page.count('<td>EDR</td>') == 4


def test_a_tool_has_one_spelling_in_a_rule_set(client, data_dir):
    """Names that differ only in upper and lower case are one name, in the spelling that came first."""
    systems = lambda: [r['system'] for r in saved_rules(data_dir)]
    options = lambda: re.findall(r'<option value="([^"]+)">', text(client.get('/rules/add')).split('id="systems"')[1])
    assert 'SIEM' in options()  # an empty set suggests the usual names
    form = {'techniques': 'T1566.001', 'score': '2', 'base': ''}
    client.post('/rules/save', data={**form, 'name': 'A', 'system': 'Elastic SIEM'})
    base = as_dict(form_fields(client.get('/rules/add').text, 'rule-form'))['base']
    client.post('/rules/save', data={**form, 'name': 'B', 'system': 'elastic  siem', 'base': base})
    assert systems() == ['Elastic SIEM'] * 2 and options()[: len({'Elastic SIEM'})] == ['Elastic SIEM']
    r, _ = upload(
        client, 'r.csv', b'name,system,techniques,score\nC,ELASTIC SIEM,T1204,1\nD,edr,T1204,1\nE,EDR,T1204,1\n'
    )
    confirm(client, r.text)
    assert systems() == ['Elastic SIEM'] * 3 + ['edr'] * 2
    rules = saved_rules(data_dir)
    assert mr.split_label('ELASTIC SIEM: New', rules) == ('New', 'Elastic SIEM')  # a new rule typed on the Ways page
    assert mr.split_label('EDR: New', rules) == ('New', 'edr') and mr.split_label('splunk: New') == ('New', 'Splunk')


def test_applies_to_is_tick_boxes_of_the_systems_in_the_log_source_files(client, data_dir):
    """ "all" and the systems of the log-source files; a name no file has stays, and is marked."""
    from kashif.web import common

    names = ['Windows servers', 'mail-gateway', 'WINDOWS SERVERS', 'all']
    for i, group in enumerate((names[:2], names[2:])):
        systems = ''.join(f'  - applicable_to: {g}\n    platform: [Windows]\n' for g in group)
        head = f'version: 1.1\nfile_type: data-source-administration\nname: f{i}\ndomain: enterprise-attack\n'
        common.store().create(f'logs-{i}', head + f'systems:\n{systems}data_sources: []\n', 'x')
    boxes = lambda url: re.findall(r'name="applies_to" value="([^"]+)"[^>]*?(checked)?>', text(client.get(url)))
    found = [(n.lower(), on) for n, on in boxes('/rules/add')]  # one box for the two spellings
    assert found == [('all', 'checked'), ('windows servers', ''), ('mail-gateway', '')]
    form = {'name': 'A', 'techniques': 'T1566.001', 'score': '2', 'base': ''}
    r = client.post('/rules/save', data={**form, 'applies_to': ['all', 'mail-gateway']}, follow_redirects=False)
    assert r.status_code == 422 and 'not both' in text(r) and saved_rules_or_none(data_dir) is None
    client.post('/rules/save', data={**form, 'applies_to': ['Windows servers', 'old-site']})
    assert saved_rules(data_dir)[0]['applies_to'] == ['Windows servers', 'old-site']  # a name with a space is one name
    page = text(client.get('/rules/0/edit'))
    assert 'old-site <span class="muted">(not in any log-source file)' in page
    base = re.search(r'name="base" value="([^"]*)"', page).group(1)
    client.post('/rules/save', data={**form, 'index': '0', 'base': base})  # nothing ticked = all
    assert saved_rules(data_dir)[0]['applies_to'] == ['all']


def saved_rules_or_none(data_dir):
    return saved_rules(data_dir) if (data_dir / 'rules' / 'my-rules.yaml').exists() else None
