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
    token = re.search(r'action="/rules/upload/([0-9a-f]{16})"', page).group(1)
    return client.post(f'/rules/upload/{token}', follow_redirects=False)


def saved_rules(data_dir):
    return YAML(typ='safe').load((data_dir / 'rules' / 'my-rules.yaml').read_text())['rules']


def test_empty_state_and_cards(client):
    t = text(client.get('/rules'))
    assert 'No rules yet' in t and 'id="rules-add"' in t and 'id="rules-upload"' in t
    assert 'How do I choose a detection score?' in t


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
    assert (
        'T9999 is not an active technique in ATT&amp;CK 16.1' in r.text
        or 'T9999 is not an active technique in ATT&CK 16.1' in t
    )
    assert 'T1086 is not an active technique' in t  # revoked in ATT&CK (now T1059.001)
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
    assert 'Row 3: T1566.999 is not an active technique in ATT&CK 16.1' in t
    assert "Row 3: 'X1' is not a technique ID" in t
    assert "Row 4: detection score must be a whole number from -1 to 5 (got '')" in t
    assert 'action="/rules/upload/' not in r.text
    r, t = upload(client, 'rules.csv', b'rule,id\nx,T1566\n')
    assert 'The first row must be the column names' in t
    r, t = upload(client, 'rules.xls', b'\xd0\xcf')
    assert 'Old Excel files (.xls) are not supported' in t
    r, t = upload(client, 'dup.csv', b'name,system,techniques,score\nA,Q,T1566,1\na,q,T1204,2\n')
    assert 'more than once in the file: q: a' in t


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
