"""Round-trip safety: load + save with no edits gives the same data and identical DeTT&CT output.

Golden file: email-coverage-example (made with the "create log sources" form), with the outputs of the
official DeTT&CT CLI captured once in fixtures/golden/.
"""

import os
import subprocess

import pytest

from kashif.services import datasources as dsf
from kashif.services import editing
from tests.conftest import FIXTURES, SAMPLES
from tests.dettect_outputs import outputs
from tests.formparse import as_dict, form_fields

GOLD = os.path.join(FIXTURES, 'golden')
GOLD_FILE = os.path.join(GOLD, 'email-coverage-example.yaml')


def _install(data_dir, client, name, text):
    """Put a file into a fresh data folder as version 1 (as if created earlier)."""
    client.get('/datasources')  # initialises the data git
    d = data_dir / 'datasources'
    d.mkdir(exist_ok=True)
    (d / f'{name}.yaml').write_text(text)
    g = ['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-C', str(data_dir)]
    subprocess.run(g + ['add', '.'], check=True)
    subprocess.run(g + ['commit', '-q', '-m', f'install {name}'], check=True)


def test_golden_dettect_output_is_stable():
    """The official CLI still gives exactly the captured output for the golden file."""
    o = outputs(GOLD_FILE)
    assert o['health'] == ''
    assert o['layer'] == open(os.path.join(GOLD, 'email-coverage-example.layer.json')).read()
    assert o['techniques'] == open(os.path.join(GOLD, 'email-coverage-example.techniques.yaml')).read()


def test_ui_save_without_edits_changes_nothing(client, data_dir):
    original = open(GOLD_FILE).read()
    _install(data_dir, client, 'email-coverage-example', original)
    page = client.get('/datasources/email-coverage-example').text
    for form_id, url in (('systems-form', 'systems'), ('entries-form', 'entries')):
        r = client.post(
            f'/datasources/email-coverage-example/{url}',
            data=as_dict(form_fields(page, form_id)),
            follow_redirects=False,
        )
        assert r.status_code == 303 and r.headers['location'].endswith('saved=same'), r.text[-3000:]
    assert (data_dir / 'datasources' / 'email-coverage-example.yaml').read_text() == original
    assert len(client.get('/datasources/email-coverage-example').text.split('download?rev=')) == 2  # 1 version


def test_golden_rewrite_is_byte_identical_and_same_dettect_output(tmp_path):
    """Any save goes through load_rt -> dump_rt; for the golden file this must not change a byte."""
    original = open(GOLD_FILE).read()
    rewritten = editing.dump_rt(editing.load_rt(original))
    assert rewritten == original


@pytest.mark.parametrize(
    'path',
    [
        os.path.join(FIXTURES, 'editor_saved.yaml'),  # written by the official Editor
        os.path.join(FIXTURES, 'editor_filled.yaml'),  # Editor, with values filled in its UI
        os.path.join(SAMPLES, 'sample-datasources-email.yaml'),  # Nov 2026 sample, real quality scores
    ],
)
def test_rewrite_keeps_data_and_dettect_output(tmp_path, path):
    original = open(path).read()
    rewritten = editing.dump_rt(editing.load_rt(original))
    assert dsf.diff(dsf.load(original), dsf.load(rewritten)) == []
    assert dsf.normalise(dsf.load(original)) == dsf.normalise(dsf.load(rewritten))
    assert '&id' not in rewritten
    p = tmp_path / 'rewritten.yaml'
    p.write_text(rewritten)
    a, b = outputs(path), outputs(str(p))
    assert a['layer'] == b['layer']
    assert a['techniques'] == b['techniques']
    assert a['health'] == b['health'] == ''


def test_one_ui_edit_changes_only_that_value(client, data_dir):
    original = open(os.path.join(SAMPLES, 'sample-datasources-email.yaml')).read()
    _install(data_dir, client, 'sample', original)
    page = client.get('/datasources/sample').text
    f = form_fields(page, 'entries-form')
    f = [(k, '5' if k == 'e-0-dq_retention' else v) for k, v in f]
    r = client.post('/datasources/sample/entries', data=as_dict(f), follow_redirects=False)
    assert r.status_code == 303, r.text[-3000:]
    new = (data_dir / 'datasources' / 'sample.yaml').read_text()
    changes = dsf.diff(dsf.load(original), dsf.load(new))
    assert changes == [{'kind': 'changed', 'what': 'Email [DeTT&CT data source]: retention', 'old': 3, 'new': 5}]
