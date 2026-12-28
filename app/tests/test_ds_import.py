"""Fill a data-source file in the DeTT&CT Editor and import it back (round trip).

Accept when: round trip loses nothing; errors in plain words.
The real browser round trip with the official Editor is in e2e/; here the Editor's saved file
(captured from that run, tests/fixtures/editor_saved.yaml) and hand-made bad files are imported.
"""

import html
import os
import re
import subprocess

import pytest

from kashif.engine import dettect
from kashif.services import datasources as dsf
from tests.conftest import FIXTURES

SEL = ['Email [DeTT&CT data source]', 'Process Creation', 'File Creation']


def create(client, name='email-cov', selected=SEL):
    r = client.post(
        '/datasources/new',
        data={'name': name, 'sys-0-name': 'workstations', 'sys-0-platform': ['Windows'], 'ds': selected},
        follow_redirects=False,
    )
    assert r.status_code == 303, html.unescape(r.text)


def upload(client, name, text, filename='upload.yaml'):
    r = client.post(f'/datasources/{name}/import', files={'file': (filename, text.encode(), 'application/x-yaml')})
    r.page = html.unescape(r.text)
    return r


def confirm(client, name, r, **form):
    token = re.search(rf'/datasources/{name}/import/([0-9a-f]{{16}})', r.text).group(1)
    return client.post(f'/datasources/{name}/import/{token}', data=form, follow_redirects=False)


def filled(text):
    """Simulate a user filling the file: products, dates, analytics and data quality."""
    doc = dsf.load(text)
    for i, ds in enumerate(doc['data_sources']):
        d = ds['data_source'][0]
        d['products'] = [f'Product {i}']
        d['available_for_data_analytics'] = True
        d['comment'] = 'filled in test'
        d['data_quality'] = {k: (i + j) % 6 for j, k in enumerate(dsf.DQ_DIMENSIONS)}
    return dsf.dump(doc)


def git_log(data_dir):
    return subprocess.run(['git', '-C', str(data_dir), 'log', '--format=%s'], capture_output=True, text=True).stdout


# ---- round trip -----------------------------------------------------------------------
def test_fill_page_has_the_three_steps(client):
    create(client)
    r = client.get('/datasources/email-cov/fill')
    assert r.status_code == 200
    assert '/datasources/email-cov/download' in r.text and 'name="file"' in r.text
    assert 'name="file"' in r.text


def test_download_is_the_stored_file(client, data_dir):
    create(client)
    r = client.get('/datasources/email-cov/download')
    assert r.content == (data_dir / 'datasources' / 'email-cov.yaml').read_bytes()
    assert r.headers['content-disposition'] == 'attachment; filename="email-cov.yaml"'


def test_import_saves_exact_bytes_and_new_version(client, data_dir):
    create(client)
    original = (data_dir / 'datasources' / 'email-cov.yaml').read_text()
    new = '# edited in the DeTT&CT Editor\n' + filled(original)
    r = upload(client, 'email-cov', new)
    assert r.status_code == 200 and 'checks passed' in r.page
    assert 'Email [DeTT&CT data source]: device_completeness' in r.page
    r2 = confirm(client, 'email-cov', r)
    assert r2.status_code == 303
    saved = (data_dir / 'datasources' / 'email-cov.yaml').read_text()
    assert saved == new  # byte for byte, comment included
    assert dsf.diff(dsf.load(new), dsf.load(saved)) == []
    hist = client.get('/datasources/email-cov').text
    assert 'Import email-cov' in hist and 'Create email-cov' in hist
    # the first version is still downloadable
    revs = re.findall(r'download\?rev=([0-9a-f]+)', hist)
    assert len(revs) == 2
    assert client.get(f'/datasources/email-cov/download?rev={revs[-1]}').text == original
    assert 'Import email-cov from DeTT&CT Editor' in git_log(data_dir)


def test_nothing_saved_before_confirmation(client, data_dir):
    create(client)
    p = data_dir / 'datasources' / 'email-cov.yaml'
    before = p.read_bytes()
    upload(client, 'email-cov', filled(before.decode()))
    assert p.read_bytes() == before


def test_real_editor_output_round_trip_loses_nothing(client, data_dir):
    """Fixture = file made by the create form, loaded in the official Editor 2.2.0 and saved unchanged (e2e run)."""
    src = open(os.path.join(FIXTURES, 'ds_created.yaml')).read()
    saved = open(os.path.join(FIXTURES, 'editor_saved.yaml')).read()
    assert src != saved  # the Editor rewrites the layout ...
    assert dsf.diff(dsf.load(src), dsf.load(saved)) == []  # ... but the content is identical
    name = dsf.load(src)['name']
    (data_dir / 'datasources').mkdir(exist_ok=True)
    create(client, name, [d['data_source_name'] for d in dsf.load(src)['data_sources']])
    (data_dir / 'datasources' / f'{name}.yaml').write_text(src)
    r = upload(client, name, saved)
    assert r.status_code == 200, r.page
    assert 'No change in content' in r.page
    assert confirm(client, name, r).status_code == 303


def test_editor_filled_output_imports(client, data_dir):
    """Fixture = same file after filling values in the Editor UI (e2e run): imports and shows changes."""
    p = os.path.join(FIXTURES, 'editor_filled.yaml')
    if not os.path.exists(p):
        pytest.skip('no filled fixture captured')
    src = open(os.path.join(FIXTURES, 'ds_created.yaml')).read()
    name = dsf.load(src)['name']
    create(client, name, [d['data_source_name'] for d in dsf.load(src)['data_sources']])
    (data_dir / 'datasources' / f'{name}.yaml').write_text(src)
    r = upload(client, name, open(p).read())
    assert r.status_code == 200, r.page
    assert 'changed' in r.page


def test_identical_import_makes_no_new_version(client, data_dir):
    create(client)
    text = (data_dir / 'datasources' / 'email-cov.yaml').read_text()
    r = confirm(client, 'email-cov', upload(client, 'email-cov', text))
    assert r.headers['location'].endswith('saved=same&imported=1')
    assert git_log(data_dir).count('email-cov') == 1


def test_removal_needs_confirmation(client, data_dir):
    create(client)
    doc = dsf.load((data_dir / 'datasources' / 'email-cov.yaml').read_text())
    doc['data_sources'] = doc['data_sources'][:1]
    r = upload(client, 'email-cov', dsf.dump(doc))
    assert r.status_code == 200 and 'Yes, remove 2 data source(s)' in r.page
    assert confirm(client, 'email-cov', r).status_code == 422  # not ticked
    r = upload(client, 'email-cov', dsf.dump(doc))
    assert confirm(client, 'email-cov', r, confirm_removed='yes').status_code == 303
    assert len(dsf.load((data_dir / 'datasources' / 'email-cov.yaml').read_text())['data_sources']) == 1


def test_added_official_data_source_is_allowed(client, data_dir):
    create(client)
    doc = dsf.load((data_dir / 'datasources' / 'email-cov.yaml').read_text())
    extra = dict(doc['data_sources'][0])
    extra['data_source_name'] = 'Command Execution'
    doc['data_sources'].append(extra)
    r = upload(client, 'email-cov', dsf.dump(doc))
    assert r.status_code == 200 and 'added' in r.page and 'Command Execution' in r.page


def test_name_inside_file_differs_warns(client):
    create(client)
    doc = dsf.load(client.get('/datasources/email-cov/download').text)
    doc['name'] = 'renamed-in-editor'
    r = upload(client, 'email-cov', dsf.dump(doc))
    assert r.status_code == 200 and "The name inside the file is 'renamed-in-editor'" in r.page


def test_zero_quality_warning(client):
    create(client)
    zero = dsf.load(client.get('/datasources/email-cov/download').text)
    zero['data_sources'][0]['data_source'][0]['data_quality'] = dict.fromkeys(dsf.DQ_DIMENSIONS, 0)
    r = upload(client, 'email-cov', dsf.dump(zero))
    assert 'all data-quality scores are 0, so DeTT&CT treats this entry as NOT available' in r.page


# ---- errors in plain words; nothing is saved ------------------------------------------
BAD = [
    ('', 'The file is empty.'),
    ('version: 1.1\nfile_type: data-source-administration\ndata_sources: [\n', 'The file is not valid YAML (line'),
    ('just some text', 'does not look like a DeTT&CT file'),
    (
        'version: 1.2\nfile_type: technique-administration\ntechniques: []\n',
        "This is not a data-source file (file_type is 'technique-administration')",
    ),
    (
        'version: 1.0\nfile_type: data-source-administration\ndata_sources: []\n',
        'File format version is 1.0; Kashif needs 1.1',
    ),
]


@pytest.mark.parametrize('text,message', BAD)
def test_bad_files_plain_errors(client, data_dir, text, message):
    create(client)
    before = (data_dir / 'datasources' / 'email-cov.yaml').read_bytes()
    r = upload(client, 'email-cov', text)
    assert r.status_code == 422 and 'Not saved' in r.page
    assert message in r.page, r.page
    assert (data_dir / 'datasources' / 'email-cov.yaml').read_bytes() == before


def _mutate(client, fn):
    doc = dsf.load(client.get('/datasources/email-cov/download').text)
    fn(doc)
    return dsf.dump(doc)


def test_unofficial_name_with_suggestion(client):
    create(client)
    text = _mutate(client, lambda d: d['data_sources'][1].__setitem__('data_source_name', 'Process Creations'))
    r = upload(client, 'email-cov', text)
    assert r.status_code == 422
    assert (
        "'Process Creations' is not an official data-source name (DeTT&CT 2.2.0 / ATT&CK 18.1). "
        "Did you mean 'Process Creation'?" in r.page
    )


def test_duplicate_name(client):
    create(client)
    text = _mutate(client, lambda d: d['data_sources'].append(d['data_sources'][0]))
    r = upload(client, 'email-cov', text)
    assert r.status_code == 422 and 'appears twice' in r.page


def test_dettect_health_errors_are_plain_words(client):
    create(client)
    first = {}

    def bad(d):
        det = d['data_sources'][0]['data_source'][0]
        first['name'] = d['data_sources'][0]['data_source_name']
        det['data_quality']['timeliness'] = 7
        det['available_for_data_analytics'] = 'yes'
        det['date_connected'] = '31/12/2025'
        del det['comment']
        d['data_sources'][1]['data_source'][0]['applicable_to'] = ['unknown-systems']

    r = upload(client, 'email-cov', _mutate(client, bad))
    assert r.status_code == 422, r.page
    p = r.page
    assert f"Data source '{first['name']}': data quality 'timeliness' is 7; it must be a whole number from 0 to 5" in p
    assert "'available for data analytics' must be true or false" in p
    assert "the date in 'date_connected' is '31/12/2025'; write it as YYYY-MM-DD" in p
    assert "a required field is missing: 'comment'" in p
    assert "the machine group 'unknown-systems' is used by a data source but is not in the list of machine groups" in p


def test_plain_word_translation_unit():
    assert (
        dettect.plain("[!] Data source: 'X' is MISSING a key-value pair: products")
        == "Data source 'X': a required field is missing: 'products'"
    )
    # unknown messages are passed through without the [!] marker
    assert dettect.plain('[!] Something new') == 'Something new'


def test_expired_upload_token(client):
    create(client)
    r = client.post('/datasources/email-cov/import/0123456789abcdef', data={})
    assert r.status_code == 410 and 'expired' in r.text


def test_unknown_file_404(client):
    assert client.get('/datasources/nope').status_code == 404
    assert client.get('/datasources/..%2Fcore%2Fmanifest/download').status_code == 404
