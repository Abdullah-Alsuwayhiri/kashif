"""One file that cannot be used must not stop a page: it is named with the reason, and can be downloaded and deleted. Invented data."""

import os

import pytest

from kashif.services import yamltext
from kashif.storage.store import Store
from kashif.web import common
from tests.test_rule_sets import logs, rule

BOMB = 'a: &a [x, x, x, x, x, x, x, x, x, x]\n' + ''.join(
    f'{c}: &{c} [{", ".join([f"*{chr(ord(c) - 1)}"] * 10)}]\n' for c in 'bcdefghi'
)
BAD = {
    'bomb': BOMB,
    'not yaml': 'name: [1, 2\n  : :',
    'no text': b'\xff\xfe\x00\x01\x80',
    'empty': '',
    'a list': '- 1\n- 2\n',
    'one word': 'hello',
    'deep': '[' * 200_000,
    'wrong parts': 'version: 1\nsystems: 5\ndata_sources: x\ntechniques: x\ngroups: 7\nrules: no\ngaps: 3\nthreat: 7\n',
    'wrong entries': 'systems: [1]\ndata_sources: [2]\ntechniques: [3]\ngroups: [4]\nrules: [5]\ngaps: [6]\nthreat: 7\n',
    'no such day': 'date: 2025-02-31\n',
    'a field twice': 'secret: one\nsecret: two\n',
}
PAGES = [
    '/',
    '/datasources',
    '/coverage',
    '/rules',
    '/rules/ways',
    '/rules/add',
    '/rules/upload',
    '/assess',
    '/assessments',
]
PAGES += ['/threats', '/techniques', '/reports', '/runs', '/trash', '/settings', '/datasources/new', '/rules/review']
FOLDERS = ['datasources', 'rules', 'threats', 'techniques', 'reports', 'assessments']
LISTS = {'assessments': '/assessments'}
HTML = {'accept': 'text/html'}


def put(folder, name, content):
    Store(common.S(), folder)
    path = os.path.join(common.S().data, folder, f'{name}.yaml')
    with open(path, 'wb') as f:
        f.write(content if isinstance(content, bytes) else content.encode())
    return path


@pytest.mark.parametrize('kind', BAD)
def test_a_file_that_cannot_be_read_stops_no_page(client, kind):
    logs(client)
    common.save_rules([rule('PS', 'T1059.001', 3)], 'x')
    name = lambda folder: 'a-20250101-000000' if folder == 'assessments' else f'broken-{folder}'
    for folder in FOLDERS:
        put(folder, name(folder), BAD[kind])
    for url in PAGES:
        r = client.get(url, headers=HTML)
        assert r.status_code == 200, (url, r.status_code, r.text[-600:])
    for folder in FOLDERS:
        why = Store(common.S(), folder).problem(name(folder))
        assert why, folder
        page = client.get(LISTS.get(folder, f'/{folder}')).text
        assert f'<b>{name(folder)}</b>' in page and 'cannot be read: ' in page, folder
        own = {'rules': f'/rules?set={name(folder)}', 'assessments': f'/assess/{name(folder)}/detection'}
        r = client.get(own.get(folder, f'/{folder}/{name(folder)}'), headers=HTML)
        assert (
            r.status_code == 422 and 'cannot be read' in r.text and '/file"' in r.text and '/delete"' in r.text
        ), folder
        assert 'secret' not in why  # the reason has no text of the file
        file = client.get(f'/items/{folder}/{name(folder)}/file')
        assert file.content == (BAD[kind] if isinstance(BAD[kind], bytes) else BAD[kind].encode())
        assert client.get(f'/items/{folder}/{name(folder)}/delete').status_code == 200
        assert client.post(f'/items/{folder}/{name(folder)}/delete', follow_redirects=False).status_code == 303, folder
        assert not Store(common.S(), folder).exists(name(folder))
    assert client.get('/trash').text.count('broken-') >= 5


@pytest.mark.parametrize('kind', ['bomb', 'not yaml', 'no text', 'one word', 'deep'])
def test_the_files_kashif_keeps_for_itself_stop_no_page_either(client, kind):
    logs(client)
    common.save_rules([rule('PS', 'T1059.001', 3)], 'x')
    data, content = common.S().data, BAD[kind] if isinstance(BAD[kind], bytes) else BAD[kind].encode()
    os.makedirs(os.path.join(data, 'trash'), exist_ok=True)
    os.makedirs(os.path.join(data, 'runs', '20250101-000000-coverage-x'), exist_ok=True)
    files = ['moves.yaml', 'renames.yaml', 'prefs.yaml', 'sample.yaml', 'trash/index.yaml']
    files += ['runs/20250101-000000-coverage-x/run.yaml']
    for f in files:
        with open(os.path.join(data, f), 'wb') as fh:
            fh.write(content)
    for url in PAGES:
        r = client.get(url, headers=HTML)
        assert r.status_code == 200, (url, r.status_code, r.text[-600:])
    assert '20250101-000000-coverage-x' in client.get('/runs').text
    client.post('/items/datasources/logs/delete')  # writes the index of the Trash and the moves
    kept = [f for f in os.listdir(data) + os.listdir(os.path.join(data, 'trash')) if '.damaged-' in f]
    assert len(kept) == 2  # a damaged file is never written over
    assert '>logs<' in client.get('/trash').text or 'logs' in client.get('/trash').text


def test_the_same_file_works_again_when_it_is_corrected(client):
    logs(client)
    path = os.path.join(common.S().data, 'datasources', 'logs.yaml')
    good = open(path).read()
    put('datasources', 'logs', BOMB)
    assert Store(common.S()).list() == []
    put('datasources', 'logs', good)
    assert Store(common.S()).list() == ['logs'] and client.get('/datasources/logs').status_code == 200


def test_a_reason_says_nothing_of_the_text(client):
    """A rules file holds the search of a rule, which must not be on an error page or in the log."""
    try:
        yamltext.load('looks_for: SECRET-SEARCH\nlooks_for: SECRET-OTHER\n')
    except yamltext.YAMLError as e:
        assert 'SECRET' not in yamltext.said(e) and 'twice' in yamltext.said(e)
    else:
        raise AssertionError('a field twice was read')


def test_a_good_file_with_something_else_in_it_stops_no_page(client):
    """Valid, but nothing of what the folder holds: it is empty or cannot be read, and never an error."""
    logs(client)
    common.save_rules([rule('PS', 'T1059.001', 3)], 'x')
    own = {'rules': '/rules?set={}', 'assessments': '/assess/{}'}
    for folder in FOLDERS:
        put(
            folder,
            'a-20250101-000000' if folder == 'assessments' else f'other-{folder}',
            'hello: world\nname: 5\ntitle: [1]\n',
        )
    for url in PAGES:
        assert client.get(url, headers=HTML).status_code == 200, url
    for folder in FOLDERS:
        name = 'a-20250101-000000' if folder == 'assessments' else f'other-{folder}'
        r = client.get(own.get(folder, f'/{folder}/{{}}').format(name), headers=HTML)
        assert r.status_code < 500, (folder, r.text[-600:])
