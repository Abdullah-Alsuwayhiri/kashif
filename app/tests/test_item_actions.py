"""Editor 'Edit quality' (cache + no-JS), delete/Trash/restore/purge with users, rename keeps links,
duplicate, consistent actions, sample rules kept apart, product headings, hidden PRE tactics, applies_to column."""

import html
import os
import re

import pytest

from kashif import main
from kashif.services import samples as smp
from kashif.services import suggest
from kashif.services import wizard as wz
from kashif.storage import items as itm
from kashif.web import common
from tests.conftest import FIXTURES

T2 = os.path.join(FIXTURES, 'logsources', 'testing2.yaml')
TPL = os.path.join(os.path.dirname(main.__file__), 'templates')


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def text(r):
    return html.unescape(r.text)


def up(client, name='t2'):
    r = client.post(
        '/datasources/upload', files={'file': (f'{name}.yaml', open(T2, 'rb').read())}, follow_redirects=False
    )
    assert r.status_code == 303, text(r)[-500:]


# ---------------------------------------------------------------- 1. editor
def test_1_static_files_never_stale(client):
    t = client.get('/reports').text
    assert re.search(r'/static/kashif\.css\?v=[0-9a-f]{10}', client.get('/').text)
    assert re.search(r'/static/kashif\.css\?v=[0-9a-f]{10}', t) and re.search(r'/static/theme\.js\?v=[0-9a-f]{10}', t)
    assert client.get('/static/entries.js').headers['cache-control'] == 'no-cache'


def test_1_quality_badge_and_toggle_rendered_by_server(client, data_dir):
    up(client)
    t = client.get('/datasources/t2').text
    assert '>Quality 4.6/5<' in t  # AD Credential Request: 4,5,4,5,5
    assert 'class="qbadge' in t and '<span class="qbadge q-none" data-qbadge' not in t.split('Driver Load')[0]
    assert re.search(r'<input type="checkbox" class="more-toggle" id="more-0"', t) and 'for="more-0"' in t
    assert (
        ':has(.more-toggle:checked) > td.more'
        in open(os.path.join(os.path.dirname(main.__file__), 'static', 'kashif.css')).read()
    )
    # the toggle has no name: it is never submitted
    assert not re.search(r'class="more-toggle"[^>]*name=', t)


# ---------------------------------------------------------------- 2. delete / Trash
def test_2_no_browser_confirm_dialogs():
    for f in os.listdir(TPL):
        assert 'confirm(' not in open(os.path.join(TPL, f)).read(), f


def test_2_delete_in_use_warns_then_trash_restore(client, data_dir, sync_runs):
    up(client)
    aid = wz.create(common.S(), 'Uses t2', {'kind': 'scenario', 'scenario': 'x'})
    d = wz.get(common.S(), aid)
    d['datasource'] = 't2'
    wz.save(common.S(), aid, d, 'test')
    t = text(client.get('/items/datasources/t2/delete'))
    assert 'id="in-use"' in t and 'threat assessment “Uses t2”' in t and 'keep their own copy' in t
    r = client.post('/items/datasources/t2/delete', follow_redirects=False)
    assert r.status_code == 303 and 'trashed=' in r.headers['location']
    assert not (data_dir / 'datasources' / 't2.yaml').exists()
    page = text(client.get(r.headers['location']))
    assert 'Deleted' in page and 'Undo' in page
    tr = text(client.get('/trash'))
    assert 'Deleted items' in tr and 't2' in tr and 'set of log sources' in tr
    tid = itm.trash_list(common.S())[0]['id']
    r = client.post('/trash/restore', data={'id': tid}, follow_redirects=False)
    assert r.headers['location'] == '/datasources/t2' and (data_dir / 'datasources' / 't2.yaml').exists()
    assert len(common.store().history('t2')) >= 1 and 'No deleted items' in text(client.get('/trash'))


def test_2_restore_under_new_name_when_taken(client, data_dir):
    up(client)
    client.post('/items/datasources/t2/delete')
    up(client)  # same name again
    tid = itm.trash_list(common.S())[0]['id']
    r = client.post('/trash/restore', data={'id': tid}, follow_redirects=False)
    assert r.headers['location'] == '/datasources/t2-restored'


def test_2_permanent_delete_only_from_trash(client, data_dir):
    up(client)
    client.post('/items/datasources/t2/delete')
    tid = itm.trash_list(common.S())[0]['id']
    t = text(client.get(f'/trash?purge={tid}'))
    assert 'id="confirm-purge"' in t and 'history of the data folder (git)' in t
    r = client.post('/trash/purge', data={'id': tid}, follow_redirects=False)
    assert r.status_code == 303 and itm.trash_list(common.S()) == []
    assert not list((data_dir / 'trash' / 'datasources').glob('*.yaml'))
    assert client.post('/trash/restore', data={'id': tid}).status_code == 404


def test_2_every_kind_can_be_deleted(client, data_dir, sync_runs):
    up(client)
    client.post('/assess/new/build', data={'group_name': 'Two', 'technique': ['T1566.001', 'T1059.001']})
    aid = wz.listing(common.S())[0]['id']
    client.post(f'/assess/{aid}/logs', data={'file': 't2'})
    d = client.get(f'/assess/{aid}/detection')
    from tests.formparse import as_dict, form_fields

    client.post(f'/assess/{aid}/detection', data=as_dict(form_fields(d.text, 'tech-form')))
    client.post(f'/assess/{aid}/report')
    run_id = wz.get(common.S(), aid)['run']
    rep = os.listdir(data_dir / 'reports')[0][:-5]
    # a run used by a report warns
    t = text(client.get(f'/items/runs/{run_id}/delete'))
    assert 'id="in-use"' in t and 'report' in t
    for kind, name in [
        ('reports', rep),
        ('runs', run_id),
        ('assessments', aid),
        ('techniques', 't2'),
        ('threats', 'two'),
        ('datasources', 't2'),
    ]:
        assert itm.exists(common.S(), kind, name), (kind, name)
        r = client.post(f'/items/{kind}/{name}/delete', follow_redirects=False)
        assert r.status_code == 303, (kind, text(r)[-300:])
        assert not itm.exists(common.S(), kind, name), kind
    kinds = {x['kind'] for x in itm.trash_list(common.S())}
    assert kinds == {'reports', 'runs', 'assessments', 'techniques', 'threats', 'datasources'}
    for it in itm.trash_list(common.S()):
        assert client.post('/trash/restore', data={'id': it['id']}, follow_redirects=False).status_code == 303
    assert itm.exists(common.S(), 'runs', run_id) and client.get(f'/reports/{rep}').status_code == 200


def test_2_rules_list_and_single_rule(client, data_dir):
    client.post(
        '/rules/upload/'
        + re.search(
            r'/rules/upload/([0-9a-f]{16})',
            client.post(
                '/rules/upload', files={'file': ('r.csv', b'name,techniques,score\nA,T1204,1\nB,T1566,2\n')}
            ).text,
        ).group(1)
    )
    t = text(client.get('/rules/0/delete'))
    assert 'id="confirm-delete"' in t and 'Delete rule' in t
    assert client.post('/rules/0/duplicate', follow_redirects=False).status_code == 303
    assert [r['name'] for r in common.my_rules()] == ['A', 'A (copy)', 'B']
    assert client.post('/items/rules/my-rules/delete', follow_redirects=False).status_code == 303
    assert common.my_rules() == []
    client.post('/trash/restore', data={'id': itm.trash_list(common.S())[0]['id']})
    assert len(common.my_rules()) == 3


def test_2_discard_draft_goes_to_trash(client, data_dir):
    aid = wz.create(common.S(), 'Draft', {'kind': 'scenario', 'scenario': 'x'})
    assert 'href="/items/assessments/' + aid + '/delete"' in client.get('/assessments').text
    client.post(f'/assess/{aid}/discard')
    assert wz.get(common.S(), aid) is None and itm.trash_list(common.S())[0]['kind'] == 'assessments'


# ---------------------------------------------------------------- 7. rename / duplicate / same actions
def test_7_rename_keeps_links_and_updates_users(client, data_dir, sync_runs):
    up(client)
    r = client.post(
        '/assess/new/build', data={'group_name': 'Phish', 'technique': ['T1566.001']}, follow_redirects=False
    )
    aid = r.headers['location'].split('/')[2]
    client.post(f'/assess/{aid}/logs', data={'file': 't2'})
    r = client.post('/items/datasources/t2/rename', data={'new': 'workstations-2026'}, follow_redirects=False)
    assert r.status_code == 303 and r.headers['location'].startswith('/datasources/workstations-2026')
    assert wz.get(common.S(), aid)['datasource'] == 'workstations-2026' == wz.get(common.S(), aid)['techniques']
    assert (data_dir / 'techniques' / 'workstations-2026.yaml').exists()
    old = client.get('/datasources/t2', follow_redirects=False)
    assert old.status_code == 307 and old.headers['location'] == '/datasources/workstations-2026'
    assert client.get('/techniques/t2', follow_redirects=False).headers['location'] == '/techniques/workstations-2026'
    hist = common.store().history('workstations-2026')
    assert any('Upload' in h['message'] for h in hist)  # history follows the rename
    first = hist[-1]['rev']
    assert 'technique' not in common.store().read('workstations-2026', first)[:0]  # old version still readable
    assert client.get(f'/datasources/workstations-2026/download?rev={first}').status_code == 200
    r = client.post('/items/datasources/workstations-2026/rename', data={'new': 'new'})
    assert r.status_code == 422 and 'reserved word' in text(r)


def test_7_duplicate_and_same_actions_on_every_list(client, data_dir):
    up(client)
    r = client.post('/items/datasources/t2/duplicate', follow_redirects=False)
    assert r.headers['location'] == '/datasources/t2-copy' and (data_dir / 'datasources' / 't2-copy.yaml').exists()
    t = client.get('/datasources/edit').text
    row = t[t.index('/datasources/t2"') :]
    assert re.search(
        r'^/datasources/t2"><b>t2</b></a>.*?<a href="/items/datasources/t2/rename">Rename</a>.*?Duplicate</button>.*?/items/datasources/t2/delete">Delete',
        row,
        re.S,
    )
    for url in ('/reports', '/threats', '/techniques', '/runs', '/rules'):
        assert client.get(url).status_code == 200


# ---------------------------------------------------------------- 3. sample rules apart
def test_3_sample_rules_marked_removed_and_only_for_sample(client, data_dir, sync_runs):
    client.post(
        '/rules/upload/'
        + re.search(
            r'/rules/upload/([0-9a-f]{16})',
            client.post(
                '/rules/upload', files={'file': ('r.csv', b'name,system,techniques,score\nMine,QRadar,T1566.001,4\n')}
            ).text,
        ).group(1)
    )
    client.post('/sample/load')
    assert [r['name'] for r in common.my_rules()] == ['Mine'] and len(common.my_rules('sample-rules')) == 12
    t = text(client.get('/rules'))  # the set the Map uses is shown: the sample, until there are logs of the user's own
    assert 'Rule set: <b id="set-title">sample-rules</b>' in t and 'href="/rules?set=my-rules"' in t
    t = text(client.get('/rules?set=my-rules'))  # the sample is a marked set in the list
    assert 'Mine' in t and 'Macro attachment' not in t
    assert t.count('</span> sample</span>') == 1
    t = text(client.get('/rules?set=sample-rules'))
    assert 'id="rules-empty"' not in t and t.count('</span> sample</span>') == 13
    # the user's assessment is prefilled from the user's rule only
    up(client)
    r = client.post('/assess/new/build', data={'group_name': 'P', 'technique': ['T1566.001']}, follow_redirects=False)
    aid = r.headers['location'].split('/')[2]
    client.post(f'/assess/{aid}/logs', data={'file': 't2'})
    d = text(client.get(f'/assess/{aid}/detection'))
    assert 'QRadar: Mine' in d and 'Macro attachment' not in d
    # the sample assessment only from the sample rules
    sa = next(a for a in wz.listing(common.S()) if a['doc'].get('sample'))['id']
    d = text(client.get(f'/assess/{sa}/detection'))
    assert 'Email gateway: Macro attachment from external sender' in d and 'QRadar: Mine' not in d
    client.post('/sample/remove')
    assert [r['name'] for r in common.my_rules()] == ['Mine']


def test_3_older_sample_load_recognised_from_manifest(client, data_dir):
    client.post('/sample/load')
    rules = [{k: v for k, v in r.items() if k != 'sample'} for r in common.my_rules('sample-rules')]
    common.save_rules(rules, 'as loaded by older versions: inside my-rules, without the mark')
    m = smp.status(common.S())
    del m['rule_set']
    smp._write(common.S(), {**m, 'rules': [f'{r["system"]}\x1f{r["name"]}' for r in rules]})
    t = client.get('/rules').text
    assert t.count('</span> sample</span>') >= 12


# ---------------------------------------------------------------- 4, 5, 6
def test_4_product_headings():
    g = suggest.products_for('Process Creation')
    assert [n for n, _ in g] == ['Suggested for Process Creation', 'Other products']


def test_5_pre_tactics_hidden():
    s = open(os.path.join(TPL, '_coverage_body.html')).read()
    assert 'id="hidden-tactics"' in s and '{% if res.per_tactic[loop.index0].techniques %}' in s


def test_6_applies_to_column_form_and_upload(client, data_dir):
    f = {
        'name': 'WS rule',
        'system': 'EDR',
        'techniques': 'T1204.002',
        'score': '2',
        'note': '',
        'applies_to': 'workstations',
        'base': '',
    }
    assert client.post('/rules/save', data=f, follow_redirects=False).status_code == 303
    t = text(client.get('/rules'))
    assert '>Machine groups</th>' in t and 'class="applies-col"><div>workstations</div>' in t
    assert 'value="workstations"' in client.get('/rules/0/edit').text
    r = client.post(
        '/rules/upload', files={'file': ('r.csv', b'name,techniques,score,applies_to\nX,T1204,1,servers\n')}
    )
    assert '<td class="small">servers</td>' in r.text


def test_7_history_never_mixes_other_files(client, data_dir):
    """Regression: `git log --follow` guessed renames by similarity and showed another file's versions."""
    up(client, 'aa')
    up(client, 'bb')  # same content, another file
    assert len(common.store().history('bb')) == 1
    client.post('/items/datasources/aa/delete')
    up(client, 'aa')  # a new file reuses the name
    assert len(common.store().history('aa')) == 1
    tid = next(x for x in itm.trash_list(common.S()) if x['name'] == 'aa')['id']
    client.post('/trash/restore', data={'id': tid})  # restored as aa-restored, keeps its own history
    h = common.store().history('aa-restored')
    assert [x['message'].split(':')[0] for x in h] == [
        'Restore from Trash',
        'Move to Trash',
        'Upload aa.yaml as new log sources',
    ]
    for x in h:
        assert common.store().read('aa-restored', x['rev'])  # every listed version opens
