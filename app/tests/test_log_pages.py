"""Log sources in the new pages: the short way to add them, and the review of the logs nobody checked."""

from urllib.parse import urlencode

import pytest

from kashif.engine.attack import attack
from kashif.services import datasources as dsf
from kashif.services import presets, suggest
from kashif.web import common
from tests.conftest import CORE
from tests.formparse import form_fields
from tests.shown import shown

SYSMON, SECURITY, POWERSHELL = 'WinEventLog:Sysmon', 'WinEventLog:Security', 'WinEventLog:PowerShell'
GROUPS = {
    'sys-0-name': 'workstations',
    'sys-0-platform': ['Windows'],
    'sys-1-name': 'servers',
    'sys-1-platform': 'Linux',
}


@pytest.fixture
def sync_runs(monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)


def names_of(cat, *products):
    ps = {p['product']: p['names'] for p in presets.presets(attack(CORE), cat)}
    return list(dict.fromkeys(n for p in products for n in ps[p]))


def add(client, name, ds, **more):
    data = {'name': name, **GROUPS, 'ds': ds, 'quality': '3', **more}
    return client.post('/datasources/new', data=data, follow_redirects=False)


def saved(data_dir, name):
    return (data_dir / 'datasources' / f'{name}.yaml').read_text()


def test_the_short_way_writes_what_the_long_way_writes_and_lights_the_map(client, data_dir, cat, sync_runs):
    kinds = names_of(cat, SYSMON, SECURITY)
    assert add(client, 'long', kinds, preset=[SYSMON, SECURITY]).headers['location'] == '/datasources/long?created=1'
    r = add(client, 'short', kinds, preset=[SYSMON, SECURITY], light='1')
    assert r.status_code == 303 and r.headers['location'] == '/'
    assert saved(data_dir, 'short').replace('short', 'long') == saved(data_dir, 'long')
    page = client.get('/').text
    assert '<b>short</b>' in page and 'data-k="well"' in page


def test_a_kind_that_is_unticked_inside_a_product_is_not_in_the_file(client, data_dir, cat):
    kinds = [n for n in names_of(cat, SYSMON) if n != 'Driver Load']
    assert add(client, 'less', kinds, preset=[SYSMON]).status_code == 303
    doc = dsf.load(saved(data_dir, 'less'))
    assert [d['data_source_name'] for d in doc['data_sources']] == kinds


def test_a_product_without_a_list_starts_with_nothing_ticked_and_keeps_its_name(client, data_dir, cat):
    page = client.get('/datasources/new').text
    assert 'data-own-product="CrowdStrike Falcon" aria-pressed="false"' in page
    assert 'name="own"' not in page and 'aria-pressed="false"' in page
    own = ['CrowdStrike Falcon|Process Creation', 'Zeek|Process Creation', 'Nobody|File Creation', 'x']
    r = add(client, 'edr', names_of(cat, SYSMON), preset=[SYSMON], own=own)
    assert r.status_code == 303, r.text[-500:]
    by = {d['data_source_name']: d['data_source'][0] for d in dsf.load(saved(data_dir, 'edr'))['data_sources']}
    assert by['Process Creation']['products'] == [SYSMON, 'CrowdStrike Falcon', 'Zeek']
    assert by['Process Creation']['applicable_to'] == ['all']  # nobody knows where they run: all machine groups
    assert by['Driver Load']['products'] == [SYSMON]
    r = add(client, 'edr', [], own=own)  # the name is taken: what was ticked is still there
    assert r.status_code == 422 and 'CrowdStrike Falcon|Process Creation' in r.text


def test_the_products_stand_once_with_a_plain_word_and_their_most_needed_logs(cat):
    ps = {p['product']: p for p in presets.presets(attack(CORE), cat)}
    assert set(ps) == set(presets.PLAIN) and len(ps[POWERSHELL]['names']) == 3
    listed = {n for _, items in suggest.curated_products() for n in items}
    assert listed >= presets.SAME and not presets.SAME & {n for _, items in presets.without_list() for n in items}
    needed = presets.techniques_per_kind(attack(CORE))
    for p in ps.values():
        assert min(needed[n] for n in p['top']) >= max([needed[n] for n in p['names'] if n not in p['top']] or [0])


def review(client, name, **more):
    page = client.get(f'/datasources/{name}').text
    fields = [(k, v) for k, v in form_fields(page, 'entries-form') if k not in more]
    body = urlencode([*fields, *more.items()])
    kind = {'Content-Type': 'application/x-www-form-urlencoded'}
    return client.post(f'/datasources/{name}/entries', content=body, headers=kind, follow_redirects=False)


def test_keep_for_all_five_is_what_confirming_each_log_by_hand_saves(client, data_dir, cat):
    kinds = names_of(cat, SYSMON)
    for name in ('one-press', 'by-hand'):
        add(client, name, kinds, preset=[SYSMON])
    assert f'Mark {len(kinds)} logs as reviewed?' in client.get('/datasources/one-press').text
    assert review(client, 'one-press', keep='all').status_code == 303
    # by hand, on the page of every log: clear the note, keep the scores
    page = client.get('/datasources/by-hand').text
    entries = dsf.load(saved(data_dir, 'by-hand'))['data_sources']
    data = {'base': page.split('name="base" value="')[1].split('"')[0]}
    for k, d in enumerate(entries):
        e = d['data_source'][0]
        data |= {
            f'e-{k}-ds': d['data_source_name'],
            f'e-{k}-src': f'{k}.0',
            f'e-{k}-enabled': 'yes',
            f'e-{k}-comment': '',
        }
        data |= {f'e-{k}-applicable_to': list(e['applicable_to']), f'e-{k}-products': '\n'.join(e['products'])}
        data |= {f'e-{k}-dq_{x}': str(v) for x, v in e['data_quality'].items()}
        data |= {
            f'e-{k}-date_registered': str(e['date_registered']),
            f'e-{k}-date_connected': str(e['date_connected'] or ''),
        }
    r = client.post('/datasources/by-hand/entries', data=data, follow_redirects=False)
    assert r.status_code == 303, r.text[-800:]
    assert saved(data_dir, 'one-press').replace('one-press', 'by-hand') == saved(data_dir, 'by-hand')
    page = client.get('/datasources/one-press').text
    assert shown(page, 'not_reviewed') == '0' and 'id="keep-all"' not in page


def test_one_row_is_kept_and_a_changed_row_is_saved_the_others_stay_open(client, data_dir, cat):
    add(client, 'rows', ['Process Creation', 'File Creation', 'Driver Load'])
    assert shown(client.get('/datasources/rows'), 'not_reviewed') == '3'
    by = lambda: {d['data_source_name']: d['data_source'][0] for d in dsf.load(saved(data_dir, 'rows'))['data_sources']}
    places = {d['data_source_name']: f'{i}.0' for i, d in enumerate(dsf.load(saved(data_dir, 'rows'))['data_sources'])}
    changed = {f'e-{places["File Creation"].split(".")[0]}-dq_retention': '5'}
    assert review(client, 'rows', keep=places['Driver Load'], **changed).status_code == 303
    now = by()
    assert now['Driver Load']['comment'] == '' and set(now['Driver Load']['data_quality'].values()) == {3}
    assert now['File Creation']['comment'] == '' and now['File Creation']['data_quality']['retention'] == 5
    assert 'not reviewed yet' in now['Process Creation']['comment']
    assert shown(client.get('/datasources/rows'), 'not_reviewed') == '1'
    assert review(client, 'rows', keep='').headers['location'].endswith('saved=same')
    assert client.post('/datasources/rows/review', data={'base': 'old', 'keep': 'all'}).status_code == 409


def test_a_change_after_the_map_was_made_says_so_on_the_page_of_the_set(client, cat, sync_runs):
    add(client, 'site', names_of(cat, SYSMON), preset=[SYSMON], light='1')
    assert 'id="old-numbers"' not in client.get('/datasources/site').text
    review(client, 'site', keep='all')
    page = client.get('/datasources/site').text
    assert 'id="old-numbers"' in page and '>Update' in page
