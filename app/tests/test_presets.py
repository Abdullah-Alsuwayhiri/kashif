"""Product presets: a log source named by ATT&CK pre-ticks the data components ATT&CK says it gives."""

from ruamel.yaml import YAML

from kashif.engine.attack import attack
from kashif.services import datasources as dsf
from kashif.services import editing, presets, suggest
from tests.conftest import CORE

SYSMON = 'WinEventLog:Sysmon'


def test_presets_are_attack_log_sources_with_official_names(cat):
    ps = {p['product']: p for p in presets.presets(attack(CORE), cat)}
    assert 'Process Creation' in ps[SYSMON]['names'] and len(ps[SYSMON]['names']) >= 15
    assert {'WinEventLog:Security', 'AWS:CloudTrail', 'm365:unified', 'auditd:SYSCALL'} <= set(ps)
    for p in ps.values():
        assert all(cat.is_official(n) for n in p['names']) and ':' in p['product']  # nothing renamed or invented


def test_page_offers_presets_and_create_writes_the_product(client, data_dir, cat):
    page = client.get('/datasources/new').text
    assert 'id="presets"' in page and f'value="{SYSMON}"' in page
    names = next(p['names'] for p in presets.presets(attack(CORE), cat) if p['product'] == SYSMON)
    r = client.post(
        '/datasources/new',
        data={
            'name': 'from-product',
            'sys-0-name': 'workstations',
            'sys-0-platform': ['Windows'],
            'ds': [*names, 'Email [DeTT&CT data source]'],
            'preset': [SYSMON],
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text[-600:]
    doc = YAML(typ='safe').load((data_dir / 'datasources' / 'from-product.yaml').read_text())
    by = {d['data_source_name']: d['data_source'][0] for d in doc['data_sources']}
    assert by['Process Creation']['products'] == [SYSMON]
    assert by['Email [DeTT&CT data source]']['products'] == []  # ticked by hand: no product assumed
    assert all(v['data_quality'] == dict.fromkeys(v['data_quality'], 1) for v in by.values())  # the lowest that counts


def test_fill_all_log_sources_of_one_product(client, data_dir, cat):
    names = next(p['names'] for p in presets.presets(attack(CORE), cat) if p['product'] == SYSMON)
    client.post(
        '/datasources/new',
        data={
            'name': 'bulk',
            'sys-0-name': 'workstations',
            'sys-0-platform': ['Windows'],
            'ds': [*names, 'Email [DeTT&CT data source]'],
            'preset': [SYSMON],
        },
    )
    page = client.get('/datasources/bulk').text
    assert 'id="fill-product"' in page and f'{len(names)} not reviewed' in page
    base = page.split('name="base" value="')[1].split('"')[0]
    form = {
        'base': base,
        'product': SYSMON,
        'dq_device_completeness': '4',
        'dq_data_field_completeness': '5',
        'dq_timeliness': '5',
        'dq_consistency': '3',
        'dq_retention': '2',
        'analytics': 'yes',
        'only_unscored': 'yes',
    }
    r = client.post('/datasources/bulk/fill-product', data=form, follow_redirects=False)
    assert r.status_code == 303, r.text[-800:]
    doc = YAML(typ='safe').load((data_dir / 'datasources' / 'bulk.yaml').read_text())
    by = {d['data_source_name']: d['data_source'][0] for d in doc['data_sources']}
    want = {'device_completeness': 4, 'data_field_completeness': 5, 'timeliness': 5, 'consistency': 3, 'retention': 2}
    assert all(by[n]['data_quality'] == want and by[n]['available_for_data_analytics'] is True for n in names)
    assert by['Email [DeTT&CT data source]']['comment'].startswith('Starting quality 1')  # no product: untouched
    page = client.get('/datasources/bulk').text
    form['base'] = page.split('name="base" value="')[1].split('"')[0]
    r = client.post('/datasources/bulk/fill-product', data=form)
    assert r.status_code == 422 and 'not reviewed yet' in r.text and 'id="fill-product" open' in r.text
    assert client.post('/datasources/bulk/fill-product', data={**form, 'base': 'old'}).status_code == 409


def test_log_sources_fed_by_several_products_are_their_own_group():
    entries = [
        {'products': ['A'], 'enabled': False, 'dq': {}, 'analytics': False},
        {'products': ['A', 'B'], 'enabled': False, 'dq': {}, 'analytics': False},
        {'products': ['A'], 'enabled': True, 'dq': {'x': 2}, 'analytics': False},
        {'products': [], 'enabled': False, 'dq': {}, 'analytics': False},
    ]
    assert [(p['product'], p['entries'], p['unscored']) for p in editing.products_to_fill(entries)] == [
        ('A', 2, 1),
        (editing.SHARED, 1, 1),
    ]
    assert editing.fill_product(entries, 'A', {'x': 3}, True, True) == 1
    assert entries[0]['dq'] == {'x': 3} and entries[1]['dq'] == {} and entries[2]['dq'] == {'x': 2}
    assert editing.fill_product(entries, editing.SHARED, {'x': 4}, True, True) == 1 and entries[1]['dq'] == {'x': 4}
    assert entries[3]['dq'] == {}  # no product named: never filled in bulk


def test_presets_know_the_platforms_attack_uses_them_on(cat):
    """A Windows-only environment is not offered CloudTrail, ESXi or macOS logs."""
    ps = {p['product']: p['platforms'] for p in presets.presets(attack(CORE), cat)}
    assert ps['WinEventLog:Security'] == ['Windows'] and ps['auditd:CONFIG_CHANGE'] == ['Linux']
    assert 'Windows' in ps[SYSMON] and 'Windows' in ps['NSM:Flow']
    for other in ('AWS:CloudTrail', 'esxi:hostd', 'macos:unifiedlog', 'saas:okta', 'networkdevice:config'):
        assert ps[other] and 'Windows' not in ps[other], other
    assert all(set(v) <= set(cat.platforms) for v in ps.values())


def test_suggested_systems_use_official_platform_names(cat):
    assert all(set(platforms) <= set(cat.platforms) for _, platforms in suggest.SYSTEMS)


def test_a_long_list_of_changes_is_folded(client, cat):
    names = next(p['names'] for p in presets.presets(attack(CORE), cat) if p['product'] == SYSMON)
    form = {'name': 'fold', 'sys-0-name': 'ws', 'sys-0-platform': ['Windows'], 'ds': names, 'preset': [SYSMON]}
    client.post('/datasources/new', data=form)
    base = client.get('/datasources/fold').text.split('name="base" value="')[1].split('"')[0]
    scores = {f'dq_{d}': '3' for d in dsf.DQ_DIMENSIONS}
    r = client.post('/datasources/fold/fill-product', data={'base': base, 'product': SYSMON, **scores})
    assert r.status_code == 200 and 'values changed</summary>' in r.text


def test_bulk_boxes_start_on_what_the_log_sources_have_now():
    """The boxes show the present scores; where the log sources differ, a box left alone changes nothing."""
    entry = lambda a, b, on: {
        'products': ['A'],
        'enabled': True,
        'dq': {'x': a, 'y': b},
        'analytics': on,
        'comment': '',
    }
    entries = [entry(3, 1, True), entry(3, 4, False)]
    [p] = editing.products_to_fill(entries)
    assert p['dq'] == {'x': 3, 'y': None} and p['analytics'] is None and p['unscored'] == p['empty'] == 0
    assert editing.fill_product(entries, 'A', {'x': 5}, None, False) == 2
    assert [e['dq'] for e in entries] == [{'x': 5, 'y': 1}, {'x': 5, 'y': 4}]
    assert [e['analytics'] for e in entries] == [True, False]


def test_bulk_form_is_folded_and_shows_the_present_scores(client, cat):
    names = next(p['names'] for p in presets.presets(attack(CORE), cat) if p['product'] == SYSMON)
    form = {'name': 'now', 'sys-0-name': 'ws', 'sys-0-platform': ['Windows'], 'ds': names, 'preset': [SYSMON]}
    client.post('/datasources/new', data={**form, 'quality': '4'})
    page = client.get('/datasources/now').text
    part = page.split('id="fill-product"')[1].split('</details>')[0]
    assert part.startswith(' >') and 'Change the quality of one product’s log sources at once</summary>' in part
    assert (
        part.count('selected>4 – Very good') == len(dsf.DQ_DIMENSIONS) and 'not scored' not in page.split('<script')[0]
    )
    assert (
        'id="fill-product" open' in client.get('/datasources/now', params={'product': SYSMON}).text
    )  # without a script
