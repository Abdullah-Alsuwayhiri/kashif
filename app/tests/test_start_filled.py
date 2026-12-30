"""New log sources start filled: switched on, on the systems of their product, with a quality marked as not reviewed."""

import re
from urllib.parse import urlencode

import pytest
from ruamel.yaml import YAML

from kashif.config import load_settings
from kashif.engine import dettect
from kashif.engine.attack import attack
from kashif.engine.core import quality_table
from kashif.services import datasources as dsf
from kashif.services import presets
from tests.conftest import CORE
from tests.formparse import form_fields

SYSTEMS = [
    {'name': 'laptops', 'platforms': ['Windows']},
    {'name': 'servers', 'platforms': ['Linux']},
    {'name': 'routers', 'platforms': ['Network Devices']},
    {'name': 'mail-cloud', 'platforms': ['Office Suite', 'SaaS']},
    {'name': 'mixed', 'platforms': ['Windows', 'SaaS']},
]
PRODUCTS = ['WinEventLog:Sysmon', 'auditd:SYSCALL', 'NSM:Flow']
BY_HAND = 'Email [DeTT&CT data source]'


def form(cat, name='start', **kw):
    names = {n for p in presets.presets(attack(CORE), cat) if p['product'] in PRODUCTS for n in p['names']}
    names &= dsf.allowed_names(SYSTEMS, cat)  # the page does not offer the others
    out = {'name': name, 'ds': [*sorted(names), BY_HAND], 'preset': PRODUCTS, **kw}
    for i, s in enumerate(SYSTEMS):
        out[f'sys-{i}-name'], out[f'sys-{i}-platform'] = s['name'], s['platforms']
    return out


def entries(data_dir, name='start'):
    doc = YAML(typ='safe').load((data_dir / 'datasources' / f'{name}.yaml').read_text())
    return {d['data_source_name']: d['data_source'][0] for d in doc['data_sources']}


def test_products_start_on_their_own_systems():
    on = lambda p, systems=SYSTEMS: presets.systems_for(attack(CORE), p, systems)
    assert on('WinEventLog:Sysmon') == on('WinEventLog:Security') == ['laptops', 'mixed']  # never the Linux servers
    assert on('auditd:SYSCALL') == ['servers']
    assert on('networkdevice:syslog') == ['routers']
    # a network sensor: every system that is not only in the cloud
    assert on('NSM:Flow') == on('NSM:Connections') == ['laptops', 'servers', 'routers', 'mixed']
    cloud = [{'name': p, 'platforms': [p]} for p in sorted(presets.CLOUD)]
    assert on('NSM:Flow', cloud) == []
    anything = [{'name': 'x', 'platforms': []}, {'name': 'y', 'platforms': ['all']}]
    assert on('NSM:Flow', anything) == on('auditd:SYSCALL', anything) == ['x', 'y']
    assert on('no:such', SYSTEMS) == []


@pytest.mark.parametrize('quality', ['1', '2', '3', '4', '5'])
def test_a_new_file_starts_filled(client, data_dir, cat, quality):
    r = client.post('/datasources/new', data=form(cat, quality=quality), follow_redirects=False)
    assert r.status_code == 303, r.text[-600:]
    by = entries(data_dir)
    for e in by.values():
        assert set(e['data_quality'].values()) == {int(quality)}
        assert e['comment'] == f'Starting quality {quality}, not reviewed yet.'
    assert by[BY_HAND]['applicable_to'] == ['all'] and by[BY_HAND]['products'] == []
    both = by['Process Creation']  # Sysmon and auditd both give it
    assert both['products'] == ['auditd:SYSCALL', 'WinEventLog:Sysmon']
    assert both['applicable_to'] == ['laptops', 'servers', 'mixed']
    flow = by['Network Traffic Flow']
    assert 'mail-cloud' not in flow['applicable_to'] and 'routers' in flow['applicable_to']
    text = (data_dir / 'datasources' / 'start.yaml').read_text()
    assert dettect.health_of_text(load_settings(), text, 'datasources').ok


def test_the_page_preselects_the_lowest_quality_and_refuses_others(client, data_dir, cat):
    page = client.get('/datasources/new').text
    radios = re.findall(r'name="quality" value="(\d)" (checked)?', page)
    assert radios == [('1', 'checked'), ('2', ''), ('3', ''), ('4', ''), ('5', '')]
    names = quality_table(CORE)['device_completeness']['scores']
    assert all(f'> {s["value"]} – {s["name"]}</label>' in page for s in names if s['value'])  # DeTT&CT's own names
    for bad in ('0', '6', 'x', '-1'):
        r = client.post('/datasources/new', data=form(cat, quality=bad))
        assert r.status_code == 422 and 'Choose the starting quality' in r.text
    assert not (data_dir / 'datasources' / 'start.yaml').exists()


def test_the_note_goes_when_the_quality_changes_and_only_then(client, data_dir, cat):
    client.post('/datasources/new', data=form(cat, quality='3'))
    page = client.get('/datasources/start').text
    assert re.search(r'>\s*Not reviewed</span>', page)
    data = form_fields(page, 'entries-form')
    keys = {v: k[2:-3] for k, v in data if re.fullmatch(r'e-\d+-ds', k)}
    k1, k2 = keys['Process Creation'], keys[BY_HAND]
    new = [(k, '4' if k == f'e-{k1}-dq_retention' else v) for k, v in data]
    new = [(k, v + ' mail gateway' if k == f'e-{k2}-comment' else v) for k, v in new]
    headers = {'content-type': 'application/x-www-form-urlencoded'}
    r = client.post('/datasources/start/entries', content=urlencode(new), headers=headers, follow_redirects=False)
    assert r.status_code == 303, r.text[-600:]
    by = entries(data_dir)
    assert by['Process Creation']['comment'] == '' and by['Process Creation']['data_quality']['retention'] == 4
    assert (
        by[BY_HAND]['comment'] == 'Starting quality 3, not reviewed yet. mail gateway'
    )  # the score is still the first one
    assert by['Network Traffic Flow']['comment'] == 'Starting quality 3, not reviewed yet.'


def test_bulk_scoring_takes_the_entries_with_their_starting_quality(client, data_dir, cat):
    client.post('/datasources/new', data=form(cat, quality='1'))
    base = client.get('/datasources/start').text.split('name="base" value="')[1].split('"')[0]
    scores = {f'dq_{d}': '1' for d in dsf.DQ_DIMENSIONS}  # the same score, given by the user: reviewed
    data = {'base': base, 'product': 'WinEventLog:Sysmon', 'only_unscored': 'yes', **scores}
    r = client.post('/datasources/start/fill-product', data=data, follow_redirects=False)
    assert r.status_code == 303, r.text[-600:]
    mine = [e for e in entries(data_dir).values() if e['products'] == ['WinEventLog:Sysmon']]
    assert mine and all(e['comment'] == '' for e in mine)
    r = client.post('/datasources/start/fill-product', data={**data, 'base': base})
    assert r.status_code == 409
    left = len([e for e in entries(data_dir).values() if 'not reviewed yet' in e['comment']])
    assert (
        left
        and f'data-head="Not reviewed"><div><b><span class="num">{left}</span></b>' in client.get('/datasources').text
    )


def test_an_old_file_with_empty_entries_is_read_as_before(client, data_dir):
    doc = dsf.build('old', ['Process Creation'], [{'name': 'ws', 'platforms': ['Windows']}])
    e = doc['data_sources'][0]['data_source'][0]
    assert e['applicable_to'] == ['all'] and set(e['data_quality'].values()) == {0} and e['comment'] == ''
    assert not dsf.is_start('', e['data_quality']) and not dsf.is_start('Starting quality 3, not reviewed yet.', {})
