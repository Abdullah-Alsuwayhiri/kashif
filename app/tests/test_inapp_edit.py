"""In-app editing: systems at creation, editable systems, entries, rules, save + health + version, restore."""

import datetime as dt
import html
import re
import subprocess

import pytest

from kashif.engine import dettect
from kashif.services import datasources as dsf
from kashif.storage.store import DISPLAY_TZ
from tests.conftest import DETTECT
from tests.formparse import as_dict, form_fields, set_field, set_multi

N = 'cov'
SYSTEMS = {
    'sys-0-name': 'workstations',
    'sys-0-platform': ['Windows'],
    'sys-1-name': 'mail-servers',
    'sys-1-platform': ['Linux'],
}
SEL = ['Email [DeTT&CT data source]', 'Process Creation', 'Active Directory Credential Request']


def create(client, name=N, systems=SYSTEMS, selected=SEL):
    r = client.post('/datasources/new', data={'name': name, **systems, 'ds': selected}, follow_redirects=False)
    assert r.status_code == 303, html.unescape(r.text)[-2000:]


def page(client, name=N):
    r = client.get(f'/datasources/{name}')
    assert r.status_code == 200
    return r.text


def text(r):
    return html.unescape(r.text)


def entry_index(fields, ds):
    for k, v in fields:
        m = re.match(r'e-(\d+)-ds$', k)
        if m and v == ds:
            return int(m.group(1))
    raise KeyError(ds)


def post_entries(client, fields, name=N):
    return client.post(f'/datasources/{name}/entries', data=as_dict(fields), follow_redirects=False)


def post_systems(client, fields, name=N):
    return client.post(f'/datasources/{name}/systems', data=as_dict(fields), follow_redirects=False)


def doc(data_dir, name=N):
    return dsf.load((data_dir / 'datasources' / f'{name}.yaml').read_text())


def details(d, ds):
    return next(x for x in d['data_sources'] if x['data_source_name'] == ds)['data_source']


def versions(client, name=N):
    return re.findall(r'download\?rev=([0-9a-f]+)', page(client, name))


# ---- 1a: systems at creation ---------------------------------------------------------
def test_create_with_two_systems(client, data_dir):
    create(client)
    d = doc(data_dir)
    assert d['systems'] == [
        {'applicable_to': 'workstations', 'platform': ['Windows']},
        {'applicable_to': 'mail-servers', 'platform': ['Linux']},
    ]
    assert all(det['applicable_to'] == ['all'] for ds in d['data_sources'] for det in ds['data_source'])
    assert dettect.health_datasources(DETTECT, str(data_dir / 'datasources' / f'{N}.yaml')).ok


def test_create_needs_a_named_system(client, data_dir):
    r = client.post('/datasources/new', data={'name': 'x1', 'ds': SEL}, follow_redirects=False)
    assert r.status_code == 422 and 'Add at least one machine group' in text(r)
    r = client.post('/datasources/new', data={'name': 'x1', 'sys-0-name': 'A', 'sys-1-name': 'a', 'ds': SEL})
    assert r.status_code == 422 and "Machine group 'a' is there twice" in text(r)
    assert not (data_dir / 'datasources' / 'x1.yaml').exists()


def test_wizard_has_no_default_system(client):
    t = client.get('/datasources/new').text
    assert 'value="default"' not in t and 'name="sys-0-name" value=""' in t


# ---- 1b: systems editing -----------------------------------------------------------
def test_add_rename_and_set_platforms(client, data_dir):
    create(client)
    # make one entry specific to workstations so the rename has to propagate
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Process Creation')
    assert post_entries(client, set_multi(f, f'e-{k}-applicable_to', ['workstations'])).status_code == 303
    f = form_fields(page(client), 'systems-form')
    f = set_field(f, 'sys-0-name', 'office-workstations')
    f = set_multi(f, 'sys-1-platform', ['Linux', 'macOS'])
    f += [('sys-2-name', 'dc'), ('sys-2-platform', 'Windows')]
    r = post_systems(client, f)
    assert r.status_code == 303, text(r)[-2000:]
    d = doc(data_dir)
    assert [s['applicable_to'] for s in d['systems']] == ['office-workstations', 'mail-servers', 'dc']
    assert d['systems'][1]['platform'] == ['Linux', 'macOS']
    assert details(d, 'Process Creation')[0]['applicable_to'] == ['office-workstations']
    saved = text(client.get(r.headers['location']))
    assert "machine group 'workstations' renamed to 'office-workstations'" in saved


def test_remove_system_in_use_is_blocked_unused_is_allowed(client, data_dir):
    create(client)
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Process Creation')
    post_entries(client, set_multi(f, f'e-{k}-applicable_to', ['mail-servers']))
    before = (data_dir / 'datasources' / f'{N}.yaml').read_bytes()
    f = form_fields(page(client), 'systems-form') + [('sys-1-remove', 'yes')]
    r = post_systems(client, f)
    assert r.status_code == 422
    assert "Machine group 'mail-servers' is still used by: Process Creation" in text(r)
    assert (data_dir / 'datasources' / f'{N}.yaml').read_bytes() == before
    f = form_fields(page(client), 'systems-form') + [('sys-0-remove', 'yes')]  # workstations: unused
    assert post_systems(client, f).status_code == 303
    assert [s['applicable_to'] for s in doc(data_dir)['systems']] == ['mail-servers']


def test_system_rules(client):
    create(client)
    f = form_fields(page(client), 'systems-form')
    r = post_systems(client, set_field(f, 'sys-0-name', 'ALL'))
    assert r.status_code == 422 and "cannot be called 'all'" in text(r)
    r = post_systems(client, set_field(f, 'sys-0-name', 'Mail-Servers'))
    assert r.status_code == 422 and 'is there twice' in text(r)


# ---- 1c/1d: entries ------------------------------------------------------------------
def test_multiple_entries_per_data_source(client, data_dir):
    create(client)
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Process Creation')
    f = set_multi(f, f'e-{k}-applicable_to', ['workstations'])
    for dim, v in zip(dsf.DQ_DIMENSIONS, [4, 4, 3, 2, 1], strict=False):
        f = set_field(f, f'e-{k}-dq_{dim}', str(v))
    f = set_field(f, f'e-{k}-enabled', 'yes')
    f = set_field(f, f'e-{k}-products', 'CrowdStrike Falcon\r\nSysmon')
    new = 99
    f += [
        (f'e-{new}-ds', 'Process Creation'),
        (f'e-{new}-src', ''),
        (f'e-{new}-applicable_to', 'mail-servers'),
        (f'e-{new}-date_registered', '2026-11-30'),
        (f'e-{new}-date_connected', '2025-01-15'),
        (f'e-{new}-enabled', 'yes'),
        (f'e-{new}-analytics', 'yes'),
        (f'e-{new}-products', 'auditd'),
        (f'e-{new}-comment', 'line one\r\nline two'),
    ]
    f += [(f'e-{new}-dq_{d}', '2') for d in dsf.DQ_DIMENSIONS]
    r = post_entries(client, f)
    assert r.status_code == 303, text(r)[-3000:]
    dets = details(doc(data_dir), 'Process Creation')
    assert [x['applicable_to'] for x in dets] == [['workstations'], ['mail-servers']]
    assert dets[0]['products'] == ['CrowdStrike Falcon', 'Sysmon']
    assert dets[0]['data_quality'] == {
        'device_completeness': 4,
        'data_field_completeness': 4,
        'timeliness': 3,
        'consistency': 2,
        'retention': 1,
    }
    assert dets[1]['date_connected'] == dt.date(2025, 1, 15) and dets[1]['available_for_data_analytics'] is True
    assert dets[1]['comment'].strip() == 'line one\nline two'
    assert list(dets[1]) == dsf.DETAIL_KEYS
    raw = (data_dir / 'datasources' / f'{N}.yaml').read_text()
    assert '&id' not in raw and '*id' not in raw
    # the new page shows both entries, and a no-edit save of it changes nothing
    f2 = form_fields(page(client), 'entries-form')
    assert sum(1 for k2, v in f2 if k2.endswith('-ds') and v == 'Process Creation') == 2
    assert post_entries(client, f2).headers['location'].endswith('saved=same')


def test_remove_entry_and_add_data_source(client, data_dir):
    create(client)
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Active Directory Credential Request')
    f += [(f'e-{k}-remove', 'yes')]
    f += [
        ('e-50-ds', 'Command Execution'),
        ('e-50-src', ''),
        ('e-50-applicable_to', 'all'),
        ('e-50-date_registered', '2026-11-30'),
    ] + [(f'e-50-dq_{d}', '0') for d in dsf.DQ_DIMENSIONS]
    r = post_entries(client, f)
    assert r.status_code == 303
    names = [x['data_source_name'] for x in doc(data_dir)['data_sources']]
    assert 'Active Directory Credential Request' not in names and names[-1] == 'Command Execution'
    shown = text(client.get(r.headers['location']))
    assert "'Active Directory Credential Request' removed from the file" in shown
    assert "'Command Execution' added" in shown


@pytest.mark.parametrize(
    'values,message',
    [
        (['all', 'workstations'], "'all' cannot be combined with other machine groups"),
        ([], 'no machine group. Choose at least one'),
        (['ghost'], "machine group 'ghost' is not in this file's list"),
    ],
)
def test_applicable_to_rules(client, data_dir, values, message):
    create(client)
    before = (data_dir / 'datasources' / f'{N}.yaml').read_bytes()
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Process Creation')
    r = post_entries(client, set_multi(f, f'e-{k}-applicable_to', values))
    assert r.status_code == 422 and message in text(r)
    assert (data_dir / 'datasources' / f'{N}.yaml').read_bytes() == before


def test_same_system_in_two_entries_is_refused(client):
    create(client)
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Process Creation')
    f = set_multi(f, f'e-{k}-applicable_to', ['workstations'])
    f += [('e-77-ds', 'Process Creation'), ('e-77-src', ''), ('e-77-applicable_to', 'Workstations')]
    f += [(f'e-77-dq_{d}', '0') for d in dsf.DQ_DIMENSIONS]
    r = post_entries(client, f)
    assert r.status_code == 422 and "machine group 'Workstations' is in two entries" in text(r)


@pytest.mark.parametrize(
    'field,value,message',
    [
        ('dq_timeliness', '7', "timeliness is '7'; it must be a whole number from 0 to 5"),
        ('dq_retention', '2.5', "retention is '2.5'; it must be a whole number from 0 to 5"),
        ('dq_consistency', '', "consistency is ''; it must be a whole number"),
        ('date_registered', '30/11/2026', "date registered is '30/11/2026'; write a real date as YYYY-MM-DD"),
        ('date_connected', '2026-13-01', "date connected is '2026-13-01'; write a real date"),
    ],
)
def test_bad_values_refused_in_plain_words(client, data_dir, field, value, message):
    create(client)
    before = (data_dir / 'datasources' / f'{N}.yaml').read_bytes()
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Email [DeTT&CT data source]')
    r = post_entries(client, set_field(f, f'e-{k}-{field}', value))
    assert r.status_code == 422 and message in text(r), text(r)[-2000:]
    assert (data_dir / 'datasources' / f'{N}.yaml').read_bytes() == before
    # the user's typed value is shown again, not lost
    assert f'value="{value}"' in r.text


def test_enabled_must_match_scores(client):
    create(client)
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Email [DeTT&CT data source]')
    for d in dsf.DQ_DIMENSIONS:
        f = set_field(f, f'e-{k}-dq_{d}', '0')
    r = post_entries(client, set_field(f, f'e-{k}-enabled', 'yes'))
    assert r.status_code == 422 and "'enabled' is on but every data-quality score is 0" in text(r)
    f = [(name, v) for name, v in f if name != f'e-{k}-enabled']
    r = post_entries(client, set_field(f, f'e-{k}-dq_timeliness', '3'))
    assert r.status_code == 422 and "'enabled' is off but some data-quality scores are above 0" in text(r)


# ---- 1e: platform warning, never drop -------------------------------------------------
def test_platform_warning_keeps_data(client, data_dir):
    create(client)
    t = text(client.get(f'/datasources/{N}'))
    assert (
        "'Active Directory Credential Request' is not a data source of the platforms of machine group "
        "'mail-servers' (Linux). It is kept, but DeTT&CT will not count it for that group."
    ) in t
    assert 'Active Directory Credential Request' in [x['data_source_name'] for x in doc(data_dir)['data_sources']]
    # saving something else does not drop it either
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Email [DeTT&CT data source]')
    f = set_field(f, f'e-{k}-comment', 'checked')
    assert post_entries(client, f).status_code == 303
    assert 'Active Directory Credential Request' in [x['data_source_name'] for x in doc(data_dir)['data_sources']]


def test_all_entry_blocks_other_entries(client, data_dir):
    """Kashif rule: an 'all' entry must be the only entry of its data source (health.py only forbids 'all'
    combined with other systems inside one entry)."""
    create(client)
    before = (data_dir / 'datasources' / f'{N}.yaml').read_bytes()
    f = form_fields(page(client), 'entries-form')
    f += [('e-60-ds', 'Process Creation'), ('e-60-src', ''), ('e-60-applicable_to', 'workstations')]
    f += [(f'e-60-dq_{d}', '0') for d in dsf.DQ_DIMENSIONS]
    r = post_entries(client, f)
    assert r.status_code == 422
    assert "'Process Creation': one entry is for 'all', so this data source can have only that one entry." in text(r)
    assert (data_dir / 'datasources' / f'{N}.yaml').read_bytes() == before


# ---- 1f: save = same file, new version, health check -----------------------------------
def test_save_runs_health_and_makes_version(client, data_dir, monkeypatch):
    create(client)
    assert len(versions(client)) == 1
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Email [DeTT&CT data source]')
    f = set_field(f, f'e-{k}-analytics', 'yes')
    calls = []
    real = dettect.health_datasources
    monkeypatch.setattr(dettect, 'health_datasources', lambda h, p: calls.append(p) or real(h, p))
    r = post_entries(client, f)
    assert r.status_code == 303 and calls, 'health check must run on save'
    assert len(versions(client)) == 2
    assert sorted(p.name for p in (data_dir / 'datasources').iterdir()) == [f'{N}.yaml']  # same file
    d = doc(data_dir)
    assert d['version'] == 1.1 and d['file_type'] == 'data-source-administration'
    log = subprocess.run(
        ['git', '-C', str(data_dir), 'log', '-1', '--format=%B'], capture_output=True, text=True
    ).stdout
    assert 'Edit data sources' in log and 'available for data analytics no -> yes' in log


def test_failed_health_check_saves_nothing(client, data_dir, monkeypatch):
    create(client)
    before = (data_dir / 'datasources' / f'{N}.yaml').read_bytes()
    monkeypatch.setattr(
        dettect, 'health_datasources', lambda h, p: dettect.HealthResult(ok=False, messages=['simulated problem'])
    )
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Email [DeTT&CT data source]')
    r = post_entries(client, set_field(f, f'e-{k}-comment', 'x'))
    assert r.status_code == 422 and 'File check: simulated problem' in text(r)
    assert (data_dir / 'datasources' / f'{N}.yaml').read_bytes() == before


def test_stale_page_is_refused(client, data_dir):
    create(client)
    old_page = page(client)
    f = form_fields(old_page, 'entries-form')
    k = entry_index(f, 'Email [DeTT&CT data source]')
    assert post_entries(client, set_field(f, f'e-{k}-comment', 'first')).status_code == 303
    r = post_entries(client, set_field(f, f'e-{k}-comment', 'second'))  # same old page
    assert r.status_code == 409 and 'changed after this page was opened' in text(r)
    assert (
        details(doc(data_dir), 'Email [DeTT&CT data source]')[0]['comment']
        == 'Starting quality 1, not reviewed yet. first'
    )


def test_unknown_keys_comments_and_anchors(client, data_dir):
    """Editing keeps keys Kashif does not know and YAML comments, and removes anchors."""
    client.get('/datasources')  # initialises the data git
    src = (
        '# kept comment\nversion: 1.1\nfile_type: data-source-administration\nname: cov\n'
        'domain: enterprise-attack\nnotes: kept notes\nsystems:\n  - applicable_to: workstations\n'
        '    platform:\n      - Windows\ndata_sources:\n'
        '  - data_source_name: Process Creation\n    data_source:\n      - applicable_to:\n          - all\n'
        '        date_registered: &id001 2026-11-18\n        date_connected:\n        products: []\n'
        "        available_for_data_analytics: false\n        comment: ''\n        x_custom: keep me\n"
        '        data_quality:\n          device_completeness: 0\n          data_field_completeness: 0\n'
        '          timeliness: 0\n          consistency: 0\n          retention: 0\n'
        '  - data_source_name: File Creation\n    data_source:\n      - applicable_to:\n          - all\n'
        '        date_registered: *id001\n        date_connected:\n        products: []\n'
        "        available_for_data_analytics: false\n        comment: ''\n"
        '        data_quality:\n          device_completeness: 0\n          data_field_completeness: 0\n'
        '          timeliness: 0\n          consistency: 0\n          retention: 0\n'
    )
    (data_dir / 'datasources').mkdir(exist_ok=True)
    (data_dir / 'datasources' / 'cov.yaml').write_text(src)
    g = ['git', '-c', 'user.name=t', '-c', 'user.email=t@t', '-C', str(data_dir)]
    subprocess.run(g + ['add', '.'], check=True)
    subprocess.run(g + ['commit', '-q', '-m', 'install'], check=True)
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'File Creation')
    f = set_field(f, f'e-{k}-comment', 'edited')
    r = post_entries(client, f)
    assert r.status_code == 303, text(r)[-2000:]
    out = (data_dir / 'datasources' / 'cov.yaml').read_text()
    assert '&id' not in out and '*id' not in out
    assert '# kept comment' in out and 'notes: kept notes' in out and 'x_custom: keep me' in out
    d = dsf.load(out)
    assert [details(d, n)[0]['date_registered'] for n in ('Process Creation', 'File Creation')] == [
        dt.date(2026, 11, 18)
    ] * 2


# ---- 1g: restore ---------------------------------------------------------------------
def test_restore_creates_new_version_and_keeps_history(client, data_dir):
    create(client)
    v1 = (data_dir / 'datasources' / f'{N}.yaml').read_text()
    f = form_fields(page(client), 'entries-form')
    k = entry_index(f, 'Email [DeTT&CT data source]')
    post_entries(client, set_field(f, f'e-{k}-comment', 'second version'))
    revs = versions(client)
    assert len(revs) == 2
    r = client.post(f'/datasources/{N}/restore', data={'rev': revs[-1]}, follow_redirects=False)
    assert r.status_code == 303
    assert (data_dir / 'datasources' / f'{N}.yaml').read_text() == v1
    revs3 = versions(client)
    assert len(revs3) == 3 and revs3[1:] == revs  # nothing deleted
    assert client.get(f'/datasources/{N}/download?rev={revs[0]}').text != v1  # v2 still there
    t = re.sub(r'<[^>]+>', '', text(client.get(r.headers['location'])))
    assert '✓ Restored' in t
    assert 'Restore version 1' in t
    # restoring the current content again changes nothing
    r = client.post(f'/datasources/{N}/restore', data={'rev': revs[-1]}, follow_redirects=False)
    assert r.headers['location'].endswith('saved=same') and len(versions(client)) == 3


def test_restore_unknown_version(client):
    create(client)
    assert client.post(f'/datasources/{N}/restore', data={'rev': 'abcdef1'}).status_code == 404


# ---- 3: Riyadh time ------------------------------------------------------------------
def test_versions_show_riyadh_time(client):
    create(client)
    from kashif.web.common import store

    h = store().history(N)[0]
    utc = dt.datetime.fromisoformat(h['utc'])
    assert utc.utcoffset() == dt.timedelta(0)  # stored / compared in UTC
    assert h['date'] == utc.astimezone(DISPLAY_TZ).strftime('%Y-%m-%d %H:%M')
    assert str(DISPLAY_TZ) == 'Asia/Riyadh'
    assert utc.astimezone(DISPLAY_TZ).utcoffset() == dt.timedelta(hours=3)
    t = page(client)
    assert 'Date (Asia/Riyadh)' in t and h['date'] in t


# ---- 1h: Editor path is still there --------------------------------------------------
def test_editor_import_is_secondary_option(client):
    create(client)
    t = page(client)
    assert f'/datasources/{N}/fill' not in t  # Lite: no editor installed, no dead link
    import os

    os.environ['KASHIF_FEATURES'] = 'editor'
    try:
        t = page(client)
    finally:
        os.environ['KASHIF_FEATURES'] = ''
    assert 'Edit in the DeTT&amp;CT Editor and import' in t and f'/datasources/{N}/fill' in t
