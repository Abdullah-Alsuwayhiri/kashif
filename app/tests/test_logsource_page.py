"""Log-source page: toggles, products picker, 'all' rule, grouped data-source picker, suggested systems."""

import html
import re

from kashif.services import datasources as dsf
from kashif.services import presets, suggest, usual_sources
from kashif.web import common
from tests.formparse import as_dict, form_fields, set_field

SYS = {'sys-0-name': 'workstations', 'sys-0-platform': ['Windows']}


def create(client, name='b1', ds=('Process Creation', 'File Creation'), systems=SYS):
    r = client.post('/datasources/new', data={'name': name, **systems, 'ds': list(ds)}, follow_redirects=False)
    assert r.status_code == 303, html.unescape(r.text)[-1500:]


def page(client, name='b1'):
    return client.get(f'/datasources/{name}').text


def save(client, f, name='b1'):
    return client.post(f'/datasources/{name}/entries', data=as_dict(f), follow_redirects=False)


# Covered by test_scores.py::test_out_of_range_rejected_by_server and
#              test_inapp_edit.py::test_versions_show_riyadh_time – re-checked here in one line each
def test_b1_scores_and_riyadh_time(client, data_dir):
    create(client)
    f = set_field(form_fields(page(client), 'entries-form'), 'e-0-dq_timeliness', '9')
    assert save(client, f).status_code == 422
    assert 'Date (Asia/Riyadh)' in page(client)


def test_b2_yes_no_toggles_and_analytics_help(client):
    create(client)
    t = html.unescape(page(client))
    assert t.count('<label class="switch"') == 2 * 2 + 2  # enabled + analytics: two entries + new-row template
    assert '<span class="yes" aria-hidden="true">Yes</span><span class="no" aria-hidden="true">No</span>' in t
    assert 'The data can be searched and used for rules, for example in the SIEM.' in t
    assert 'does not change the scores' in t
    f = set_field(form_fields(page(client), 'entries-form'), 'e-0-analytics', 'yes')
    assert save(client, f).status_code == 303


def test_b3_curated_groups_other_and_datalist(client):
    create(client)
    t = html.unescape(page(client))
    for group, items in suggest.curated_products():
        assert f'<optgroup label="{group}">' in t
        for p in items:
            assert (
                f'<option value="{p}">{presets.product_name(p)}</option>' in t
            )  # the file gets p, the page says its one name
    assert 'Other (type your own)…' in t
    assert 'What writes the log, for example Sysmon.' in t  # behind "Explain this page"
    assert '<datalist id="known-products">' in t and '<option value="Trellix EDR" label="Trellix EDR">' in t


def test_b3_used_products_from_any_file_autocomplete(client):
    create(client)
    create(client, 'b2')
    f = set_field(form_fields(page(client, 'b2'), 'entries-form'), 'e-0-products', 'Acme Log Agent')
    assert save(client, f, 'b2').status_code == 303
    assert '<option value="Acme Log Agent" label="Acme Log Agent">' in page(client)  # offered in the OTHER file


def test_b3_empty_items_removed_and_spelling_warning(client, data_dir):
    create(client)
    create(client, 'b2')
    f = set_field(form_fields(page(client, 'b2'), 'entries-form'), 'e-0-products', 'QRadar Agent')
    assert save(client, f, 'b2').status_code == 303
    f = set_field(
        form_fields(page(client), 'entries-form'), 'e-0-products', '\r\n  \r\nQradar agent\r\n\r\nSysmon\r\n '
    )
    r = save(client, f)
    assert r.status_code == 303
    d = dsf.load((data_dir / 'datasources' / 'b1.yaml').read_text())
    assert d['data_sources'][0]['data_source'][0]['products'] == ['Qradar agent', 'Sysmon']  # kept as typed
    t = html.unescape(client.get(r.headers['location']).text)
    assert "Product 'Qradar agent' is also written 'QRadar Agent' elsewhere" in t


def test_b4_entry_needs_a_system(client):
    create(client)
    f = [(k, v) for k, v in form_fields(page(client), 'entries-form') if k != 'e-0-applicable_to']
    r = save(client, f)
    assert r.status_code == 422 and 'no machine group. Choose at least one' in html.unescape(r.text)


def test_b4_group_header_has_message_slot(client):
    create(client)
    assert 'data-group-msg' in page(client)


def test_b5_add_a_log_has_the_order_of_the_workbook_and_says_where_a_log_comes_from(client):
    create(client)
    t = html.unescape(page(client))
    sel = re.search(r'<select id="add-ds"[^>]*>(.*?)</select>', t, re.S).group(1)
    assert re.findall(r'<optgroup label="([^"]+)">', sel) == ['Most techniques need these', 'All others, from A to Z']
    offered = re.findall(r'<option value="([^"]+)" data-from="([^"]+)">', sel)
    names = [dsf.clean_name(n) for n, _ in offered]
    assert names == [
        n
        for n in map(dsf.clean_name, usual_sources.in_order(common.cat().names))
        if n not in ('Process Creation', 'File Creation')
    ]
    assert names[0] == 'Command Execution' and 'Certificate Registration' in names
    assert all(says == usual_sources.of(n) for n, says in offered)
    assert 'id="add-ds-q"' in t and 'id="add-ds-from"' in t
    # the new row says it too
    t = html.unescape(client.get('/datasources/b1', params={'add': 'File Deletion'}).text)
    assert re.search(r'Usual source: (?:<span>)?Sysmon 23, Linux auditd \(unlink\)', t)


def test_b5_suggested_systems(client):
    t = html.unescape(client.get('/datasources/new').text)
    for n, ps in suggest.SYSTEMS:
        assert f'data-suggest-name="{n}" data-suggest-platforms="{"|".join(ps)}"' in t
    create(client)
    assert 'data-suggest-name="m365" data-suggest-platforms="Office Suite|SaaS"' in page(client)
