"""Data-quality score dropdowns: official DeTT&CT 2.0.0 texts, 0-5 only, plain integers in YAML."""

import html
import re

import pytest

from kashif.engine.core import quality_table
from kashif.services import datasources as dsf
from tests.conftest import CORE
from tests.formparse import as_dict, form_fields, set_field

# Copied from DeTT&CT v2.0.0 scoring_table.xlsx, sheet "Data quality - scores" (line breaks collapsed).
# Empty official cells are ''. This is the independent oracle for the labels.
NONE = 'Do not know / not documented / not applicable'
OFFICIAL = {
    'device_completeness': [
        NONE,
        'Data source is available from 1-25% of the devices.',
        'Data source is available from 26-50% of the devices.',
        'Data source is available from 51-75% of the devices.',
        'Data source is available from 76-99% of the devices.',
        'Data source is available for 100% of the devices.',
    ],
    'data_field_completeness': [
        NONE,
        'Required fields are available from 1-25%.',
        'Required fields are available from 26-50%.',
        'Required fields are available from 51-75%.',
        'Required fields are available from 76-99%.',
        'Required fields are available for 100%.',
    ],
    'timeliness': [
        NONE,
        'It takes a long time before the data is available. The timestamps in the data deviate much from '
        'the actual time events occurred.',
        '',
        'It takes a while before the data is available, but is acceptable. The timestamps in the data have a '
        'small deviation with the actual time events occurred.',
        '',
        'The data is available right away. The timestamps in the data are 100% accurate.',
    ],
    'consistency': [
        NONE,
        '1-50% of the fields are standardized in name and type.',
        '',
        '51-99% of the fields are standardized in name and type.',
        '',
        '100% of the fields are standardized in name and type.',
    ],
    'retention': [
        NONE,
        'Data retention is within 1-25% of the desired period.',
        'Data retention is within 26-50% of the desired period.',
        'Data retention is within 51-75% of the desired period.',
        'Data retention is within 76-99% of the desired period.',
        'Data is stored for 100% of the desired retention period.',
    ],
}
NAMES = ['None', 'Poor', 'Fair', 'Good', 'Very good', 'Excellent']
TITLES = {
    'device_completeness': 'Device completeness',
    'data_field_completeness': 'Data field completeness',
    'timeliness': 'Timeliness',
    'consistency': 'Consistency',
    'retention': 'Retention',
}
QUESTIONS = {
    'device_completeness': 'When doing a hunting investigation can we cover all devices/users that we need to?',
    'consistency': 'Can we correlate the events with other data sources?',
    'retention': 'For how long is the data available?',
}


def label(dim, v):
    t = OFFICIAL[dim][v]
    return f'{v} - {NAMES[v]}' + (f': {t}' if t else '')


@pytest.fixture
def cov(client):
    r = client.post(
        '/datasources/new',
        data={
            'name': 'cov',
            'sys-0-name': 'ws',
            'sys-0-platform': ['Windows'],
            'ds': ['Process Creation', 'File Creation'],
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    return client


def page(client):
    return client.get('/datasources/cov').text


def test_reader_matches_official_table():
    qt = quality_table(CORE)
    for dim in OFFICIAL:
        assert [(s['value'], s['name'], s['text']) for s in qt[dim]['scores']] == [
            (v, NAMES[v], OFFICIAL[dim][v]) for v in range(6)
        ]
        assert qt[dim]['title'] == TITLES[dim]


def test_dropdown_labels_match_official_table(cov):
    t = page(cov)
    for dim in OFFICIAL:
        sel = re.search(rf'<select name="e-0-dq_{dim}".*?</select>', t, re.S).group(0)
        opts = [
            (v, html.unescape(txt).strip())
            for v, txt in re.findall(r'<option value="([^"]*)"[^>]*>(.*?)</option>', sel, re.S)
        ]
        assert opts == [(str(v), label(dim, v)) for v in range(6)], dim


def test_zero_is_none_not_bad_and_fair_has_no_invented_text(cov):
    t = html.unescape(page(cov))
    assert '0 - None: Do not know / not documented / not applicable' in t
    assert '0 = None: “do not know / not documented / not applicable”' in t and 'it does not mean bad' in t
    for dim in ('timeliness', 'consistency'):
        sel = re.search(rf'<select name="e-0-dq_{dim}".*?</select>', t, re.S).group(0)
        assert '>2 - Fair</option>' in sel and '>4 - Very good</option>' in sel
    assert 'Unknown' not in t and 'between 1 and 3' not in t


def test_headers_full_name_with_description_and_question(cov):
    t = html.unescape(page(cov))
    qt = quality_table(CORE)
    for dim, title in TITLES.items():
        th = re.search(
            rf'<label class="dqf" title="{re.escape(title)}: (.*?)">{re.escape(title)} ', t, re.S
        )  # field label
        assert th, dim
        assert qt[dim]['description'] in th.group(1)
        assert 'Question: ' + qt[dim]['questions'] in th.group(1)
        if dim in QUESTIONS:
            assert QUESTIONS[dim] in th.group(1)
    assert '>DC<' not in t and '>DFC<' not in t


def test_no_number_inputs_left(cov):
    assert 'type="number"' not in page(cov)


@pytest.mark.parametrize('bad', ['100', '6', '-1', '3.0', '1e1', 'abc', ' ', '٣'])
def test_out_of_range_rejected_by_server(cov, data_dir, bad):
    before = (data_dir / 'datasources' / 'cov.yaml').read_bytes()
    f = form_fields(page(cov), 'entries-form')
    r = cov.post(
        '/datasources/cov/entries', data=as_dict(set_field(f, 'e-0-dq_retention', bad)), follow_redirects=False
    )
    assert r.status_code == 422
    assert f"retention is '{bad.strip()}'; it must be a whole number from 0 to 5" in html.unescape(r.text)
    assert (data_dir / 'datasources' / 'cov.yaml').read_bytes() == before
    # the bad value is shown, marked, not silently replaced by a valid score
    assert '(not allowed: choose 0-5)' in r.text


def test_scores_stored_as_plain_integers(cov, data_dir):
    f = form_fields(page(cov), 'entries-form')
    for dim, v in zip(OFFICIAL, ['4', '3', '2', '1', '5'], strict=False):
        f = set_field(f, f'e-0-dq_{dim}', v)
    f = set_field(f, 'e-0-enabled', 'yes')
    r = cov.post('/datasources/cov/entries', data=as_dict(f), follow_redirects=False)
    assert r.status_code == 303, html.unescape(r.text)[-1500:]
    raw = (data_dir / 'datasources' / 'cov.yaml').read_text()
    for dim, v in zip(OFFICIAL, [4, 3, 2, 1, 5], strict=False):
        assert f'          {dim}: {v}\n' in raw
    dq = dsf.load(raw)['data_sources'][0]['data_source'][0]['data_quality']
    assert dq == dict(zip(OFFICIAL, [4, 3, 2, 1, 5], strict=False)) and all(type(x) is int for x in dq.values())
    # the saved values come back selected in the dropdowns
    f2 = dict(form_fields(page(cov), 'entries-form'))
    assert [f2[f'e-0-dq_{d}'] for d in OFFICIAL] == ['4', '3', '2', '1', '5']
