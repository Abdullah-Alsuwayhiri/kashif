"""Create a log-source (data-source) file.

Accept when: only CORE names selectable; DeTT&CT health check passes; a second file does not touch the first.
"""

import datetime as dt
import hashlib
import html
import os
import re
import subprocess
from zoneinfo import ZoneInfo

from ruamel.yaml import YAML

from kashif.engine import dettect
from kashif.services import datasources as dsf
from tests.conftest import DETTECT

EMAIL_SET = [
    'Email [DeTT&CT data source]',
    'Web [DeTT&CT data source]',
    'Internal DNS [DeTT&CT data source]',
    'Network Traffic Flow',
    'Network Connection Creation',
    'File Creation',
    'Command Execution',
    'Application Log Content',
    'Process Creation',
    'Network Traffic Content',
]


def create(client, name, selected, platforms=(), system='workstations'):
    data = {'name': name, 'sys-0-name': system, 'sys-0-platform': list(platforms), 'ds': list(selected)}
    r = client.post('/datasources/new', data=data, follow_redirects=False)
    r.page = html.unescape(r.text)
    return r


def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()


# ---- only CORE names are selectable -------------------------------------------------
def test_form_offers_exactly_the_110_core_names(client, cat):
    r = client.get('/datasources/new')
    assert r.status_code == 200
    offered = re.findall(r'name="ds" value="([^"]+)"', r.text)
    offered = [o.replace('&amp;', '&') for o in offered]
    assert sorted(offered) == sorted(cat.names) and len(offered) == 110
    platforms = re.findall(r'name="sys-0-platform" value="([^"]+)"', r.text)
    assert platforms == cat.platforms


def test_invented_name_is_refused_and_nothing_written(client, data_dir):
    r = create(client, 'bad-name', ['Email [DeTT&CT data source]', 'Email Gateway Logs'])
    assert r.status_code == 422
    assert "'Email Gateway Logs' is not an official data-source name" in r.page
    assert not (data_dir / 'datasources' / 'bad-name.yaml').exists()


def test_attack_v8_style_name_is_refused(client):
    r = create(client, 'old-names', ['Process monitoring'])
    assert r.status_code == 422 and 'not an official' in r.page


def test_platform_filter(client, cat):
    pre = cat.names_for_platforms(['PRE'])
    assert 'Active DNS' in pre and 'Process Creation' not in pre
    win = cat.names_for_platforms(['Windows'])
    assert 'Windows Registry Key Creation' in win and 'Active DNS' not in win
    assert 'Email [DeTT&CT data source]' in win
    assert set(cat.names_for_platforms([])) == set(cat.names)
    # server refuses a name outside the chosen platform
    r = create(client, 'win-only', ['Process Creation', 'Active DNS'], platforms=['Windows'])
    assert r.status_code == 422 and 'Not available on the platform(s) of any machine group: Active DNS' in r.page
    r = create(client, 'win-only', ['Process Creation'], platforms=['Windows', 'Linux'])
    assert r.status_code == 303


def test_form_errors_in_plain_words(client):
    r = create(client, 'Bad Name!', [], system='all')
    assert r.status_code == 422
    assert 'File name must be' in r.page
    assert "A machine group cannot be called 'all'" in r.page
    assert 'No data source is switched on' in r.page


# ---- output file + DeTT&CT health ---------------------------------------------------
def test_create_writes_dettect_v1_1_file_and_health_passes(client, data_dir):
    r = create(client, 'email-coverage-example', EMAIL_SET, platforms=['Windows', 'Linux', 'macOS'])
    assert r.status_code == 303 and r.headers['location'] == '/datasources/email-coverage-example?created=1'
    p = data_dir / 'datasources' / 'email-coverage-example.yaml'
    assert '&id' not in p.read_text() and '*id' not in p.read_text()  # no YAML anchors/aliases
    doc = YAML(typ='safe').load(p.read_text())
    assert list(doc) == ['version', 'file_type', 'name', 'domain', 'systems', 'data_sources']
    assert doc['version'] == 1.1 and doc['file_type'] == 'data-source-administration'
    assert doc['name'] == 'email-coverage-example' and doc['domain'] == 'enterprise-attack'
    assert doc['systems'] == [{'applicable_to': 'workstations', 'platform': ['Windows', 'Linux', 'macOS']}]
    assert {d['data_source_name'] for d in doc['data_sources']} == set(EMAIL_SET)
    for d in doc['data_sources']:
        (det,) = d['data_source']
        assert list(det) == dsf.DETAIL_KEYS
        assert (
            det['date_registered'] == dt.datetime.now(ZoneInfo('Asia/Riyadh')).date() and det['date_connected'] is None
        )
        assert det['data_quality'] == {k: 1 for k in dsf.DQ_DIMENSIONS}  # the preselected starting quality
        assert det['comment'] == 'Starting quality 1, not reviewed yet.' and det['applicable_to'] == ['all']
    # the official DeTT&CT health check, run independently of the app
    h = dettect.health_datasources(DETTECT, str(p))
    assert h.ok, h.raw
    # page after creation
    page = client.get(r.headers['location'])
    assert 'Created and checked' in page.text and 'Process Creation' in page.text


def test_no_platform_means_all(client, data_dir):
    assert create(client, 'all-platforms', ['Process Creation'], system='default').status_code == 303
    doc = YAML(typ='safe').load((data_dir / 'datasources' / 'all-platforms.yaml').read_text())
    assert doc['systems'] == [{'applicable_to': 'default', 'platform': ['all']}]


def test_every_core_name_passes_dettect_health(client, data_dir, cat):
    r = create(client, 'everything', cat.names)
    assert r.status_code == 303
    assert dettect.health_datasources(DETTECT, str(data_dir / 'datasources' / 'everything.yaml')).ok


# ---- a second file does not touch the first -----------------------------------------
def test_second_file_does_not_touch_first(client, data_dir):
    assert create(client, 'first', ['Process Creation', 'File Creation']).status_code == 303
    first = data_dir / 'datasources' / 'first.yaml'
    before = (sha(first), os.stat(first).st_mtime_ns)
    assert create(client, 'second', ['Email [DeTT&CT data source]']).status_code == 303
    assert (sha(first), os.stat(first).st_mtime_ns) == before
    # same name again is refused and the first stays untouched
    r = create(client, 'first', ['Command Execution'])
    assert r.status_code == 422 and 'already exists' in r.page
    assert (sha(first), os.stat(first).st_mtime_ns) == before
    # each file is its own commit in the data folder's git
    log = subprocess.run(
        ['git', '-C', str(data_dir), 'log', '--format=%s', '--name-only'], capture_output=True, text=True
    ).stdout
    assert 'Create first' in log and 'Create second' in log


def test_home_lists_files(client):
    create(client, 'listed-file', ['Process Creation'])
    assert 'listed-file' in client.get('/datasources').text
