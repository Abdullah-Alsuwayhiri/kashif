"""Home ("What do you want to do?"), navigation, recent work, first-run sample data, log-source cards,
and the "continue where you were" link."""

import html
import os
import re

from kashif.services import samples as smp
from kashif.services import wizard as wz
from kashif.web import common
from tests.conftest import SAMPLES


def text(r):
    return html.unescape(r.text)


def test_the_first_visit_says_what_to_do_in_three_steps(client):
    page = text(client.get('/'))
    steps = re.findall(r'<li><div>([^<]+)</div><a class="ghost do" href="([^"]+)"', page)
    assert steps == [
        ('Log sources', '/datasources/new'),
        ('Rules', '/rules'),
        ('Assessment of a threat', '/assessments'),
    ]
    assert 'Load sample data' in page


def test_the_navigation_and_more_lead_to_every_place(client):
    page = text(client.get('/'))
    nav = page[page.index('<nav') : page.index('</nav>')]
    places = ['Map', 'Log sources', 'Rules', 'Threats', 'Assessments', 'Reports', 'More']
    urls = ['/', '/datasources', '/rules', '/threats', '/assessments', '/reports', '/more']
    assert re.findall(r'<a href="([^"]+)"[^>]*>([^<]+)</a>', nav) == list(zip(urls, places, strict=True))
    more = text(client.get('/more'))
    for url in [
        '/settings',
        '/trash',
        '/runs',
        '/techniques',
        '/expert/export',
        '/settings#about',
    ]:
        assert f'<a href="{url}"' in more, url
    assert '"/coverage"' not in more and '"/sigma"' not in more  # the Map and Rules have them
    for url in [*urls, '/assess', '/coverage', '/sigma', '/techniques', '/runs']:
        assert client.get(url).status_code == 200, url
    for url, here in [('/rules', '/rules'), ('/assess', '/assessments'), ('/coverage', '/'), ('/trash', '/more')]:
        nav = client.get(url).text.split('<nav')[1].split('</nav>')[0]
        assert re.findall(r'<a href="([^"]+)" aria-current="page"', nav) == [here], url
    assert 'href="/assess"' in client.get('/assessments').text
    assert 'Settings' in client.get('/settings').text and 'id="theme-card"' in client.get('/settings').text


def test_log_source_cards_and_upload_new(client, data_dir):
    t = text(client.get('/datasources'))
    for i in ('ds-scratch', 'ds-upload', 'ds-empty'):
        assert f'id="{i}"' in t
    assert 'No log sources' in t
    assert 'No log sources' in text(client.get('/datasources/edit'))
    data = open(os.path.join(SAMPLES, 'sample-datasources-email.yaml'), 'rb').read()
    r = client.post('/datasources/upload', files={'file': ('Email Logs.yaml', data)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers['location'] == '/datasources/email-logs?created=1'
    assert (data_dir / 'datasources' / 'email-logs.yaml').read_bytes() == data
    r = client.post('/datasources/upload', files={'file': ('Email Logs.yaml', data)})
    assert r.status_code == 422 and "Log sources called 'email-logs' already exist" in text(r)
    r = client.post(
        '/datasources/upload',
        files={'file': ('x.yaml', b'version: 1.2\nfile_type: technique-administration\n')},
        data={'name': 'xx'},
    )
    assert r.status_code == 422 and 'Not saved' in text(r)
    t = text(client.get('/datasources/edit'))
    assert '/datasources/email-logs' in t and 'Changed' in t and 'id="ds-files"' in t
    assert 'email-logs' in text(client.get('/datasources'))  # card state lists it
    r = client.post('/datasources/upload', files={'file': ('new.yaml', data)})
    assert r.status_code == 422 and 'reserved word' in text(r)


def test_continue_where_you_were(client):
    aid = wz.create(common.S(), 'T', {'kind': 'scenario', 'scenario': 'x'})
    then = f'/assess/{aid}/logs'
    r = client.get(f'/datasources/new?then={then}')
    assert 'id="then-banner"' in r.text and f'href="{then}"' in r.text
    # it stays while the person works there (after a save too), and ends with any page of the menu
    assert 'id="then-banner"' in client.get('/datasources/upload').text
    for url in ('/rules', '/threats/new', '/reports', '/datasources', '/'):
        client.get(f'/datasources/new?then={then}')
        assert 'id="then-banner"' not in client.get(url).text, url
        assert 'id="then-banner"' not in client.get('/datasources/upload').text, url
    client.get(f'/datasources/new?then={then}')
    client.get(then)  # back in the wizard: banner gone
    assert 'id="then-banner"' not in client.get('/datasources/upload').text
    assert 'id="then-banner"' not in client.get('/datasources/new?then=https://evil.example/').text


def test_sample_data_load_walk_and_remove(client, data_dir, monkeypatch):
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    client.post(
        '/datasources/upload',
        files={'file': ('mine.yaml', open(os.path.join(SAMPLES, 'sample-datasources-email.yaml'), 'rb').read())},
    )
    r = client.post('/sample/load', follow_redirects=False)
    assert r.status_code == 303 and re.fullmatch(r'/assess/a-[\d-]+/logs', r.headers['location'])
    aid = r.headers['location'].split('/')[2]
    t = text(client.get(r.headers['location']))
    assert 'Sample data' in t and 'Visible' in t
    assert 'From the rule' in client.get(f'/assess/{aid}/detection').text
    home = text(client.get('/'))
    assert (
        'Sample data loaded' in home
        and 'action="/sample/load"' not in home
        and 'sample-b">sample</span>' in text(client.get('/assessments'))
    )
    assert len(common.my_rules(smp.RULES)) == 12 and common.my_rules() == []  # a rule set of its own
    gone = smp.remove(common.S())
    assert gone
    for folder, n in (
        ('datasources', smp.DS),
        ('threats', smp.THREAT),
        ('techniques', f'{smp.DS}.{smp.RULES}'),
        ('rules', smp.RULES),
        ('assessments', aid),
    ):
        assert not (data_dir / folder / f'{n}.yaml').exists(), (folder, n)
    assert (data_dir / 'datasources' / 'mine.yaml').exists()  # the user's own files are untouched
    assert common.my_rules() == [] and smp.status(common.S()) is None
    assert 'Sample data loaded' not in text(client.get('/')) and 'action="/sample/load"' in text(client.get('/more'))
    r = client.post('/sample/remove', follow_redirects=False)
    assert r.status_code == 303


def test_sample_rules_prefill_any_threat_on_the_sample_log_sources(client, data_dir, monkeypatch):
    """README "Usage in 5 minutes": a known group (TA505) assessed on the sample log sources is prefilled from the
    sample rules; an assessment on the user's own log sources never is."""
    from kashif.services import rulesets

    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    client.post(
        '/datasources/upload',
        files={'file': ('mine.yaml', open(os.path.join(SAMPLES, 'sample-datasources-email.yaml'), 'rb').read())},
    )
    client.post('/sample/load', follow_redirects=False)
    on_sample = {'title': 'TA505', 'datasource': smp.DS}
    on_mine = {'title': 'TA505', 'datasource': 'mine'}
    assert rulesets.chosen(common.S(), on_sample) == smp.RULES and len(rulesets.rules_for(common.S(), on_sample)) == 12
    assert rulesets.chosen(common.S(), on_mine) == 'my-rules' and rulesets.rules_for(common.S(), on_mine) == []
    smp.remove(common.S())
    assert not rulesets.on_sample(common.S(), on_sample)  # no sample loaded: nothing is a sample
