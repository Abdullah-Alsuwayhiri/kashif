"""Home ("What do you want to do?"), navigation, recent work, first-run sample data, log-source cards,
and the "continue where you were" link."""

import html
import os
import re

from kashif.services import samples as smp
from kashif.services import wizard as wz
from kashif.web import common
from tests.conftest import SAMPLES

GOALS = ['goal-assess', 'goal-coverage', 'goal-logs', 'goal-rules', 'goal-reports', 'goal-sigma']


def text(r):
    return html.unescape(r.text)


def test_goal_cards_say_what_when_need_get(client):
    t = client.get('/').text
    assert re.findall(r'id="(goal-[a-z]+)"', t) == GOALS
    page = text(client.get('/'))
    for title in ['Am I ready for a specific threat?', 'What can my logs see?']:
        assert f'<span class="c-title">{title}</span>' in page
    assert (
        'Add your log sources' in page and 'Add your detection rules' in page
    )  # setup checklist instead of the setup cards
    assert 'Find Sigma rules for my gaps' in page and 'My reports' in page
    assert page.count('<dt>When</dt>') == 2 and page.count('<dt>You get</dt>') == 2  # the two main goals
    assert 'Nothing yet' in page and 'Try it with sample data' in page


def test_nav_and_advanced_menu(client):
    t = text(client.get('/'))
    nav = t[t.index('<nav') : t.index('</nav>')]
    groups = re.findall(r'<summary[^>]*>([^<]+)</summary>', nav)
    assert groups == ['My environment', 'Analyze', 'Results & tools', 'Expert tools']
    for url, label in [
        ('/datasources', 'Log sources'),
        ('/rules', 'Detection rules'),
        ('/assess', 'Threat assessment'),
        ('/coverage', 'Coverage'),
        ('/reports', 'Reports'),
        ('/sigma', 'Sigma suggestions'),
        ('/settings', 'Settings'),
    ]:
        assert re.search(rf'<a href="{url}"[^>]*>{label}', nav), label
    adv = nav[nav.index('Expert tools') :]
    for url in ['/threats', '/techniques', '/runs']:
        assert f'href="{url}"' in adv
    for url in [
        '/',
        '/assess',
        '/coverage',
        '/datasources',
        '/rules',
        '/sigma',
        '/reports',
        '/threats',
        '/techniques',
        '/runs',
    ]:
        assert client.get(url).status_code == 200, url
    assert re.search(r'<summary aria-current="page">My environment', client.get('/rules').text)
    assert 'Settings' in client.get('/settings').text and 'id="theme-card"' in client.get('/settings').text


def test_log_source_cards_and_upload_new(client, data_dir):
    t = text(client.get('/datasources'))
    for i in ('ds-scratch', 'ds-upload', 'ds-empty'):
        assert f'id="{i}"' in t
    assert 'No log sources yet' in t
    assert 'No log sources yet' in text(client.get('/datasources/edit'))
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
    assert '/datasources/email-logs' in t and 'Last change' in t and 'id="ds-files"' in t
    assert 'email-logs' in text(client.get('/datasources'))  # card state lists it
    r = client.post('/datasources/upload', files={'file': ('new.yaml', data)})
    assert r.status_code == 422 and 'reserved word' in text(r)


def test_continue_where_you_were(client):
    aid = wz.create(common.S(), 'T', {'kind': 'scenario', 'scenario': 'x'})
    then = f'/assess/{aid}/logs'
    r = client.get(f'/datasources/new?then={then}')
    assert 'id="then-banner"' in r.text and f'href="{then}"' in r.text
    assert 'id="then-banner"' in client.get('/datasources').text  # kept by cookie while setting up
    client.get(then)  # back in the wizard: banner gone
    assert 'id="then-banner"' not in client.get('/datasources').text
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
    assert 'Sample data – an example' in t and 'let you see' in t
    assert 'class="badge from-rules"' in client.get(f'/assess/{aid}/detection').text
    home = text(client.get('/'))
    assert 'Sample data is loaded' in home and 'Try it with sample data' not in home and 'sample</span>' in home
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
    assert 'Try it with sample data' in text(client.get('/'))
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
