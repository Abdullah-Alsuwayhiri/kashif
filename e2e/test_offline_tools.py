"""The Full edition's DeTT&CT Editor and ATT&CK Navigator: official files, and nothing loaded from outside."""

import hashlib
import os
import re

import httpx
import pytest
from playwright.sync_api import expect, sync_playwright

EDITOR = os.environ['EDITOR_URL']
NAVIGATOR = os.environ['NAVIGATOR_URL']
FILES = os.environ.get('EDITOR_FILES', os.path.join(os.path.dirname(__file__), '..', 'editor', 'FILES.sha256'))
SAMPLES = os.environ.get('SAMPLES', os.path.join(os.path.dirname(__file__), '..', 'samples'))
OUT = os.environ.get('E2E_OUT', '/tmp/out')


@pytest.fixture
def page():
    """A page that records every answer that came from another machine and every script error."""
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_context(viewport={'width': 1400, 'height': 900}, accept_downloads=True).new_page()
        own = (EDITOR, NAVIGATOR, 'data:', 'blob:')
        pg.outside, pg.broken = [], []
        pg.on('response', lambda r: r.url.startswith(own) or pg.outside.append(r.url))
        pg.on('pageerror', lambda e: pg.broken.append(str(e)))
        yield pg
        b.close()


def test_editor_files_are_byte_identical_to_dettect():
    """What the browser receives = the files of the pinned DeTT&CT commit (scripts/fetch_vendor.sh checks the list
    against the official checkout, the image build checks it again)."""
    listed = [line.split('  ', 1) for line in open(FILES).read().splitlines()]
    assert len(listed) == 30
    for want, name in listed:
        r = httpx.get(f'{EDITOR}/{name}', headers={'Accept-Encoding': 'identity'}, timeout=30)
        assert r.status_code == 200, name
        assert hashlib.sha256(r.content).hexdigest() == want, name


def test_editor_works_and_loads_nothing_from_outside(page):
    assert "default-src 'self'" in httpx.get(EDITOR + '/').headers['content-security-policy']
    page.goto(EDITOR + '/#/datasources')
    page.wait_for_selector('#dsFileReader', state='attached')
    page.set_input_files('#dsFileReader', os.path.join(SAMPLES, 'sample-datasources-email.yaml'))
    expect(page.locator('table tbody tr')).to_have_count(11)
    page.locator('table tbody tr').first.click()
    page.wait_for_timeout(1000)
    page.screenshot(path=os.path.join(OUT, 'o-editor.png'))
    with page.expect_download() as d:
        page.get_by_role('button', name=re.compile('Save YAML file')).first.click()
    assert 'data-source-administration' in open(d.value.path()).read()
    assert page.outside == [] and page.broken == []


def test_navigator_has_its_icons_and_loads_nothing_from_outside(page):
    page.goto(NAVIGATOR + '/')
    page.get_by_text('Create New Layer').first.click()
    page.get_by_role('button', name=re.compile('Enterprise', re.I)).first.click()
    expect(page.get_by_text('Phishing', exact=True).first).to_be_visible(timeout=120000)
    icon = page.locator('.material-symbols-outlined', has_text='more_vert').first
    expect(icon).to_be_visible()
    page.wait_for_function('document.fonts.check(\'24px "Material Symbols Outlined"\')')
    page.wait_for_timeout(500)
    page.screenshot(path=os.path.join(OUT, 'o-navigator.png'))
    assert icon.bounding_box()['width'] <= 30  # one icon, not the word "more_vert"
    assert page.outside == [] and page.broken == []
