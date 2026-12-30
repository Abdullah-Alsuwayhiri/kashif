"""The other reports in a real browser: make one, read it, print it, delete it and take it back; plugins in Settings. Needs a data folder with
a map or an assessment (the demo data). Works with the plugins that come with Kashif."""

import os
import re

import pytest
from playwright.sync_api import expect, sync_playwright

KASHIF = os.environ.get('KASHIF_URL', 'http://127.0.0.1:8000')


@pytest.fixture(params=[1280, 360], ids=['wide', 'phone'])
def page(request):
    with sync_playwright() as p:
        browser = p.chromium.launch()
        pg, broken = browser.new_page(viewport={'width': request.param, 'height': 900}), []
        pg.on('pageerror', lambda e: broken.append(str(e)))
        pg.add_init_script('window.print = () => {}')
        yield pg
        browser.close()
    assert not broken, broken


def fits(page):
    page.wait_for_load_state()  # after a click: before the styles are there every page is too wide
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), page.url


def test_make_read_print_delete_restore(page):
    page.goto(KASHIF + '/reports')
    page.click('text=New report')
    page.click('a[href="/other-reports/environment-report"]')
    fits(page)
    page.click('main button.go')
    page.wait_for_url('**/other-reports/results/**', timeout=60_000)
    at = page.url
    expect(page.locator('h1')).to_contain_text('Environment report')
    fits(page)
    expect(page.locator('#t-start tbody tr').first).to_be_visible()
    page.locator('#t-start a').first.click()
    assert '/other-reports/' not in page.url
    page.goto(at)
    with page.expect_download() as d:
        page.click('#part-all summary')
        page.click('text=/Download table \\(CSV, \\d+ rows\\)/')
    assert d.value.suggested_filename == 'all-techniques.csv'
    # what stands after the first page is closed until somebody opens it
    expect(page.locator('#t-no_rule')).to_be_hidden()
    page.click('#part-no_rule summary')
    expect(page.locator('#t-no_rule')).to_be_visible()
    page.goto(at + '/print')
    expect(page.locator('#printbar')).to_be_visible()
    page.goto(at)
    page.click('#result-tools .row-menu summary')
    page.click('#result-tools .danger-link')
    page.click('main button.danger')
    page.goto(KASHIF + '/trash')
    page.locator('tr', has_text='Environment report').first.locator('text=Restore').click()
    assert page.url == at


def test_plugins_in_settings(page):
    page.goto(KASHIF + '/settings')
    card = page.locator('#programs')
    row = card.locator('tr', has_text='Data check')
    row.locator('text=Turn off').click()
    page.goto(KASHIF + '/reports/new')
    expect(page.locator('a[href="/other-reports/data-check"]')).to_have_count(0)
    page.goto(KASHIF + '/settings')
    row.locator('text=Turn on').click()
    page.goto(KASHIF + '/reports/new')
    expect(page.locator('a[href="/other-reports/data-check"]')).to_have_count(1)
    # plugins of others: the browser sends the Origin the switch asks for
    page.goto(KASHIF + '/settings')
    expect(card).to_contain_text('It does not protect against a plugin that was written to do harm.')
    if card.locator('#programs-switch >> text=Turn off').count():  # an earlier test left it on
        card.locator('#programs-switch button').click()
    expect(card.locator('#programs-switch')).to_contain_text(re.compile('State: off'))
    card.locator('#programs-switch button').click()
    expect(card.locator('#programs-switch')).to_contain_text(re.compile('State: on'))
    fits(page)
    card.locator('#programs-switch button').click()
    expect(card.locator('#programs-switch')).to_contain_text(re.compile('State: off'))
