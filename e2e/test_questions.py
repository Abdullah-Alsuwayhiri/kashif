"""The questions "which ways does your rule cover?" with the keyboard: every key does what a button does. It needs a data folder of its own."""

import os
import re
import uuid

import pytest
from playwright.sync_api import expect, sync_playwright

KASHIF = os.environ.get('KASHIF_URL', 'http://127.0.0.1:8000')


@pytest.fixture()
def page():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        pg, broken = browser.new_page(viewport={'width': 1280, 'height': 900}), []
        pg.on('pageerror', lambda e: broken.append(str(e)))
        yield pg
        browser.close()
    assert not broken, broken


@pytest.fixture()
def name(page):
    """A new rule set with three rules for three techniques with several ways."""
    name = 'keys-' + uuid.uuid4().hex[:6]
    page.goto(KASHIF + '/rules/upload')
    page.select_option('select[name=into]', '+new')
    page.fill('input[name=new_name]', name)
    table = 'name,tool,techniques,score\nOne,SIEM,T1059.001,2\nTwo,EDR,T1053.005,3\nThree,EDR,T1543.003,1\n'
    file = {'name': 'r.csv', 'mimeType': 'text/csv', 'buffer': table.encode()}
    page.set_input_files('#rules-upload-form input[type=file]', file)
    page.click('#rules-upload-form button[type=submit]')
    page.click('#rules-confirm')
    return name


def test_the_keys_do_what_the_buttons_do(page, name):
    page.goto(f'{KASHIF}/rules/review?set={name}&t=T1059.001&step=ways')
    rule, save = page.locator('#rv-rule'), page.locator('#rv-save')
    ways = page.locator('.rv-way')
    n = ways.count()
    for key in ('Y', 'N'):
        expect(ways.first.locator(f'kbd:text-is("{key}")')).to_be_visible()
    for key, button in (('U', '#rv-owner'), ('J', '#rv-skip')):
        expect(page.locator(f'{button} kbd')).to_have_text(key)
    expect(rule).to_have_text('SIEM: One')
    with page.expect_navigation():
        page.keyboard.press('k')  # the one before, nothing saved
    assert 't=T1059.001' not in page.url
    page.goto(f'{KASHIF}/rules/review?set={name}&t=T1059.001&step=ways')
    with page.expect_navigation():
        page.keyboard.press('j')  # the next one, nothing saved
    assert 't=T1059.001' not in page.url
    page.goto(f'{KASHIF}/rules/review?set={name}&t=T1059.001&step=ways')
    expect(save).to_be_disabled()
    page.keyboard.press('y')
    expect(ways.nth(0).locator('.rv-yn input[value="1"]')).to_be_checked()
    expect(ways.nth(1)).to_have_class('rv-way now')
    for _ in range(n - 1):
        page.keyboard.press('n')
    expect(page.locator('.rv-yn input[value="0"]:checked')).to_have_count(n - 1)
    expect(save).to_be_enabled()
    expect(page.locator('#rv-will')).to_contain_text(f'After saving: 1/{n} ways')
    page.keyboard.press('Enter')
    expect(page.locator('#rv-strip')).to_contain_text(re.compile(r'1\s*/\s*3'))
    # not my rule
    page.goto(f'{KASHIF}/rules/review?set={name}&t=T1543.003&step=ways')
    page.keyboard.press('u')
    expect(page.locator('.rv-flash')).to_contain_text('1 question waits for the owner of the rule')
    page.goto(f'{KASHIF}/rules?set={name}&tab=owner')
    expect(page.locator('#rules-table tbody tr')).to_have_count(1)
    expect(page.locator('#rules-table')).to_contain_text('Waiting for the owner')
    with page.expect_download() as d:
        page.click('#owner-download')
    assert d.value.suggested_filename.startswith(f'questions-{name}-')


def test_a_letter_typed_into_a_field_is_no_answer(page, name):
    page.goto(f'{KASHIF}/rules/review?set={name}&t=T1059.001&step=ways')
    page.locator('.rv-more summary').first.click()
    page.locator('.rv-more input[type=text]').first.fill('')
    page.locator('.rv-more input[type=text]').first.press_sequentially('yny u')
    expect(page.locator('.rv-yn input:checked')).to_have_count(0)


def test_a_phone_shows_the_question_without_a_sideways_scroll(page, name):
    page.set_viewport_size({'width': 360, 'height': 740})
    page.goto(f'{KASHIF}/rules/review?set={name}&t=T1053.005&step=ways')
    assert page.evaluate('document.documentElement.scrollWidth') <= 360
