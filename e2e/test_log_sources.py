"""Adding log sources the short way, in a real browser: machines, products, one press. It needs a data folder of its own."""

import os
import re
import uuid

import httpx
import pytest
from playwright.sync_api import expect, sync_playwright
from ruamel.yaml import YAML

KASHIF = os.environ.get('KASHIF_URL', 'http://127.0.0.1:8000')
NAME = 'short-' + uuid.uuid4().hex[:6]


@pytest.fixture()
def page():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        pg, broken = browser.new_page(viewport={'width': 1280, 'height': 900}), []
        pg.on('pageerror', lambda e: broken.append(str(e)))
        yield pg
        browser.close()
    assert not broken, broken


def controls(page):
    """How many things of the page itself can be pressed or typed in, without the frame and without what is folded away."""
    return (
        page.locator('main')
        .locator('button:visible, input:visible, a:visible, summary:visible, select:visible')
        .count()
    )


def test_two_questions_and_one_press(page):
    page.goto(KASHIF + '/datasources/new')
    expect(page.locator('[data-product]:visible')).to_have_count(0)
    start = controls(page)
    page.click('[data-suggest-name=workstations]')
    expect(page.locator('[data-suggest-name=workstations]')).to_have_attribute('aria-pressed', 'true')
    shown = page.locator('[data-product]:visible').count()
    print(f'\ncontrols: {start} at first, {controls(page)} with workstations ({shown} products)')
    expect(page.locator('input[name=preset][value="auditd:SYSCALL"]')).to_be_hidden()
    page.click('[data-suggest-name=servers]')
    expect(page.locator('input[name=preset][value="auditd:SYSCALL"]')).to_be_visible()

    sysmon = page.locator('[data-product]', has=page.locator('input[value="WinEventLog:Sysmon"]'))
    sysmon.locator('label').first.click()
    expect(page.locator('#sum-kinds')).to_have_text('19')
    sysmon.locator('summary').click()
    sysmon.locator('[data-kind="Driver Load"]').uncheck()
    expect(page.locator('#sum-kinds')).to_have_text('18')
    page.click('#own-products > summary')
    page.click('[data-own-product="CrowdStrike Falcon"]')
    expect(page.locator('[data-own-kind]:checked')).to_have_count(0)
    page.check('[data-own-kind="Process Creation"]')
    page.fill('#ds-name', NAME)
    page.click('button[name=light]')
    page.wait_for_url(KASHIF + '/')
    expect(page.locator('[data-k=well]').first).to_have_text(re.compile(r'^\d+$'), timeout=240_000)

    doc = YAML(typ='safe').load(httpx.get(f'{KASHIF}/datasources/{NAME}/download').text)
    by = {d['data_source_name']: d['data_source'][0] for d in doc['data_sources']}
    assert len(by) == 18 and 'Driver Load' not in by
    assert by['Process Creation']['products'] == ['WinEventLog:Sysmon', 'CrowdStrike Falcon']


def test_a_second_press_takes_a_group_out_and_its_products_go_with_it(page):
    page.goto(KASHIF + '/datasources/new')
    for _ in range(2):
        page.click('[data-suggest-name=workstations]')
    expect(page.locator('[data-sys]')).to_have_count(0)
    page.click('[data-suggest-name=network]')
    expect(page.locator('input[name=preset][value="networkdevice:syslog"]')).to_be_visible()
    expect(page.locator('input[name=preset][value="WinEventLog:Security"]')).to_be_hidden()
    page.click('#all-products')
    expect(page.locator('input[name=preset][value="WinEventLog:Security"]')).to_be_disabled()


def test_review_all_rows_in_one_press(page):
    page.goto(f'{KASHIF}/datasources/{NAME}')
    expect(page.locator('[data-k=not_reviewed]')).to_have_text('18')
    page.click('#keep-all summary')
    expect(page.locator('#keep-all')).to_contain_text('Mark 18 logs as reviewed?')
    page.click('#keep-all [data-close]')
    expect(page.locator('#keep-all button[value=all]')).to_be_hidden()
    page.click('#keep-all summary')
    page.click('#keep-all button[value=all]')
    expect(page.locator('[data-k=not_reviewed]')).to_have_text('0')
    expect(page.locator('#old-numbers')).to_contain_text('Outdated')
    page.click('#old-numbers button')
    expect(page.locator('[data-k=well]').first).to_have_text(re.compile(r'^\d+$'), timeout=240_000)


def test_upload_a_filled_file_and_undo_it(page):
    """Out as Excel is tested without a browser; here: a CSV file into a set that is there, its preview on a phone, save, undo."""
    name = f'excel-{uuid.uuid4().hex[:6]}'
    page.goto(f'{KASHIF}/datasources/upload')
    head = (
        'Log,Machine group,Product,Device completeness,Data field completeness,Timeliness,Consistency,Retention,Note\n'
    )
    row = lambda five, log='Process Creation': f'{log},laptops,Sysmon,{five},\n'
    file = lambda text: {'name': 'logs.csv', 'mimeType': 'text/csv', 'buffer': (head + text).encode()}
    page.fill('#into-new input', name)
    page.set_input_files('#ds-upload-form input[type=file]', file(row('3,3,3,3,3')))
    page.click('#ds-upload-form button[type=submit]')
    expect(page.locator('main')).to_contain_text('Added')
    page.click('#excel-save')
    page.click('#item-actions > summary')
    page.click('#excel-in')
    expect(page.locator('#into')).to_have_value(name)
    expect(page.locator('#into-new')).to_be_hidden()
    page.set_viewport_size({'width': 360, 'height': 800})
    page.set_input_files(
        '#ds-upload-form input[type=file]', file(row('5,3,3,3,3') + row('3,3,3,3,3', 'Proces Creation'))
    )
    page.click('#ds-upload-form button[type=submit]')
    expect(page.locator('#changed')).to_contain_text('Device completeness: 3 → 5')
    expect(page.locator('#wrong')).to_contain_text('Did you mean “Process Creation”?')
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
    page.click('#excel-save')
    expect(page.locator('#saved-box')).to_contain_text('device completeness 3 -> 5')
    page.click('#ds-undo button')
    expect(page.locator('#saved-box')).to_contain_text('✓ Restored')
