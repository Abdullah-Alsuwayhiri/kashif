"""The check page of a rules file whose machine groups no log source has: an answer that is missing comes into view, ticks stay, and a group
that is added in another tab is in the list afterwards. It needs a data folder of its own or one where the names below are new."""

import os
import uuid

import pytest
from playwright.sync_api import expect, sync_playwright

KASHIF = os.environ.get('KASHIF_URL', 'http://127.0.0.1:8000')


@pytest.fixture(params=[(1280, 700), (390, 800)], ids=['desk', 'phone'])
def page(request):
    with sync_playwright() as p:
        browser = p.chromium.launch()
        width, height = request.param
        pg, broken = browser.new_page(viewport={'width': width, 'height': height}), []
        pg.on('pageerror', lambda e: broken.append(str(e)))
        yield pg
        browser.close()
    assert not broken, broken


def add_group(page, name):
    form = {'name': f'logs-{uuid.uuid4().hex[:6]}', 'quality': '2', 'sys-0-name': name, 'sys-0-platform': 'Windows'}
    made = page.request.post(
        KASHIF + '/datasources/new', headers={'Origin': KASHIF}, form={**form, 'ds': 'Process Creation'}
    )
    assert made.ok, made.text()[-400:]


def test_a_missing_answer_comes_into_view_and_a_new_group_is_in_the_list(page):
    mark = uuid.uuid4().hex[:5]
    first, late = f'linux servers {mark}', f'mail servers {mark}'
    add_group(page, first)
    names = [f'unknown {i} {mark}' for i in range(30)]
    rows = [f'Rule {i},T1059.001,2,{n}' for i, n in enumerate([*names, names[0]])]
    table = '\n'.join(['name,techniques,score,machine groups', *rows])
    page.goto(KASHIF + '/rules/upload')
    page.select_option('select[name=into]', '+new')
    page.fill('input[name=new_name]', f'groups-{mark}')
    page.set_input_files(
        '#rules-upload-form input[type=file]', {'name': 'r.csv', 'mimeType': 'text/csv', 'buffer': table.encode()}
    )
    page.click('#rules-upload-form button[type=submit]')
    asked = page.locator('#ask-names tbody tr')
    expect(asked).to_have_count(30)
    asked.first.locator('summary').click()
    expect(asked.first.locator('li')).to_have_count(2)

    box = lambda i, name: asked.nth(i).get_by_role('checkbox', name=name, exact=True)
    for i in range(30):
        if i != 15:
            box(i, first).check()
    page.evaluate('scrollTo(0, 0)')
    page.click('#rules-confirm')
    line = page.locator('#ask-names tr.missing')
    expect(line).to_have_count(1)
    expect(line).to_contain_text(names[15])
    expect(line.get_by_text('Pick at least one')).to_be_in_viewport()
    expect(page.locator('#ask-names input:checked')).to_have_count(29)

    with page.context.expect_page() as other:
        page.click('#add-group')
    add_group(other.value, late)
    other.value.close()
    page.bring_to_front()
    if not box(15, late).count():  # a browser without a window tells the page nothing about its tabs
        with page.expect_navigation():
            page.evaluate("dispatchEvent(new Event('focus'))")
    expect(page.locator('#ask-names input:checked')).to_have_count(29)
    box(15, late).check()
    page.reload()  # the page has an address of its own
    expect(asked).to_have_count(30)
    for i in range(30):
        box(i, late if i == 15 else first).check()
    page.click('#rules-confirm')
    expect(page.locator('#saved-rule')).to_contain_text('31 added')
    page.goto(f'{KASHIF}/rules?set=groups-{mark}&q=Rule 15')
    expect(page.locator('#rules-table td.applies-col').first).to_have_text(late)
