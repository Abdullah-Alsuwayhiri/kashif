"""The map on Home in a browser: with the mouse, with the keyboard, on a phone, and the table that says the same.

It makes a set of log sources of its own and moves it to the Trash at the end."""

import os
import re
import time

import pytest
from playwright.sync_api import expect, sync_playwright

KASHIF = os.environ['KASHIF_URL']
NAME = f'e2e-map-{int(time.time())}'
FORM = {
    'name': NAME,
    'quality': '3',
    'sys-0-name': 'workstations',
    'sys-0-platform': 'Windows',
    'ds': 'Process Creation',
}
FOCUS = 'document.activeElement.dataset.t'


@pytest.fixture(scope='module')
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(extra_http_headers={'Origin': KASHIF})
        assert ctx.request.post(f'{KASHIF}/datasources/new', form=FORM).ok
        assert ctx.request.post(f'{KASHIF}/map/calculate', form={'logs': NAME}).ok
        page = ctx.new_page()
        page.goto(KASHIF)
        expect(page.locator('#map-running')).to_have_count(0, timeout=180000)
        expect(page.locator('#map-table')).to_be_visible(timeout=180000)
        yield b
        ctx.request.post(f'{KASHIF}/items/datasources/{NAME}/delete')
        b.close()


@pytest.fixture(params=[1300, 390])
def page(browser, request):
    ctx = browser.new_context(viewport={'width': request.param, 'height': 900}, reduced_motion='reduce')
    pg, broken = ctx.new_page(), []
    pg.on('pageerror', lambda e: broken.append(str(e)))
    pg.goto(KASHIF)
    yield pg
    ctx.close()
    assert not broken, broken


def test_search_by_id_and_by_name(page):
    read, box, find = page.locator('#map-found'), page.locator('#map-tip'), page.locator('#map-find')
    page.keyboard.press('/')
    expect(find).to_be_focused()
    expect(find).to_have_value('')
    page.keyboard.type('T1053.005')
    expect(page.locator('#map .hit')).to_have_count(3)
    expect(read).to_have_text(re.compile('1 technique.*3 squares'))
    page.keyboard.press('Enter')
    assert page.evaluate(FOCUS) == 'T1053.005'
    expect(box).to_contain_text('Scheduled Task T1053.005')
    expect(box).to_contain_text('Execution, Persistence, Privilege Escalation')
    expect(page.locator('#map .twin')).to_have_count(3)
    find.fill('powersh')
    expect(page.locator('#map .hit[data-t="T1059.001"]')).to_have_count(1)
    find.fill('nothing has this name')
    expect(read).to_have_text('No match')
    find.press('Escape')
    expect(page.locator('#map.seek')).to_have_count(0)


def test_one_tab_stop_per_tactic_and_the_arrow_keys(page):
    tactics = page.locator('#map .sq').count()
    expect(page.locator('#map .sq > [tabindex="0"]')).to_have_count(tactics)
    first = page.locator('#map .sq').first.locator('> *')
    first.nth(0).focus()
    ids = first.evaluate_all('x => x.map(y => y.dataset.t)')
    page.keyboard.press('ArrowRight')
    assert page.evaluate(FOCUS) == ids[1]
    page.keyboard.press('ArrowLeft')
    page.keyboard.press('ArrowDown')
    above, below = (
        first.nth(0).bounding_box(),
        page.evaluate('(r => ({x: r.x, y: r.y}))(document.activeElement.getBoundingClientRect())'),
    )
    assert abs(above['x'] - below['x']) < 2 and below['y'] > above['y'] + 5, 'the square under it'
    page.keyboard.press('End')
    assert page.evaluate(FOCUS) == ids[-1]
    page.keyboard.press('Tab')
    second = page.locator('#map .sq').nth(1).locator('> *').first.get_attribute('data-t')
    assert page.evaluate(FOCUS) == second, 'one Tab leaves the tactic'
    expect(page.locator('#map .sq > [tabindex="0"]')).to_have_count(tactics)


def test_pointing_reads_the_square_and_a_click_opens_its_line(page):
    one = page.locator('#map [data-t="T1059.001"]').first
    one.hover()
    expect(page.locator('#map-tip')).to_contain_text('PowerShell T1059.001')
    before = page.locator('#map').bounding_box()['height']
    one.click()
    expect(page.locator('tr#T1059\\.001')).to_be_in_viewport()
    expect(page.locator('tr#T1059\\.001')).to_contain_text('PowerShell')
    assert before > 0


def test_the_box_floats_beside_the_square_and_nothing_moves(page):
    """Over ten squares: the box is there, does not cover its square, stays on the screen, and the map stays where it is."""
    where = "() => [...document.querySelectorAll('#map .sq > *')].map(x => (r => [r.x + scrollX, r.y + scrollY])(x.getBoundingClientRect()))"
    before, high = page.evaluate(where), page.evaluate('document.documentElement.scrollHeight')
    squares = page.locator('#map .sq > *')
    n = squares.count()
    for i in range(10):
        one = squares.nth(i * n // 10)
        one.scroll_into_view_if_needed()
        one.hover()
        expect(page.locator('#map-tip')).to_contain_text(one.get_attribute('data-t'))
        box, sq, view = page.locator('#map-tip').bounding_box(), one.bounding_box(), page.viewport_size
        assert (
            box['x'] >= 0
            and box['y'] >= 0
            and box['x'] + box['width'] <= view['width']
            and box['y'] + box['height'] <= view['height']
        )
        beside = box['x'] >= sq['x'] + sq['width'] or box['x'] + box['width'] <= sq['x']
        assert (
            beside or box['y'] >= sq['y'] + sq['height'] or box['y'] + box['height'] <= sq['y']
        ), 'the box covers its square'
        assert (
            page.evaluate(where) == before and page.evaluate('document.documentElement.scrollHeight') == high
        ), 'the page moved'
    page.keyboard.press('Escape')
    expect(page.locator('#map-tip')).to_be_hidden()


def test_the_table_says_what_the_map_says(page):
    look = page.evaluate(
        "() => Object.fromEntries([...document.querySelectorAll('#map [data-t]')].map(x => [x.dataset.t, x.className[1]]))"
    )
    page.click('#map-table')
    page.wait_for_load_state()
    table = page.evaluate(
        "() => Object.fromEntries([...document.querySelectorAll('#techniques tbody tr')].map(r => [r.id, r.querySelector('.chip').textContent.trim()[0]]))"
    )
    assert look == table and len(look) > 400
    page.fill('#filter [name=q]', 'powershell')
    page.click('#filter button')
    expect(page.locator('#n-shown')).to_contain_text(re.compile(r'^Shown: [1-9] of \d+'))


def test_no_sideways_scroll(page):
    for url in (page.url, page.locator('#map-table').get_attribute('href')):
        page.goto(url if url.startswith('http') else KASHIF + url)
        assert page.evaluate('document.documentElement.scrollWidth - innerWidth') <= 0, url
