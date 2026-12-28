"""The first-time guide in a browser: it opens once, explains the points one by one, works with the keyboard, and can be opened again."""

import os
import time

import pytest
from playwright.sync_api import expect, sync_playwright

KASHIF = os.environ['KASHIF_URL']


@pytest.fixture(params=['light', 'dark'])
def page(request):
    with sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context(viewport={'width': 1300, 'height': 850}, reduced_motion='reduce', guide=True)
        ctx.add_init_script(f"localStorage.setItem('kashif-theme', '{request.param}')")
        ctx.theme = request.param
        pg = ctx.new_page()
        broken = []
        pg.on('pageerror', lambda e: broken.append(str(e)))
        yield pg
        b.close()
        assert not broken, broken


def test_it_opens_once_and_goes_point_by_point(page):
    page.goto(KASHIF + '/datasources/new')
    box, lit = page.locator('#guide'), page.locator('.gd-lit')
    expect(box).to_be_visible()
    expect(page.get_by_role('dialog', name='Log sources')).to_be_visible()  # it has a name for a screen reader
    expect(lit).to_be_hidden()
    picture = page.locator('.gd-page img:visible')
    expect(picture).to_have_count(1)
    assert f'logs-{page.context.theme}' in picture.get_attribute('src')
    assert page.evaluate("getComputedStyle(document.querySelector('.gd-lit')).transitionDuration") == '0s'
    for n in (1, 2, 3):
        page.keyboard.press('Enter')
        expect(page.locator('.gd-say p:visible')).to_contain_text(f'{n} of 3')
        view, at = page.locator('.gd-view').bounding_box(), lit.bounding_box()
        assert view['y'] - 1 <= at['y'] < view['y'] + view['height'], 'the point is in sight'
    page.keyboard.press('ArrowLeft')
    expect(page.locator('.gd-say p:visible')).to_contain_text('2 of 3')
    page.keyboard.press('ArrowRight')
    page.keyboard.press('Enter')
    expect(box).to_be_hidden()
    page.reload()
    expect(box).to_be_hidden()
    page.get_by_role('button', name='How this page works').click()
    expect(box).to_be_visible()
    page.keyboard.press('Escape')
    expect(box).to_be_hidden()
    assert page.evaluate("document.activeElement.matches('.gd-open')")


def test_a_click_outside_does_not_close_it_and_the_keys_still_work(page):
    page.goto(KASHIF + '/rules')
    page.mouse.click(5, 5)
    expect(page.locator('#guide')).to_be_visible()
    page.keyboard.press('Enter')
    expect(page.locator('.gd-say p:visible')).to_contain_text('1 of 3')


def test_the_tick_is_empty_and_counts_for_one_page_only(page):
    for path in ('/rules', '/datasources/new'):
        page.goto(KASHIF + path)
        expect(page.locator('#guide')).to_be_visible()
        expect(page.locator('#gd-never')).not_to_be_checked()
        page.check('#gd-never')
        page.keyboard.press('Escape')
        page.evaluate('sessionStorage.clear()')
        page.reload()
        expect(page.locator('#guide')).to_be_hidden()


def test_help_with_a_score_opens_only_when_asked_for(page):
    page.goto(KASHIF + '/rules/add')
    box = page.locator('#score-detection')
    expect(box).to_be_hidden()
    page.locator('[data-score-help=detection]').focus()
    page.keyboard.press('Enter')
    expect(page.get_by_role('dialog', name='How good is your detection of this attack?')).to_be_visible()
    page.mouse.click(5, 5)
    expect(box).to_be_visible()
    page.keyboard.press('Escape')
    expect(box).to_be_hidden()
    assert page.evaluate("document.activeElement.matches('[data-score-help]')")


def test_without_the_tick_it_comes_back_the_next_time_the_browser_is_opened(page):
    page.goto(KASHIF + '/rules')
    page.click('#guide [data-gd=close]')
    page.reload()
    expect(page.locator('#guide')).to_be_hidden()  # not on every page
    page.evaluate('sessionStorage.clear()')
    page.reload()
    expect(page.locator('#guide')).to_be_visible()


def test_the_keys_of_the_page_do_nothing_behind_the_window(page):
    name = f'e2e-guide-{int(time.time())}'
    page.goto(KASHIF + '/rules')
    page.keyboard.press('Escape')
    page.fill('#rules-new input[name=name]', name)
    page.click('#rules-new button')
    page.goto(f'{KASHIF}/rules/add?set={name}')
    page.fill('#rule-form input[name=name]', 'Dump of LSASS')
    page.fill('#rule-form input[name=techniques]', 'T1003.001')
    page.select_option('#score', '3')
    page.click('#rule-form button[type=submit]')
    page.goto(f'{KASHIF}/rules/review?set={name}')
    expect(page.locator('#guide')).to_be_visible()
    page.keyboard.press('y')
    expect(page.locator('#rv-quick input:checked')).to_have_count(0)
    page.keyboard.press('Escape')
    page.keyboard.press('y')
    expect(page.locator('#rv-quick input:checked')).to_have_count(1)
    page.goto(f'{KASHIF}/items/rules/{name}/delete')
    page.click('#delete-form button[type=submit]')


def test_the_detection_score_of_the_rules_table_opens_its_window(page):
    name = f'e2e-score-{int(time.time())}'
    page.goto(KASHIF + '/rules')
    page.keyboard.press('Escape')
    page.fill('#rules-new input[name=name]', name)
    page.click('#rules-new button')
    page.goto(f'{KASHIF}/rules/add?set={name}')
    page.fill('#rule-form input[name=name]', 'Dump of LSASS')
    page.fill('#rule-form input[name=techniques]', 'T1003.001')
    page.select_option('#score', '3')
    page.click('#rule-form button[type=submit]')
    page.locator('#rules-table th [data-score-help=detection]').click()
    box = page.get_by_role('dialog', name='How good is your detection of this attack?')
    expect(box).to_be_visible()
    box.locator('.gd-more summary').click()
    expect(box).to_contain_text('A simple signature: one known file name')
    expect(box.get_by_role('button', name='Close').last).to_be_in_viewport()
    page.keyboard.press('Escape')
    expect(box).to_be_hidden()
    page.goto(f'{KASHIF}/items/rules/{name}/delete')
    page.click('#delete-form button[type=submit]')


def test_the_list_of_log_sources_offers_the_guide_and_does_not_open_it(page):
    page.goto(KASHIF + '/datasources')
    box = page.locator('#guide')
    expect(box).to_be_hidden()
    page.get_by_role('button', name='Help with log sources').click()
    expect(box).to_be_visible()
    expect(box).to_contain_text('Set up my log sources')
    expect(page.locator('#gd-never')).to_be_hidden()
    page.keyboard.press('Escape')
    page.goto(KASHIF + '/datasources/new')
    expect(box).to_be_visible()  # that page still opens it by itself the first time


@pytest.mark.parametrize('touch', [False, True])
def test_a_short_question_mark_shows_its_text_with_a_click_a_key_and_a_finger(page, touch):
    ctx = page.context.browser.new_context(
        viewport={'width': 1024 if touch else 1300, 'height': 768}, has_touch=touch, is_mobile=touch
    )
    pg = ctx.new_page()
    pg.goto(KASHIF + '/rules')
    mark, text = pg.locator('#rule-sets [data-tip]').first, pg.locator('.tip-text')
    use = mark.tap if touch else mark.click
    use()
    expect(text).to_have_text(mark.get_attribute('title'))
    at = text.bounding_box()
    assert at['x'] >= 0 and at['x'] + at['width'] <= pg.viewport_size['width'], 'all of it is on the screen'
    use()
    expect(text).to_be_hidden()
    if not touch:
        for key in ('Enter', 'Space'):
            mark.press(key)
            expect(text).to_be_visible()
            pg.keyboard.press('Escape')
            expect(text).to_be_hidden()
        mark.click()
        pg.mouse.click(5, 400)
        expect(text).to_be_hidden()
    ctx.close()
