"""For every browser test: the first-time guide was seen already (test_guide_window.py is about it), and nothing leaves this machine."""

import re

import pytest
from playwright.sync_api import Browser

GUIDES = ('logs', 'rules', 'questions', 'yesno', 'detection')
SEEN = f'{list(GUIDES)}.forEach(k => localStorage.setItem("kashif-help-" + k, "1"))'
HERE = re.compile(r'(?:https?|wss?)://(?:127\.0\.0\.1|localhost)[:/]|(?:data|blob|about):')
_new, _went_out = Browser.new_context, []


def _context(self, *args, guide=False, **kwargs):
    ctx = _new(self, *args, **kwargs)
    if not guide:
        ctx.add_init_script(f'try {{ {SEEN} }} catch (e) {{}}')
    note = lambda url: HERE.match(url) or url in _went_out or _went_out.append(url)
    ctx.on('response', lambda r: note(r.url))
    # the Editor and Navigator are unchanged, and the policy their server sends stops what they ask for; Kashif's pages ask for nothing
    ctx.on('requestfailed', lambda r: 'csp' in str(r.failure).lower() or note(r.url))
    return ctx


Browser.new_context = _context


@pytest.fixture(autouse=True)
def nothing_leaves_this_machine():
    _went_out.clear()
    yield
    assert not _went_out, f'a page asked for something on the internet: {_went_out[:5]}'
