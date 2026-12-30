"""For every browser test: nothing leaves this machine."""

import re

import pytest
from playwright.sync_api import Browser

HERE = re.compile(r'(?:https?|wss?)://(?:127\.0\.0\.1|localhost)[:/]|(?:data|blob|about):')
_new, _went_out = Browser.new_context, []


def _context(self, *args, **kwargs):
    ctx = _new(self, *args, **kwargs)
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
