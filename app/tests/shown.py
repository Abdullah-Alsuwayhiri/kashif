"""Reads numbers from a page by their name (data-k), never by their place: a page may change its look, the number may not.

data-k names what is shown ("avg_visibility"), data-t what it belongs to (a technique, a rule, a log source)."""

import html
import re
from html.parser import HTMLParser

VOID = {'area', 'br', 'col', 'hr', 'img', 'input', 'link', 'meta', 'source', 'wbr'}


class _Names(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.open = []  # every open element: [tag, id, texts it still collects or None]
        self.found = []  # (name, belongs to, ids of the elements around it, text parts)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in VOID:
            return
        parts = None
        if a.get('data-k'):
            parts = []
            around = {i for _, i, _ in self.open if i} | {a.get('id')}
            self.found.append((a['data-k'], a.get('data-t') or '', around, parts))
        self.open.append((tag, a.get('id'), parts))

    def handle_endtag(self, tag):
        for i in range(len(self.open) - 1, -1, -1):
            if self.open[i][0] == tag:
                del self.open[i:]
                return

    def handle_data(self, data):
        for _, _, parts in self.open:
            if parts is not None:
                parts.append(data)


def every(page, within=''):
    """[(name, belongs to, text)] in the order of the page; within = the id of an element."""
    p = _Names()
    p.feed(page if isinstance(page, str) else page.text)
    clean = lambda parts: ' '.join(''.join(parts).replace('\u00ad', '').split())
    return [(k, t, clean(parts)) for k, t, around, parts in p.found if not within or within in around]


def said(page):
    """The words of a page or a piece of it, without the tags: a sentence stays one when a number in it has a name."""
    page = page if isinstance(page, str) else page.text
    return ' '.join(html.unescape(re.sub(r'<[^>]*>', '', page)).split())


def all_of(page, name, of='', within=''):
    return [text for k, t, text in every(page, within) if k == name and (not of or t == of)]


def shown(page, name, of='', within=''):
    """The one value a page shows under this name; it fails when the name is missing or two places differ."""
    texts = all_of(page, name, of, within)
    assert texts, f'the page shows no {name} {of}'
    assert len(set(texts)) == 1, f'{name} {of}: {texts}'
    return texts[0]


def table(page, name, within=''):
    """{what it belongs to: text} of one name."""
    return {t: text for k, t, text in every(page, within) if k == name}
