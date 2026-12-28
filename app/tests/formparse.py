"""Read an HTML form the way a browser submits it (successful controls only).

Used to post a page's form back unchanged, so round-trip tests go through the real UI fields.
<template> content is ignored (browsers do not submit it).
"""

from html.parser import HTMLParser


class _FormParser(HTMLParser):
    def __init__(self, form_id):
        super().__init__(convert_charrefs=True)
        self.form_id = form_id
        self.in_form = False
        self.in_template = 0
        self.fields = []  # [(name, value)]
        self.inputs = []  # every input (for edits): dict(attrs)
        self._off = []  # open <fieldset>s: True = disabled, so nothing in it is submitted
        self._textarea = None
        self._select = None  # [name, first option value, chosen value or None]

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'template':
            self.in_template += 1
        if self.in_template:
            return
        if tag == 'form' and a.get('id') == self.form_id:
            self.in_form = True
            return
        if not self.in_form:
            return
        if tag == 'fieldset':
            self._off.append('disabled' in a)
        if any(self._off):
            return
        if tag == 'input':
            self.inputs.append(a)
            t = (a.get('type') or 'text').lower()
            if 'name' not in a or 'disabled' in a:
                return
            if t in ('checkbox', 'radio'):
                if 'checked' in a:
                    self.fields.append((a['name'], a.get('value', 'on')))
            elif t not in ('submit', 'button', 'file', 'reset'):
                self.fields.append((a['name'], a.get('value', '')))
        elif tag == 'textarea' and 'name' in a:
            self._textarea = [a['name'], '']
        elif tag == 'select' and 'name' in a and 'disabled' not in a:
            self._select = [a['name'], None, None]
        elif tag == 'option' and self._select is not None:
            if self._select[1] is None:
                self._select[1] = a.get('value', '')
            if 'selected' in a:
                self._select[2] = a.get('value', '')

    def handle_data(self, data):
        if self._textarea is not None and not self.in_template:
            self._textarea[1] += data

    def handle_endtag(self, tag):
        if tag == 'template':
            self.in_template -= 1
            return
        if self.in_template:
            return
        if tag == 'fieldset' and self._off:
            self._off.pop()
        if tag == 'textarea' and self._textarea is not None:
            v = self._textarea[1]
            if v.startswith('\n'):  # HTML drops one leading newline in <textarea>
                v = v[1:]
            self.fields.append((self._textarea[0], v))
            self._textarea = None
        elif tag == 'select' and self._select is not None:
            name, first, chosen = self._select
            self.fields.append((name, chosen if chosen is not None else (first or '')))
            self._select = None
        elif tag == 'form' and self.in_form:
            self.in_form = False


def form_fields(html, form_id):
    p = _FormParser(form_id)
    p.feed(html)
    return p.fields


def as_dict(fields):
    """[(k, v)] -> {k: v or [v, ...]} for httpx."""
    out = {}
    for k, v in fields:
        if k in out:
            out[k] = out[k] if isinstance(out[k], list) else [out[k]]
            out[k].append(v)
        else:
            out[k] = v
    return out


def set_field(fields, name, value):
    """Replace (or add) a single-valued field."""
    fields = [(k, v) for k, v in fields if k != name]
    fields.append((name, value))
    return fields


def set_multi(fields, name, values):
    fields = [(k, v) for k, v in fields if k != name]
    fields += [(name, v) for v in values]
    return fields
