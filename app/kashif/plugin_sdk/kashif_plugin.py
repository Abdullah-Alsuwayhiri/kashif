"""A helper for plugin authors: one file, standard library only. Kashif puts it on the path of every plugin.

    import kashif_plugin as k

    def report(params, data):
        rows = [{'t': tid} for r in data['rules']['sets'][0]['rules'] for tid in r['techniques']]
        return k.answer('My rules', [k.section('all', 'All of them', k.table('t', [('t', 'Technique', 'technique')], rows))])

    k.run(report)

What each part of the answer may hold: docs/PLUGIN_INTERFACE.md. What is in the data: docs/PLUGIN_DATA.md."""

import json
import os


class No(Exception):
    """raise No('Choose log sources that have a map.') - the person sees this sentence in place of a report."""


class _Data(dict):
    """The parts of the data. A part that was not given raises KeyError with a sentence."""

    def __missing__(self, name):
        raise KeyError(f'The part "{name}" was not given to this plugin. Is it in "reads" in manifest.json?')


def run(report):
    """Read the request and the data, call report(params, data), write its answer."""
    try:
        doc = report(_read('in/request.json')['params'], _parts())
    except No as e:
        doc = {'error': str(e)}
    with open(os.path.join('out', 'response.json'), 'w', encoding='utf-8') as f:
        json.dump(doc, f, ensure_ascii=False)


def _read(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def _parts():
    folder = os.path.join('in', 'data')
    return _Data({name[: -len('.json')]: _read(os.path.join(folder, name)) for name in sorted(os.listdir(folder))})


# ---- the parts of an answer
def answer(title, sections, downloads=()):
    """downloads: [(file name, id of a table)]"""
    files = [{'name': name, 'format': 'csv', 'table': table_id} for name, table_id in downloads]
    return {'interface': '1.0', 'title': title, 'sections': list(sections), 'proposals': [], 'downloads': files}


def section(section_id, title, *blocks, new_page=False, closed=False):
    return {'id': section_id, 'title': title, 'blocks': list(blocks), 'new_page': new_page, 'closed': closed}


def text(words):
    return {'type': 'text', 'text': words}


def note(words, level='info', **more):
    """level: info or warning. more: opens = the id of a section, action = calculate, scores or review."""
    return {'type': 'note', 'level': level, 'text': words, **more}


def bullets(items):
    return {'type': 'list', 'items': list(items)}


def table(table_id, columns, rows, show='open', print_rows=5000):
    """columns: [(key, title, kind)]. show: open, closed (opens with a click) or download (only the file).
    print_rows: how many rows go on paper; Kashif says how many are left out."""
    heads = [{'key': key, 'title': title, 'kind': kind} for key, title, kind in columns]
    return {
        'type': 'table',
        'id': table_id,
        'columns': heads,
        'rows': list(rows),
        'show': show,
        'print_rows': print_rows,
    }


def rows_of(label, table_id):
    """A number that Kashif counts: the rows of a table."""
    return {'type': 'figure', 'label': label, 'count_rows_of': table_id}


def figure(label, value, source):
    """A whole number you counted. source = one sentence that says what you counted."""
    return {'type': 'figure', 'label': label, 'value': value, 'source': source}
