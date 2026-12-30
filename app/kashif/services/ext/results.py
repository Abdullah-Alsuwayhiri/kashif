"""The kept answers of plugins: plugin-results/<plugin>/<result>/ with meta.json (what made it, from what, when) and response.json (the
checked answer with its values). Opening one draws what was kept and starts nothing. Like runs they are not part of the history of the data
folder; deleting goes through the Trash (storage/items.py), where the name of a result is "<plugin>.<result>"."""

import datetime as dt
import json
import os
import shutil
import tempfile
from collections.abc import Mapping

from ...config import Settings
from ...storage import items
from ...storage.store import DISPLAY_TZ
from . import data, manifest, permission, response, runner


def make(settings: Settings, plugin_id: str, form: Mapping[str, str], logs: str = '', rules: str = '') -> str:
    """Run the plugin and keep its answer; returns the name of the result. Stopped and manifest.Fault say why there is none."""
    e = permission.allowed(settings, plugin_id)
    m = e.plugin.manifest
    params, only = manifest.values(m, form), None
    if m.environment:
        only = _pair(settings, logs, rules)
        params[m.environment] = {'log_sources': only.logs, 'rules': only.rules}
    versions = data.versions(settings, e.reads, only)  # before the data: a change in between shows as a change
    parts = data.build(settings, e.reads, only)
    got = runner.run(e.plugin, params, parts, settings.data)
    try:
        answer = response.check(got.doc, settings.core, parts, params[m.environment] if m.environment else None)
    except response.Unusable as err:
        raise runner.Stopped('bad_response', f'“{m.name}” gave an answer Kashif cannot use: {err}') from err
    meta = {
        **{'plugin': m.id, 'name': m.name, 'version': m.version, 'hash': e.plugin.hash, 'title': answer['title']},
        **{'made': dt.datetime.now(dt.UTC).isoformat(timespec='seconds'), 'seconds': round(got.seconds, 1)},
        **{'params': params, 'environment': m.environment, 'source': only.source if only else ''},
        **{'reads': list(e.reads), 'versions': versions},
        'chosen': [
            {'label': p['label'], 'value': _said(p, params[p['name']])} for p in m.params if p['type'] in manifest.VALUE
        ],
    }
    return _keep(settings, m.id, meta, answer)


def _pair(settings: Settings, logs: str, rules: str) -> data.Pair:
    known = {(p.logs, p.rules): p for p in data.pairs(settings)}
    if (logs, rules) not in known:
        raise manifest.Fault('Choose log sources and a rule set.', 'bad_value')
    return known[logs, rules]


def _said(p: Mapping, value: object) -> str:
    if p['type'] == 'choice':
        return next(text for v, text in p['choices'] if v == value)
    return ('yes' if value else 'no') if p['type'] == 'flag' else str(value)


def _keep(settings: Settings, plugin_id: str, meta: dict, answer: dict) -> str:
    """Both files are written beside their place and moved there together."""
    root = settings.plugin_results
    os.makedirs(os.path.join(root, plugin_id), exist_ok=True)
    ignore = os.path.join(root, '.gitignore')
    if not os.path.exists(ignore):
        with open(ignore, 'w') as f:
            f.write('*\n')
    fresh = tempfile.mkdtemp(prefix='.new-', dir=root)
    try:
        for name, doc in (('meta', meta), ('response', answer)):
            with open(os.path.join(fresh, f'{name}.json'), 'w', encoding='utf-8') as f:
                json.dump(doc, f, ensure_ascii=False, indent=1)
        os.chmod(fresh, 0o755)
        for n in range(1, 1000):
            stamp = f'{dt.datetime.now(DISPLAY_TZ):%Y%m%d-%H%M%S}-{n}'
            try:
                os.rename(fresh, os.path.join(root, plugin_id, stamp))
                return f'{plugin_id}.{stamp}'
            except OSError:
                continue  # another one of this second has the name
        raise OSError('no free name for the result')
    finally:
        shutil.rmtree(fresh, ignore_errors=True)


def meta(settings: Settings, name: str) -> dict:
    """What made this result; {} when it cannot be read."""
    doc = _read(settings, name, 'meta')
    if not isinstance(doc, dict) or not {'plugin', 'name', 'version', 'title', 'made', 'params', 'versions'} <= {*doc}:
        return {}
    made = dt.datetime.fromisoformat(doc['made']).astimezone(DISPLAY_TZ).strftime('%Y-%m-%d %H:%M')
    pair = doc['params'].get(doc.get('environment') or '') or {}
    logs, rules = pair.get('log_sources', ''), pair.get('rules', '')
    # the name says the kind of report; an older one repeated the data in it
    title = doc['title'].removesuffix(f': {logs} with {rules}') if logs else doc['title']
    return {**doc, 'title': title, 'id': name, 'when': made, 'logs': logs, 'rules': rules}


def rename(settings: Settings, name: str, title: str) -> None:
    """Give a kept report another title. What it says does not change."""
    doc = _read(settings, name, 'meta')
    title = ' '.join(title.split())
    if not isinstance(doc, dict) or not 0 < len(title) <= 200:
        raise ValueError('Give the report a name of 1 to 200 characters.')
    path = os.path.join(items.folder_of(settings, 'results', name), 'meta.json')
    with open(path + '.new', 'w', encoding='utf-8') as f:
        json.dump({**doc, 'title': title}, f, ensure_ascii=False, indent=1)
    os.replace(path + '.new', path)


def answer(settings: Settings, name: str) -> dict | None:
    """The kept answer."""
    doc = _read(settings, name, 'response')
    return doc if isinstance(doc, dict) and isinstance(doc.get('sections'), list) else None


def _read(settings: Settings, name: str, part: str) -> object:
    try:
        with open(os.path.join(items.folder_of(settings, 'results', name), f'{part}.json'), encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def listing(settings: Settings) -> list[dict]:
    """Every result that can be read, newest first."""
    root, out = settings.plugin_results, []
    for plugin_id in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        folder = os.path.join(root, plugin_id)
        if os.path.isdir(folder) and not plugin_id.startswith('.'):
            names = [f'{plugin_id}.{x}' for x in os.listdir(folder)]
            out += [m for n in names if items.exists(settings, 'results', n) and (m := meta(settings, n))]
    return sorted(out, key=lambda m: (m['made'], m['id']), reverse=True)


CHANGED = {
    'log_sources': 'the log sources',
    'rules': 'the rules',
    data.SEARCH_TEXT: 'the rules',
    'ways': 'the rules',
    'scores': 'the scores',
    'reference.attack': 'ATT&CK',
    'reference.sigma': 'the published rules',
}


def since(settings: Settings, doc: Mapping) -> list[str]:
    """What changed after this result was made, in words. The scores are only named when nothing they come from is named already."""
    pair = data.pair(settings, doc['logs'], doc['rules']) if doc['logs'] else None
    now = data.versions(settings, doc['versions'], pair)
    changed = [p for p, was in doc['versions'].items() if now.get(p) != was]
    if {'log_sources', 'rules'} & set(changed):
        changed = [p for p in changed if p != 'scores']
    return list(dict.fromkeys(CHANGED.get(p, p) for p in changed))
