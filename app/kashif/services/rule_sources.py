"""The rules of every rule source (services/plugins.py), read once and looked up by technique.

A source that fails while its rules are read counts as empty and is named in plugins.problems(); the others go on.
Rules of a source are suggestions to read: a technique tag is a hint, not the truth.
"""

import functools
import re
import threading
from collections.abc import Iterable

from ..config import Settings
from . import plugins
from .plugins import RuleSource

NOT_STATED = 'platform not stated'


def get(sid: str) -> RuleSource | None:
    """The source with this id, or None."""
    return next((s for s in plugins.rule_sources() if s.id == sid), None)


def chosen(settings: Settings) -> list[RuleSource]:
    """The sources the user picked on the rule ideas page (kept in prefs.yaml; Sigma until they choose)."""
    from ..storage import prefs

    want = prefs.load(settings)['rule_sources'] or []
    return [s for s in plugins.rule_sources() if s.id in want]


def ref_of(note: object) -> str:
    """'<reference word> <rule id>' when a rule's note starts with a reference to a known source, else ''."""
    words = str(note or '').split()[:2]
    if len(words) < 2:
        return ''
    s = next((s for s in plugins.rule_sources() if s.ref == words[0]), None)
    return ' '.join(words) if s and re.fullmatch(s.id_pattern, words[1]) else ''


def _clean(source: RuleSource, r: dict) -> dict:
    """One rule with every field present and of the right type; raises when it cannot be used."""
    if not re.fullmatch(source.id_pattern, str(r['id'])) or not str(r['title']).strip():
        raise ValueError('id or title')
    text = lambda k: str(r.get(k) or '')
    lists = {k: [str(x) for x in r.get(k) or []] for k in ('techniques', 'platforms')}
    if any(isinstance(r.get(k), str) for k in lists):
        raise ValueError('a list is needed')
    fields = ('logs', 'level', 'type', 'description', 'status', 'folder', 'path')
    out = {**r, 'id': str(r['id']), 'title': str(r['title']), **lists, **{k: text(k) for k in fields}}
    return {**out, 'description': out['description'][:30000], 'group': text('group') or out['logs']}


_reading = threading.RLock()


def index(core: str, source: RuleSource) -> dict:
    """{'rules': [...], 'by_tech': {technique id: [rules]}} of one source. Reading takes seconds, so it is done once: a page that asks
    while the start-up is reading waits for it, and does not read everything a second time beside it."""
    with _reading:
        return _index(core, source)


@functools.lru_cache(maxsize=16)
def _index(core: str, source: RuleSource) -> dict:
    rules, bad, ids = [], 0, set()
    try:
        for r in source.rules(core):
            try:
                x = _clean(source, r)
            except Exception:
                bad += 1
                continue
            if x['id'] not in ids:
                ids.add(x['id'])
                rules.append(x)
    except (Exception, SystemExit) as e:
        plugins.report(source.name, f'Its rules could not be read ({type(e).__name__}: {e}), so none are listed.')
        rules = []
    else:
        if bad:
            plugins.report(source.name, f'{bad} of its rules are not in the expected form and were left out.')
    by_tech: dict[str, list[dict]] = {}
    for r in rules:
        for t in r['techniques']:
            by_tech.setdefault(t, []).append(r)
    return {'rules': rules, 'by_tech': by_tech}


def warm(core: str) -> None:
    """Read every source once (about 2 seconds), so that nobody waits for it on a page."""
    for source in plugins.rule_sources():
        index(core, source)


LEVELS = ('critical', 'high', 'medium', 'low', 'informational')


def suggestions(core: str, source: RuleSource, technique_ids: Iterable[str]) -> list[dict]:
    """[{'id', 'exact': [rules], 'groups': [(logs, rules)], 'parent': [rules tagged only with the parent technique]}]"""
    idx, out = index(core, source)['by_tech'], []
    for tid in technique_ids:
        exact = sorted(idx.get(tid, []), key=lambda r: (r['folder'], r['group'], r['title']))
        parent = [r for r in idx.get(tid.split('.')[0], []) if tid not in r['techniques']] if '.' in tid else []
        groups: dict[str, list[dict]] = {}
        for r in exact:
            groups.setdefault(r['group'] or '(logs not stated)', []).append(r)
        for mine in groups.values():  # critical and high first
            mine.sort(key=lambda r: LEVELS.index(r['level']) if r['level'] in LEVELS else len(LEVELS))
        by_size = sorted(groups.items(), key=lambda kv: -len(kv[1]))
        out.append({'id': tid, 'exact': exact, 'groups': by_size, 'parent': parent})
    return out


def published(settings: Settings) -> dict[str, int]:
    """{technique: how many published rules name it}, of the rule sources that the user shows on “Published rules”."""
    out: dict[str, int] = {}
    for x in chosen(settings):
        for tid, found in index(settings.core, x)['by_tech'].items():
            out[tid] = out.get(tid, 0) + len(found)
    return out
