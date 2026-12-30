"""The data document: what a plugin can read, as plain JSON (docs/PLUGIN_DATA.md). It only reads files that exist. It writes nothing,
starts nothing and makes no score: the scores come from services/techview.py, and there from DeTT&CT's file or from the rule set."""

import datetime as dt
import hashlib
import os
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from ...config import Settings
from ...engine import runs as runsmod
from ...engine.attack import attack
from ...storage.store import DISPLAY_TZ, Store
from .. import datasources as dsf
from .. import (
    lightmap,
    machines,
    myrules,
    plugins,
    rule_sources,
    rulesets,
    score_saves,
    states,
    techview,
    wizard,
)
from .. import ways as wy

VERSION = '1.0'
SEARCH_TEXT = 'rules.search_text'
PARTS = {  # name: what Settings says about it
    'log_sources': 'logs, machine groups and quality',
    'rules': 'rules, without their search text',
    SEARCH_TEXT: 'the search text of the rules (detection logic)',
    'ways': 'which ways of a technique the rules cover',
    'scores': 'visibility, detection scores and needed logs, for each technique and machine group',
    'reference.attack': 'the ATT&CK techniques and the groups that use them (public)',
    'reference.sigma': 'the list of published rules, without their text (public)',
}
RESERVED = ('threats', 'assessments', 'reports', 'reference.sigma.full', 'sigma_mine')


def local_time(at: str) -> str:
    """The same moment in the time zone every page uses: the day in it is the day the user saw."""
    return dt.datetime.fromisoformat(at).astimezone(DISPLAY_TZ).isoformat() if at else ''


@dataclass(frozen=True)
class Pair:
    """A set of log sources with a rule set. source = where its scores come from: 'assessment' (the technique file of the pair, when a person
    saved scores in it), 'map' (the newest map: visibility from the logs alone, no saved detection score) or '' (there is none)."""

    logs: str
    rules: str
    source: str = ''


def pair(settings: Settings, logs: str, rules: str) -> Pair:
    """The pair with the place its scores come from. The technique file of the pair comes first when it holds a score that a person saved.
    Without one it says nothing the map does not say, so then the map comes first: an assessment that was started and left makes such a
    file too."""
    if not Store(settings).exists(logs):
        return Pair(logs, rules)
    file = rulesets.technique_file(logs, rules)
    if lightmap.saved_scores(settings, file):
        return Pair(logs, rules, 'assessment')
    if lightmap.find(settings, logs).done:
        return Pair(logs, rules, 'map')
    return Pair(logs, rules, 'assessment' if Store(settings, 'techniques').exists(file) else '')


def pairs(settings: Settings) -> list[Pair]:
    """Every set of log sources with every rule set, also a pair without scores."""
    sets = [x['name'] for x in rulesets.table(settings)]
    return [pair(settings, logs, rules) for logs in Store(settings).list() for rules in sets]


def build(settings: Settings, parts: Iterable[str], only: Pair | None = None) -> dict[str, dict]:
    """{part: its document} with exactly these parts. only = the pair a person chose: then nothing about other sets is given."""
    wanted = set(parts)
    if unknown := wanted - set(PARTS):
        raise ValueError(f'no such part: {sorted(unknown)}')
    logs = [only.logs] if only else Store(settings).list()
    sets = [only.rules] if only else [x['name'] for x in rulesets.table(settings)]
    search = SEARCH_TEXT in wanted
    make: dict[str, Callable[[], dict]] = {
        'log_sources': lambda: {'sets': [log_set(settings, n) for n in logs if Store(settings).exists(n)]},
        'rules': lambda: {'sets': [_rules(settings, n, search and 'rules' in wanted) for n in sets]},
        SEARCH_TEXT: lambda: {'sets': [_search_text(settings, n) for n in sets]},
        'ways': lambda: {'sets': [_ways(settings, n, only.logs if only else '') for n in sets]},
        'scores': lambda: {'pairs': [_scores(settings, p) for p in ([only] if only else pairs(settings)) if p.source]},
        'reference.attack': lambda: _attack(settings.core),
        'reference.sigma': lambda: {'sources': [_sigma(settings, s) for s in rule_sources.chosen(settings)]},
    }
    return {name: {'data': VERSION, **make[name]()} for name in PARTS if name in wanted}


def versions(settings: Settings, parts: Iterable[str], only: Pair | None = None) -> dict[str, str]:
    """{part: a value that changes when the files behind it change}. It reads those files and builds nothing."""
    logs, rules, scores = (Store(settings, f) for f in ('datasources', 'rules', 'techniques'))

    def of(st: Store, names: Iterable[str]) -> str:
        return ' '.join(f'{n}:{hashlib.sha256(st.read(n).encode()).hexdigest()[:16]}' for n in names if st.exists(n))

    def of_scores() -> str:
        out = [own_logs, own_rules]
        for p in [only] if only else pairs(settings):
            run = lightmap.find(settings, p.logs).done if p.source == 'map' else None
            out.append(
                of(scores, [rulesets.technique_file(p.logs, p.rules)])
                if p.source == 'assessment'
                else run['id']
                if run
                else ''
            )
        return ' '.join(out)

    own_logs = of(logs, [only.logs] if only else logs.list())
    own_rules = of(rules, [only.rules] if only else [x['name'] for x in rulesets.table(settings)])
    make: dict[str, Callable[[], str]] = {
        'log_sources': lambda: own_logs,
        'rules': lambda: own_rules,
        SEARCH_TEXT: lambda: own_rules,
        'ways': lambda: own_rules,
        'scores': of_scores,
        'reference.attack': lambda: attack(settings.core).version,
        'reference.sigma': lambda: ' '.join(f'{x.id}:{x.commit}' for x in rule_sources.chosen(settings)),
    }
    return {name: make[name]() for name in PARTS if name in set(parts)}


# ------------------------------------------------------------------ the user's own data
def log_set(settings: Settings, name: str) -> dict:
    """One set of log sources: an entry for each log source on each machine group."""
    st = Store(settings)
    doc = dsf.load(st.read(name)) or {}
    spelled = {p.casefold(): p for t in attack(settings.core).techniques.values() for p in t['platforms']}
    groups = [
        {'name': m.name, 'platforms': sorted(spelled.get(p.casefold(), p) for p in m.platforms)}
        for m in machines.of(doc)
    ]
    named, entries = {g['name'].casefold(): g['name'] for g in groups}, []
    for log, details in dsf.normalise(doc).items():
        for d in details:
            dq, comment = d.get('data_quality') or {}, str(d.get('comment') or '')
            on = [str(x) for x in d.get('applicable_to') or [techview.ALL]]
            if any(x.casefold() == techview.ALL for x in on):
                on = list(named.values()) or [techview.ALL]
            start = dsf.is_start(comment, dq)
            collected = any(isinstance(dq.get(k), int) and dq[k] > 0 for k in dsf.DQ_DIMENSIONS)
            for g in on:
                entries.append(
                    {
                        'log': dsf.clean_name(str(log)),
                        'group': named.get(g.casefold(), g),
                        'products': [str(p) for p in d.get('products') or []],
                        'registered': str(d.get('date_registered') or ''),
                        'connected': str(d.get('date_connected') or ''),
                        'comment': comment,
                        'collected': collected,
                        'quality': {
                            k: {'score': dq.get(k) if isinstance(dq.get(k), int) else 0, 'reviewed': not start}
                            for k in dsf.DQ_DIMENSIONS
                        },
                    }
                )
    return {'name': name, 'version': st.head(name), 'machine_groups': groups, 'logs': entries}


def _rules(settings: Settings, name: str, search: bool) -> dict:
    """search = the part with the search text is given too: then each rule carries it, otherwise the key is absent."""
    return {
        'name': name,
        'version': _version(settings, name),
        'rules': [
            {
                'tool': str(r.get('system') or ''),
                'name': str(r['name']),
                'techniques': list(r.get('techniques') or []),
                'score': int(r['score']),
                'machine_groups': [str(x) for x in r.get('applies_to') or [techview.ALL]],
                'note': str(r.get('note') or ''),
                **({'search_text': str(r.get(myrules.LOOKS) or '')} if search else {}),
            }
            for r in rulesets.read(settings, name)
        ],
    }


def _search_text(settings: Settings, name: str) -> dict:
    texts = [
        {'tool': str(r.get('system') or ''), 'name': str(r['name']), 'search_text': str(r[myrules.LOOKS])}
        for r in rulesets.read(settings, name)
        if r.get(myrules.LOOKS)
    ]
    return {'name': name, 'rules': texts}


def _version(settings: Settings, rule_set: str) -> str:
    st = Store(settings, 'rules')
    return st.head(rule_set) if st.exists(rule_set) else ''


def _ways(settings: Settings, name: str, logs: str) -> dict:
    ways, env = rulesets.read_ways(settings, name), rulesets.env(settings, name, logs)
    found = {tid: r for tid in sorted(ways) if (r := wy.result(settings.core, ways, tid, env))}
    return {
        'name': name,
        'techniques': [
            {
                'id': tid,
                'counted': r['applicable'],
                'covered': r['covered'],
                'on_some_machines': r.get('some', 0),
                'not_counted': r['not_counted'],
                'ways': [
                    {
                        'way': w['way'],
                        'own': w['own'],
                        'choice': w['choice'],
                        'rules': list(w['rules']),
                        'covered': wy.covered(w),
                        'machine_groups': list(w.get('at') or []),
                    }
                    for w in r['list']
                ],
            }
            for tid, r in found.items()
        ],
    }


# ------------------------------------------------------------------ the scores of a pair
def _scores(settings: Settings, p: Pair) -> dict:
    rules = rulesets.read(settings, p.rules)
    made, view = (_from_assessment if p.source == 'assessment' else _from_map)(settings, p, rules)
    return {
        'log_sources': p.logs,
        'rules': p.rules,
        'made': {'from': p.source, **made, 'at': local_time(made['at'])},
        'machine_groups': view['machine_groups'],
        'techniques': [{k: t[k] for k in ('id', 'visibility', 'groups')} for t in view['techniques']],
        'cannot_happen': view['cannot_happen'],
        'counts': states.count(states.of_view(view, rules).values()),  # the same count as on the Map
        'cannot_fire': [  # the same as on the Map, on the page Rules and in a result
            {'rule': [str(r.get('system') or ''), str(r['name'])], 'technique': tid, 'machine_groups': on}
            for r, found in states.that_cannot(view, rules)
            for tid, on in found.items()
        ],
    }


def _from_map(settings: Settings, p: Pair, rules: list[dict]) -> tuple[dict, Mapping]:
    found = lightmap.find(settings, p.logs)
    assert found.done
    made = {
        'at': str(found.done.get('finished') or ''),
        'log_sources_changed_since': not found.fits,
        'rules_changed_since': False,  # no detection score was saved from them, and "your rule's score" is always read now
    }
    return made, lightmap.view(settings, found.done, rules)


def _from_assessment(settings: Settings, p: Pair, rules: list[dict]) -> tuple[dict, Mapping]:
    """The run that made the technique file stands in the message of the version it made (wizard.generated_from). Its folder holds DeTT&CT's
    data-source layer with the needed and collected logs. When the run was deleted the logs are not known."""
    st, fs, name = Store(settings), Store(settings, 'techniques'), rulesets.technique_file(p.logs, p.rules)
    text, history = fs.read(name), fs.history(name)
    by, layer, changed = wizard.generated_from(fs, name), '', True
    if by:
        path = os.path.join(runsmod.runs_root(settings), os.path.basename(by[2]), 'output', 'datasources-layer.json')
        layer = path if os.path.isfile(path) else ''
        changed = by[0] != p.logs or score_saves.version(st, p.logs, by[1]) != st.read(p.logs)
    view = techview.view(settings.core, text, machines.of(dsf.load(st.read(p.logs))), layer, rules)
    at = next((h['utc'] for h in history if wizard.GEN_RE.match(h['message'])), history[-1]['utc'] if history else '')
    saved = any(g['detection']['saved'] for t in view['techniques'] for g in t['groups'])
    made = {
        'at': at,
        'log_sources_changed_since': changed,
        'rules_changed_since': saved and _rules_after(settings, p.rules, history),
    }
    return made, view


def _rules_after(settings: Settings, rule_set: str, history: list[dict]) -> bool:
    """Was the rule set changed after somebody saved scores in the technique file last?"""
    st = Store(settings, 'rules')
    rules = st.history(rule_set) if st.exists(rule_set) else []
    scores = next((h['utc'] for h in history if not wizard.GEN_RE.match(h['message'])), '')
    when = dt.datetime.fromisoformat
    return bool(rules and scores and when(rules[0]['utc']) > when(scores))


# ------------------------------------------------------------------ public knowledge
def _attack(core: str) -> dict:
    att = attack(core)
    users: dict[str, list[str]] = {}
    for g in sorted(att.groups.values(), key=lambda g: g['name'].casefold()):
        for tid in g['techniques']:
            users.setdefault(tid, []).append(g['name'])
    tactic = {t['short']: t['name'] for t in att.tactics}
    return {
        'version': att.version,
        'tactics': list(tactic.values()),
        'techniques': [
            {
                'id': tid,
                'name': t['name'],
                'tactics': [tactic.get(x, x) for x in t['tactics']],
                'platforms': list(t['platforms']),
                'parent': t['parent'],
                'sub_techniques': list(t['subs']),
                'groups': len(users.get(tid, [])),
                'group_names': users.get(tid, []),
            }
            for tid, t in sorted(att.techniques.items())
        ],
    }


def _sigma(settings: Settings, source: plugins.RuleSource) -> dict:
    keys = ('id', 'title', 'techniques', 'platforms', 'logs', 'level', 'status')
    rules = rule_sources.index(settings.core, source)['rules']
    return {'id': source.id, 'name': source.name, 'rules': [{k: r[k] for k in keys} for r in rules]}
