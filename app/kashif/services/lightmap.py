"""The map on Home: which result of DeTT&CT it shows, whether that result still fits the log sources, and one square per technique.

The map is the newest finished coverage run of one set of log sources, for all its machine groups. Nothing here starts a run, and no
score is made here: visibility comes from the files of that run, rules from the rule set as it is saved now (services/techview.py)."""

import functools
import hashlib
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

import yaml

from ..config import Settings
from ..engine import runs as runsmod
from ..engine.attack import attack
from ..engine.core import score_scale
from ..storage.store import Store
from . import datasources as dsf
from . import machines, myrules, rulesets, states, techview, words
from . import samples as smp
from . import techfiles as tf
from .files import LOADER

RULE_LOOKS = ('with_rule', 'part', 'watch', 'records', 'unsaved', 'no_score', 'cannot')
FILTERS = ('well', 'little', 'you_see', 'dark', 'some', 'seen', *RULE_LOOKS, 'no_rule')


def pair(settings: Settings, logs: str = '', rules: str = '') -> tuple[str, str]:
    """(log sources, rule set) that Home shows: the wanted ones while they exist; else the set that was calculated last, else the first
    of the user's own, else the sample. ('', rules) without any log sources."""
    st, sample = Store(settings, 'datasources'), smp.datasource_name(settings)
    names = st.list()
    if logs not in names:
        own = [n for n in names if n != sample] or names
        own.sort(key=lambda n: not has_quality(st.read(n)))  # a set that can be calculated comes first
        last = [m['params'].get('datasource_file') for m in runsmod.list_runs(settings, 'coverage')]
        logs = next((n for n in last if n in own), own[0] if own else '')
    if not Store(settings, 'rules').exists(rules):
        rules = (smp.rule_set(settings) or '') if logs and logs == sample else ''
        rules = rules or rulesets.default(settings)
    return logs, rules


def has_quality(text: str) -> bool:
    """Has at least one log of this file a quality? Without one DeTT&CT has nothing to calculate."""
    return any(not r['empty'] for r in dsf.summary(dsf.load(text) or {}))


@dataclass
class Found:
    """The runs that matter for one set of log sources."""

    logs: str = ''
    done: dict | None = None  # the run the map is drawn from
    fits: bool = False  # it was made from the log sources as they are now
    working: dict | None = None
    failed: dict | None = None  # the newest run, when it failed
    changed: list[str] = field(default_factory=list)  # what is different now: "1 log edited"

    @property
    def what(self) -> str:
        """What changed since, in a few words: 1 log edited."""
        return ', '.join(self.changed) or 'logs changed'


def find(settings: Settings, logs: str) -> Found:
    """The newest runs of this set for all machine groups. A run fits when its log-source file has the bytes of today's file."""
    st = Store(settings, 'datasources')
    if not logs or not st.exists(logs):
        return Found(logs)
    with open(st.path(logs), 'rb') as f:
        now = hashlib.sha256(f.read()).hexdigest()
    runs = [m for m in runsmod.list_runs(settings, 'coverage') if not m['params'].get('system')]
    same = lambda m: any(i['sha256'] == now for i in m.get('inputs') or [])
    mine = [m for m in runs if m['params'].get('datasource_file') == logs or same(m)]
    done = next((m for m in mine if m['status'] == 'done' and same(m)), None)
    fits = done is not None
    done = done or next((m for m in mine if m['status'] == 'done'), None)
    newest = mine[0] if mine else None
    out = Found(
        logs,
        done,
        fits,
        working=next((m for m in mine if m['status'] in runsmod.WORKING), None),
        failed=newest if newest and newest['status'] in ('failed', 'interrupted') and not fits else None,
    )
    if done and not fits:
        out.changed = _changes(_input(settings, done), st.read(logs))
    return out


def _input(settings: Settings, meta: Mapping) -> str:
    """The log-source file a run was made from."""
    with open(
        os.path.join(runsmod.Run(settings, meta['id']).dir, 'inputs', meta['inputs'][0]['name']), encoding='utf-8'
    ) as f:
        return f.read()


def _changes(old: str, new: str) -> list[str]:
    """What changed between two versions, in a few words."""
    a, b = dsf.load(old), dsf.load(new)
    out, x, y = [], dsf.normalise(a), dsf.normalise(b)
    kinds = lambda verb, n: f'{n} log{"s" if n != 1 else ""} {verb}'
    if added := len(set(y) - set(x)):
        out.append(kinds('added', added))
    if gone := len(set(x) - set(y)):
        out.append(kinds('removed', gone))
    if other := sum(1 for n in set(x) & set(y) if x[n] != y[n]):
        out.append(kinds('edited', other))
    if {m.name: m.platforms for m in machines.of(a)} != {m.name: m.platforms for m in machines.of(b)}:
        out.append('machine groups changed')
    return out


@functools.lru_cache(maxsize=4)
def _view(core: str, run_dir: str, name: str, finished: str) -> dict:
    """What a finished run says, without rules. A finished run never changes; `finished` is here for a run that was put back."""
    with open(os.path.join(run_dir, 'inputs', name), encoding='utf-8') as f:
        groups = machines.of(dsf.load(f.read()))
    with open(os.path.join(run_dir, 'output', 'techniques.yaml'), encoding='utf-8') as f:
        text = f.read()
    return techview.view(core, text, groups, os.path.join(run_dir, 'output', 'datasources-layer.json'))


def view(settings: Settings, meta: Mapping, rules: Iterable[dict]) -> dict:
    """techview.view() of a finished coverage run with these rules. A run of one machine group has only that group."""
    run_dir = runsmod.Run(settings, meta['id']).dir
    out = _view(settings.core, run_dir, meta['inputs'][0]['name'], str(meta.get('finished')))
    if only := meta['params'].get('system'):
        mine = []
        for t in out['techniques']:
            if groups := [g for g in t['groups'] if g['group'].casefold() == only.casefold()]:
                mine.append({**t, 'groups': groups, 'visibility': groups[0]['visibility']['score']})
        out = {'machine_groups': [only], 'techniques': mine, 'cannot_happen': out['cannot_happen']}
    return techview.with_rules(out, rules)


@dataclass
class Row:
    """One technique, as it is needed for a square and for a line of the table."""

    id: str
    name: str
    tactics: list[str]
    ground: str  # the look: v0 = dark, vp = seen on some machine groups only, v1 to v4 = DeTT&CT's score on the best machine group
    rule: str  # the foot: '', watch, records, unsaved or cannot
    lines: list[str]  # the same in words: one line for each machine group, then what the rules do
    state: states.State
    visibility: list  # [(machine group, DeTT&CT's score, or None when the group has no log for it)]
    score: (
        int | None
    )  # DeTT&CT's one score for all groups; None when a group has no log: then each group speaks for itself
    rules: list  # [(machine group, None or {'score', 'rules'})]
    missing: list[str]  # logs that are needed and not collected
    collected: list[str]
    used_by: int  # how many ATT&CK groups use it
    named_by: list = field(default_factory=list)  # [(rule, where it runs)], see rules_of()

    @property
    def says(self) -> str:
        """The lines as one text."""
        return f'{". ".join(self.lines)}.'


def rows(
    core: str, view: Mapping, found: Mapping[str, states.State], rules: Iterable[dict] = (), saved: bool = False
) -> list[Row]:
    """Every technique of a view: by its first tactic in the order of ATT&CK, then by its ID. rules = the rules the view was made with;
    saved = inside an assessment."""
    known, rules = {k.casefold() for k in view['machine_groups']}, list(rules)
    att = attack(core)
    levels = {s['value']: s['name'] for s in score_scale(core, 'visibility')}
    short = {t['short']: t['name'] for t in att.tactics}
    at = {name: i for i, name in enumerate(short.values())}
    out = []
    for t in view['techniques']:
        info, s, groups = att.techniques[t['id']], found[t['id']], t['groups']
        ground = {states.DARK: 'v0', states.SOME: 'vp'}.get(s.sight, f'v{s.best}')
        need = {x for g in groups for x in g['logs'].get('needed', [])}
        have = {x for g in groups for x in g['logs'].get('collected', [])}
        mine = rules_of(t, rules, known)
        out.append(
            Row(
                t['id'],
                info['name'],
                [short[x] for x in short if x in info['tactics']],
                ground,
                states.WATCH if s.with_rule else s.rule,
                [*(_seen(g, levels) for g in groups), *rule_lines(mine)],
                s,
                [(g['group'], own_score(g)) for g in groups],
                None if s.sight == states.SOME else t['visibility'],
                [(g['group'], g['from_rules']) for g in groups],
                sorted(need - have),
                sorted(have),
                att.group_use.get(t['id'], 0),
                mine,
            )
        )
    return sorted(out, key=lambda r: (min((at[x] for x in r.tactics), default=99), r.id))


def own_score(group: Mapping) -> int | None:
    """DeTT&CT's score for this machine group; None when no log of the group shows the technique (DeTT&CT writes 0, or nothing)."""
    no_log = states.dark(group) and group['logs']['known'] and not group['logs']['collected']
    return None if no_log else group['visibility']['score']


def where_not(on: Iterable[str], known: Iterable[str]) -> str:
    """Where a rule has no logs, in words ('' = nowhere). known = the machine groups of the log sources, in lower case."""
    on, known = list(on), set(known)
    here = [g for g in on if g.casefold() in known]
    away = [g for g in on if g.casefold() not in known]
    out = []
    if here:
        out.append(words.NO_LOG if here == [techview.ALL] else f'{words.NO_LOG} on {", ".join(here)}')
    if away:
        out.append(f'not in these logs: {", ".join(away)}')
    return '; '.join(out)


def _seen(group: Mapping, levels: Mapping[int, str]) -> str:
    """One machine group in words: "workstations 4 Excellent"."""
    score, name = own_score(group), group['group']
    says = words.NO_LOG if score is None else f'{score} {levels[score]}'
    return says[0].upper() + says[1:] if name == techview.ALL else f'{name} {says}'


def rules_of(technique: Mapping, rules: Iterable[Mapping], known: Iterable[str]) -> list[tuple[str, str]]:
    """[(name, where it runs)] of the rules that name this technique; '' = on every machine group where the technique can happen, and with a
    log on each of them. Else in a few words: "workstations only", "not on kiosks: no logs", "no logs on servers"."""
    out, groups = [], technique['groups']
    for r in rules:
        if technique['id'] not in (r.get('techniques') or []):
            continue
        here = [g for g in groups if myrules.covers(r, [g['group']])]
        none = [g['group'] for g in here if states.dark(g)]
        says = []
        if (score := int(r.get('score', -1) if r.get('score') is not None else -1)) < 1:
            says.append(words.RECORDS.label.lower() if score == 0 else words.NO_SCORE)
        if not here or len(none) == len(here):
            says.append(where_not(states.cannot_fire(technique, r), known) or words.NO_LOG)
        else:
            if len(here) < len(groups):
                says.append(f'{", ".join(g["group"] for g in here if g["group"] not in none)} only')
            if none:
                says.append(f'not on {", ".join(none)}: {words.NO_LOG}')
        out.append((str(r['name']), '; '.join(says)))
    return out


def rule_lines(found: list[tuple[str, str]], more: int = 3) -> list[str]:
    """The rules of a technique as lines of the box beside a square."""
    if not found:
        return ['No rule']
    out = [f'Rule: {name}{f" ({where})" if where else ""}' for name, where in found[:more]]
    return [
        *out,
        *([f'{len(found) - more} more rules' if len(found) > more + 1 else '1 more rule'] if len(found) > more else []),
    ]


def field_of(core: str, rows: Iterable[Row]) -> list[dict]:
    """[{'tactic', 'count', 'cells': [Row]}] in the order of ATT&CK. A technique stands in every tactic it belongs to; the best seen first.
    A tactic without a technique that can happen on these machines is left out."""
    rows, out = list(rows), []
    for t in attack(core).tactics:
        cells = [r for r in rows if t['name'] in r.tactics]
        cells.sort(
            key=lambda r: (
                {'v0': 2, 'vp': 1}.get(r.ground, 0),
                -max((x or 0 for _, x in r.visibility), default=0),
                r.id,
            )
        )
        if cells:
            out.append({'tactic': t['name'], 'count': len(cells), 'cells': cells})
    return out


def tactics(core: str) -> list[str]:
    """The names of the tactics, in the order of ATT&CK."""
    return [t['name'] for t in attack(core).tactics]


@functools.lru_cache(maxsize=1)
def plain(core: str) -> list[dict]:
    """The field without any result: every Enterprise technique. For the day before the first log source, and before a calculation."""
    att = attack(core)
    cells = lambda short: [{'id': tid, 'name': i['name']} for tid, i in att.techniques.items() if short in i['tactics']]
    return [{'tactic': t['name'], 'cells': cells(t['short'])} for t in att.tactics if cells(t['short'])]


def can_happen(core: str, text: str) -> list[dict]:
    """The field without a result for the machine groups of one log-source file."""
    here, att = machines.of(dsf.load(text)), attack(core)
    fits = lambda tid: not here or machines.about(here, att.techniques[tid]['platforms'])
    out = [{**c, 'cells': [x for x in c['cells'] if fits(x['id'])]} for c in plain(core)]
    return [c for c in out if c['cells']]


def shown(rows: Iterable[Row], show: str = '', q: str = '', tactic: str = '') -> list[Row]:
    """The rows of the table that a filter leaves."""
    q = q.casefold().strip()
    out = [r for r in rows if not q or q in r.id.casefold() or q in r.name.casefold()]
    if tactic:
        out = [r for r in out if tactic in r.tactics]
    return [r for r in out if states.is_in(r.state, show)] if show in FILTERS else out


def logs_to_add(rows: Iterable[Row]) -> list[tuple[str, list[str]]]:
    """[(a log that is not collected, the techniques in the dark that need it)], most techniques first. Several logs can be named for one
    technique. In the dark = on every machine group: DeTT&CT's one score for all groups can be 0 while one group sees the technique."""
    out: dict[str, list[str]] = {}
    for r in rows:
        if r.state.sight == states.DARK:
            for x in r.missing:
                out.setdefault(x, []).append(r.id)
    return sorted(out.items(), key=lambda x: (-len(x[1]), x[0]))


def best_log(rows: Iterable[Row]) -> tuple[str, int] | None:
    """The log that is missing for most techniques in the dark, and for how many."""
    first = next(iter(logs_to_add(rows)), None)
    return (first[0], len(first[1])) if first else None


def logs_of(settings: Settings, meta: Mapping) -> set[str]:
    """The names of the logs in the log-source file a run was made from."""
    return {
        dsf.clean_name(str(d['data_source_name'])) for d in dsf.load(_input(settings, meta)).get('data_sources') or []
    }


@functools.lru_cache(maxsize=32)
def _by_hand(path: str, _changed: int) -> int:
    with open(path, encoding='utf-8') as f:
        doc = yaml.load(f, LOADER) or {}
    return sum(any(map(tf.is_manual, t.get('visibility') or [])) for t in doc.get('techniques') or [])


@functools.lru_cache(maxsize=64)
def _saved(path: str, _changed: int) -> int:
    with open(path, encoding='utf-8') as f:
        return tf.saved_scores(f.read())


def saved_scores(settings: Settings, name: str) -> int:
    """In how many techniques of this technique file a person saved a score; 0 also when there is no such file."""
    st = Store(settings, 'techniques')
    return _saved(st.path(name), os.stat(st.path(name)).st_mtime_ns) if st.exists(name) else 0


def by_hand(settings: Settings, logs: str, rules: str) -> int:
    """How many techniques have a visibility that somebody set by hand in the assessments of this pair. The map does not show them."""
    st, name = Store(settings, 'techniques'), rulesets.technique_file(logs, rules)
    if not logs or not st.exists(name):
        return 0
    try:
        return _by_hand(st.path(name), os.stat(st.path(name)).st_mtime_ns)
    except (yaml.YAMLError, AttributeError):  # a damaged file has a page of its own
        return 0
