"""The guided review: which techniques still need an answer from the user, and one technique as a question.

The same choices as on the ways page (services/ways.py), asked for one rule and one technique at a time. A technique with a single
known way is a yes-or-no question, so many of those fit on one screen. Hints (services/hints.py) are shown with their reason; nothing is chosen in advance.
"""

import hashlib
from collections.abc import Collection, Iterable, Mapping

from ..config import Settings
from ..engine.attack import Attack, attack
from . import hints, machines, myrules, rulesets
from . import ways as wy
from .asked import WAITS, open_rules

QUICK = 8  # yes-or-no questions on one screen
# words in the name of a way that say where it happens, and the ATT&CK platforms of those places
PLACES = {
    'AWS': ['IaaS'],
    'Azure': ['IaaS', 'Identity Provider', 'Office Suite'],
    'GCP': ['IaaS'],
    'cloud': ['IaaS', 'SaaS', 'Office Suite', 'Identity Provider'],
    'GitHub': ['SaaS'],
    'Kubernetes': ['Containers'],
    'container': ['Containers'],
    'containerized': ['Containers'],
    'Docker': ['Containers'],
    'ESXi': ['ESXi'],
    'hypervisor': ['ESXi', 'IaaS'],
    'macOS': ['macOS'],
    'Linux': ['Linux'],
}


def in_order(att: Attack, ids: Iterable[str]) -> list[str]:
    """Techniques by tactic and then by ID, as in the results and the report."""
    at = {t['short']: i for i, t in enumerate(att.tactics)}
    first = lambda tid: min((at.get(t, 99) for t in att.techniques[tid].get('tactics') or []), default=99)
    return sorted(ids, key=lambda tid: (first(tid), tid))


def queue(
    core: str, att: Attack, rules: list[dict], ways: dict, asked: Mapping, only: Collection[str] | None = None
) -> dict:
    """What the user still has to answer, for the techniques the rules are tagged with (only = of these techniques):
    {'quick' (one known way), 'choice' (several), 'answered', 'open': {technique: {rule without an answer: why it is asked about}},
    'no_ways' (MITRE lists none), 'owner' (nothing is open but a rule waits for its owner: neither open nor answered)}."""
    tagged = {
        t for r in rules for t in r.get('techniques') or [] if t in att.techniques and (only is None or t in only)
    }
    found = open_rules(core, rules, ways, asked)
    waiting = {t: mine for t, rs in found.items() if (mine := {r: why for r, why in rs.items() if why != WAITS})}
    out: dict = {'quick': [], 'choice': [], 'answered': [], 'open': {}, 'no_ways': [], 'owner': []}
    for tid in in_order(att, tagged):
        rows = wy.rows(core, ways, tid)
        if not rows:
            out['no_ways'].append(tid)
        elif tid in waiting:
            out['quick' if len(rows) == 1 else 'choice'].append(tid)
            out['open'][tid] = waiting[tid]
        elif tid in found:
            out['owner'].append(tid)
        else:
            out['answered'].append(tid)
    return out


def of_set(settings: Settings, name: str, only: Collection[str] | None = None) -> dict:
    """queue() of a rule set as it is saved."""
    att, read = attack(settings.core), rulesets.read
    ways, asked = rulesets.read_ways(settings, name), rulesets.read_asked(settings, name)
    return queue(settings.core, att, read(settings, name), ways, asked, only)


def rule_id(label: str) -> str:
    """A short name for a rule in an address: a rule's own name does not belong in the log of a web server."""
    return hashlib.sha256(label.casefold().encode()).hexdigest()[:10]


def groups_of(tid: str, rules: list[dict], ways: dict, split: bool = False) -> list[list[dict]]:
    """The rules of a technique (tagged with it, or on one of its ways), those that say the same together (hints.alike_rules; split =
    every rule alone). Rules with different answers are never together."""
    on: dict[tuple, set[str]] = {}
    for e in ways.get(tid) or []:
        for r in e.get('rules') or []:
            on.setdefault(wy.rule_key(r), set()).add(wy.norm(e['way']))
    mine = [r for r in rules if tid in (r.get('techniques') or []) or myrules.key(r) in on]
    out = []
    for g in [[r] for r in mine] if split else hints.alike_rules(mine):
        same: dict[frozenset, list[dict]] = {}
        for r in g:
            same.setdefault(frozenset(on.get(myrules.key(r), ())), []).append(r)
        out += same.values()
    return out


def questions(
    tid: str, rules: list[dict], ways: dict, waiting: Collection[str] | None, split: bool = False
) -> list[dict]:
    """The rules of a technique as questions, one per rule (or per group of alike rules): [{'id', 'rules' (labels), 'n', 'of' (its place
    among all rules of the technique)}]. waiting = only the rules without an answer; None = all of them (to change answers)."""
    groups, out = groups_of(tid, rules, ways, split), []
    for n, g in enumerate(groups, 1):
        labels = [x for x in map(myrules.label, g) if waiting is None or x in waiting]
        if labels:
            out.append({'id': rule_id(labels[0]), 'rules': labels, 'n': n, 'of': len(groups)})
    return out


def first(q: Mapping, ids: Collection[str]) -> dict:
    """A queue() with the techniques of these ids in front (those of the threat that was assessed last); nothing else changes."""
    front = lambda tids: [t for t in tids if t in ids] + [t for t in tids if t not in ids]
    return {**q, 'quick': front(q['quick']), 'choice': front(q['choice'])}


def screens(q: Mapping, rules: list[dict], ways: dict) -> list[tuple[str, str]]:
    """The questions with several ways in order: [(technique, id of the rule)]."""
    return [(t, x['id']) for t in q['choice'] for x in questions(t, rules, ways, q['open'][t])]


def after(before: list[tuple[str, str]], now: list[tuple[str, str]], here: tuple[str, str]) -> tuple[str, str] | None:
    """The next question after this one (before = the list it was in, now = those still open). What the user skipped comes back at the end."""
    left = [x for x in now if x != here]
    later = before[before.index(here) + 1 :] if here in before else [x for x in before if x[0] != here[0]]
    return next((x for x in later if x in left), left[0] if left else None)


def _elsewhere(way: str, env: wy.Env) -> str:
    """Why this way may not be possible here: the place its name says, when no machine group of the user is such a place."""
    mine = {p for g in env.groups for p in g.platforms}
    if not env.groups or any(not g.platforms for g in env.groups):
        return ''
    for x in way.replace('/', ' ').replace('-', ' ').split():
        for place, platforms in PLACES.items():
            if x.strip('()').casefold() == place.casefold() and not mine & {p.casefold() for p in platforms}:
                return x.strip('()')
    return ''


def card(
    core: str,
    att: Attack,
    rules: list[dict],
    ways: dict,
    env: wy.Env,
    tid: str,
    waiting: Collection[str] | None = None,
    split: bool = False,
) -> dict:
    """One technique: its ways, its rules as questions (questions()), and which ways share words with each of them."""
    rows = wy.rows(core, ways, tid, env)
    by_label = {myrules.label(r): r for r in rules}
    asks = questions(tid, rules, ways, waiting, split)
    for x in asks:
        found: dict[str, list[str]] = {}
        for label in x['rules']:
            for k, ws in hints.fits(core, tid, rows, words_of(by_label[label])).items():
                found[k] = list(dict.fromkeys(found.get(k, []) + ws))
        x['fits'] = found
    for i, w in enumerate(rows):
        w['n'] = i
        w['elsewhere'] = '' if w['choice'] or w['own'] else _elsewhere(w['way'], env)
        w['all_steps'] = [
            [{'step': s, 'log': log, 'seen': seen} for s, (log, seen) in zip(steps, look, strict=True)]
            for steps, look in zip(w['steps'], w['seen'], strict=True)
        ]
    return {
        'id': tid,
        'name': att.name(tid),
        'tactics': [att.tactic_name(t) for t in att.techniques[tid].get('tactics') or []],
        'rows': rows,
        'asks': asks,
        'reviewed': wy.reviewed(rows),
        'machines': machines.about(env.groups, att.techniques[tid].get('platforms') or []),
        'reach': [
            {
                'l': x,
                's': int(r.get('score') or 0),
                'g': []
                if 'all' in {str(a).casefold() for a in r.get('applies_to') or ['all']}
                else list(r['applies_to']),
            }
            for x, r in by_label.items()
            if tid in (r.get('techniques') or []) or any(x in w['rules'] for w in rows)
        ],
    }


def ask(core: str, c: dict, one: Mapping, merged: Mapping[int, str], texts: Iterable[str] = ()) -> dict:
    """One question of a card(): one = the rule (of c['asks']), merged = {number of a way: the way the user just said it is the same as,
    '' = none}, texts = what is known of each rule in words. Adds 'lines': the ways to choose from. Ways that count as one are one line,
    with the other names in 'also'."""
    mine, steps = set(one['rules']), hints.steps_for(core, c['id'], c['rows'], texts)
    for w in c['rows']:
        w['repeats'] = merged.get(w['n'], w['repeats'])
        w['on'] = bool(mine & set(w['rules']))
        w['others'] = [x for x in w['rules'] if x not in mine]
        w['fit'] = one['fits'].get(wy.norm(w['way']), [])
        w['look'] = steps.get(wy.norm(w['way']), [])
    at = {wy.norm(w['way']): w for w in c['rows']}
    lines = [w for w in c['rows'] if wy.norm(w['repeats']) not in at]
    for w in lines:
        w['also'] = [x for x in c['rows'] if x['repeats'] and wy.norm(x['repeats']) == wy.norm(w['way'])]
        w['on'] = w['on'] or any(x['on'] for x in w['also'])
        w['others'] = list(dict.fromkeys(w['others'] + [r for x in w['also'] for r in x['others']]))
        w['fit'] = w['fit'] or next((x['fit'] for x in w['also'] if x['fit']), [])
    lines.sort(key=lambda w: (w['choice'] == wy.NA, not w['fit']))  # ways with a hint first
    return {**c, 'one': one, 'lines': lines, 'hidden': [w for w in c['rows'] if w not in lines]}


MAX_WORDS = 4000  # characters of a search that are compared with the steps


def twins(core: str, c: Mapping) -> list[dict]:
    """The pairs of ways of a card() that may be one attack described twice (hints.pairs), also those the user already joined."""
    return hints.pairs(core, c['id'], c['rows'], joined=True)


def words_of(rule: Mapping) -> str:
    """What is known of a rule in words, for the hints. The start of a long search says enough."""
    return ' '.join(str(rule.get(k) or '')[:MAX_WORDS] for k in ('name', 'note', myrules.LOOKS)).strip()


def sums(core: str, ways: dict, env: wy.Env, only: Collection[str] | None = None) -> dict:
    """The counts of the saved answers: of a rule set, or of the techniques of a threat (only)."""
    return wy.summary(core, {t: es for t, es in ways.items() if only is None or t in only}, env)
