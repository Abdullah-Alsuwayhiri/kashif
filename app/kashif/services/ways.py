"""Detection by ways: the known ways to do a technique, and which of them the user has a rule for.

One rule does not cover a technique that can be done in several ways. The list of ways is MITRE's ("technique
implementations" of CTID's Summiting the Pyramid, bundled unmodified). A RULE STATES THE WAYS IT DETECTS: in its form, on the
ways page, in the ways workbook, or in the `ways` column of a rules file. All of them write the same place, the part `ways` of
the rule set's file:

    ways:
      T1059.001:
        - {way: PowerShell execution, choice: other, repeats: PowerShell command execution}   # counted as one with that way
        - {way: PowerShell command execution, choice: rule, rules: [[SIEM, Encoded PowerShell], [EDR, PS alert]]}
        - {way: PowerShell script file execution, choice: none}
        - {way: PowerShell from our build server, choice: na, own: true}                  # cannot happen here

(Files from before several rules per way have `rule: [system, name]`; clean() reads both.) A way can also be left out of the count,
with a reason: `na`, or `other` with the way it repeats (files from before that have no name there, and keep working). A technique
is reviewed when every way of it has a choice. The count (ways with a rule, of the counted ways) is a guide
beside DeTT&CT's detection score. It never changes a score.

A way is covered when a rule that gives an alert (score 1 or more) reaches every machine group the way can happen on; `machines:
[domain-controllers]` beside a way names those groups when the user said so. A rule for some of them makes it partly covered (Env).
"""

import functools
import hashlib
import json
import math
import os
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from ..engine.attack import Attack, attack
from . import machines, myrules

FILE = os.path.join('ways', 'implementation_catalog_with_attack_components.xlsx')
RULE, NONE, NA, OTHER = 'rule', 'none', 'na', 'other'
CHOICES = (RULE, NONE, NA, OTHER)
NO_RULE = 'No rule'
REASONS = {NA: 'Cannot happen in my environment', OTHER: 'Repeats another way of this technique'}  # not counted
NOTE = (
    'The list of ways comes from MITRE (CTID, Summiting the Pyramid) and was written with the help of a language model. '
    'Some ways overlap, and some may be missing. The count is a guide, not a measurement.'
)
MAX_NAME = 200
NO_COMPONENT = 'No Equivalent Component'  # the catalogue's words
ALIKE = 0.55  # how close two descriptions must be for the hint "looks like" (see alike())
ALIKE_NAMED = 0.4  # the same when the names say the same: "Remote Service Creation", "Remote Windows Service Creation"


# ------------------------------------------------------------------ MITRE's list
def norm(name: object) -> str:
    """The same way whatever the spelling: letters and digits only ("Space\u2011After\u2011Filename" = "Space after Filename")."""
    return re.sub(r'[\W_]+', '', str(name or '').casefold())


@functools.lru_cache(maxsize=4)
def catalogue(core: str) -> dict[str, list[dict]]:
    """{technique: [{'way', 'steps': [[step, ...], ...], 'logs': [data component], 'scored': has MITRE's confidence score,
    'seen': [[(data component, what the event looks like in the log), ...], ...] (one per step), 'text': words for alike()}]}
    for the techniques of ATT&CK 18.1, in the file's order.
    A way listed twice under one technique is one way (its step lists are kept apart); {} when the file is not there."""
    try:
        with open(os.path.join(core, FILE), 'rb') as f:
            table = myrules.xlsx_table(f.read())
    except FileNotFoundError:
        return {}
    col = {h: i for i, h in enumerate(table[0])}
    tid, way, number, step, logs, seen, score = (
        col[h]
        for h in (
            'ATT&CK Technique ID',
            'Technique Implementation',
            'Implementation Step Number',
            'Implementation Step',
            'ATT&CK Data Component (v19)',
            'Detection Observable',
            'Confidence Score',
        )
    )
    known, found = attack(core).techniques, {}
    for r in table[1:]:
        r = r + [''] * (len(table[0]) - len(r))  # the sheet leaves empty cells at the end of a row out
        t, name = r[tid].strip(), ' '.join(r[way].split())
        if t not in known or not name:
            continue
        w = found.setdefault(t, {}).setdefault(
            norm(name), {'way': name, 'lists': [{}], 'logs': {}, 'scored': False, 'text': name}
        )
        n = int(float(r[number] or 0))
        if n in w['lists'][-1]:  # the numbers start again: the same way, described a second time
            w['lists'].append({})
        w['lists'][-1][n] = (' '.join(r[step].split()), r[logs].strip(), ' '.join(r[seen].split()))
        w['scored'] = w['scored'] or bool(r[score].strip())
        w['text'] += f' {r[step]} {r[seen]}'
        w['logs'].update({x.strip(): 1 for x in r[logs].split(';') if x.strip() and x.strip() != NO_COMPONENT})
    return {
        t: [
            {
                'way': w['way'],
                'steps': [[x[n][0] for n in sorted(x)] for x in w['lists']],
                'seen': [[x[n][1:] for n in sorted(x)] for x in w['lists']],
                'logs': list(w['logs']),
                'scored': w['scored'],
                'text': w['text'],
            }
            for w in ws.values()
        ]
        for t, ws in found.items()
    }


@functools.lru_cache(maxsize=4)
def alike(core: str) -> dict[str, dict[str, str]]:
    """{technique: {way (norm): the way it looks like}}: a hint where to compare two ways, never a decision.

    MITRE's list has real repeats, for example two ways of T1021.002 with the same steps. They come from two descriptions of
    one technique: in some techniques a part of the ways has a confidence score and a part has none, and the same way is
    in both parts. So a pair is hinted only across the two parts, when each is the closest of the other part to the other one, and
    their words (names three times, steps, what is seen in the logs; common words count little) are close enough. Two names with
    the same words ("Windows" and endings do not count) need less. Comparing the
    words alone would also pair ways that are truly different (over ICMP and over UDP): those are in the same part."""
    ways = catalogue(core)
    drop = re.compile(r'(?<=\w{4})(ation|ing|ed|es|s)$')
    title = lambda way: {drop.sub('', x) for x in re.findall(r'[a-z0-9]{2,}', way.casefold())} - {'window'}
    words = lambda s: [drop.sub('', x) for x in re.findall(r'[a-z0-9]{2,}', s.casefold())]
    texts = {(t, w['way']): Counter(words(w['way']) * 2 + words(w['text'])) for t, ws in ways.items() for w in ws}
    known = Counter(x for c in texts.values() for x in c)

    def vector(way: tuple[str, str]) -> dict[str, float]:
        v = {x: (1 + math.log(n)) * math.log(len(texts) / known[x]) for x, n in texts[way].items()}
        size = math.sqrt(sum(x * x for x in v.values())) or 1
        return {k: x / size for k, x in v.items()}

    out: dict[str, dict[str, str]] = {}
    for t, ws in ways.items():
        parts = [[w['way'] for w in ws if w['scored'] is s] for s in (False, True)]
        if not all(parts):
            continue
        vs = {n: vector((t, n)) for part in parts for n in part}
        close = {(a, b): sum(x * vs[b].get(k, 0) for k, x in vs[a].items()) for a in parts[0] for b in parts[1]}
        for (a, b), c in close.items():
            least = ALIKE_NAMED if title(a) == title(b) else ALIKE
            if c >= least and c == max(close[a, y] for y in parts[1]) == max(close[x, b] for x in parts[0]):
                out.setdefault(t, {}).update({norm(a): b, norm(b): a})
    return out


# ------------------------------------------------------------------ the user's choices
def clean(raw: object) -> dict[str, list[dict]]:
    """The `ways` part of a rule-set file, without entries that cannot be read (the file may be edited by hand)."""
    out: dict[str, list[dict]] = {}
    for tid, entries in (raw if isinstance(raw, dict) else {}).items():
        for e in entries if isinstance(entries, list) else []:
            if not isinstance(e, dict) or not str(e.get('way') or '').strip() or e.get('choice') not in CHOICES:
                continue
            x = {'way': str(e['way']).strip(), 'choice': e['choice']}
            if x['choice'] == RULE:
                rules = e.get('rules') if isinstance(e.get('rules'), list) else [e.get('rule')]
                rules = [r for r in rules if isinstance(r, list | tuple) and len(r) == 2 and r[1]]
                if not rules:
                    continue
                x['rules'] = [[str(system or ''), str(name)] for system, name in rules]
            if x['choice'] == OTHER and str(e.get('repeats') or '').strip():
                x['repeats'] = str(e['repeats']).strip()
            if e.get('own') is True:
                x['own'] = True
            if isinstance(e.get('machines'), list) and (
                only := [str(m).strip() for m in e['machines'] if str(m).strip()]
            ):
                x['machines'] = only
            out.setdefault(str(tid), []).append(x)
    return out


def follow_rules(ways: dict, rules: Iterable[dict], renamed: Mapping[tuple, tuple] | None = None) -> dict:
    """The choices after the rules changed: a renamed rule is followed, a rule that is gone is taken off its ways
    (a way without any rule left becomes "No rule").
    renamed = {old key: new key} (myrules.key)."""
    now = {myrules.key(r): r for r in rules}
    out: dict[str, list[dict]] = {}
    for tid, entries in ways.items():
        for e in entries:
            e = dict(e)
            if e['choice'] == RULE:
                keys = [(renamed or {}).get(k, k) for k in map(rule_key, e['rules'])]
                e['rules'] = [[now[k].get('system') or '', now[k]['name']] for k in dict.fromkeys(keys) if k in now]
                if not e['rules']:
                    e.pop('rules')
                    e['choice'] = NONE
            out.setdefault(tid, []).append(e)
    return out


def rule_key(rule: Iterable[str]) -> tuple[str, str]:
    """myrules.key of a rule as the choices name it: [system, name]."""
    system, name = rule
    return myrules.key({'system': system, 'name': name})


def _label(rule: Iterable[str]) -> str:
    system, name = rule
    return myrules.label({'system': system, 'name': name})


def not_applicable(ways: dict) -> dict:
    """Only the ways that cannot happen in the environment: what a new rule set can take over from another one."""
    out = {t: [dict(e) for e in entries if e['choice'] == NA] for t, entries in ways.items()}
    return {t: es for t, es in out.items() if es}


# ------------------------------------------------------------------ which machines the rules of a way reach
FULL, PART, ELSEWHERE, LOGGED = 'full', 'part', 'elsewhere', 'logged'


@dataclass(frozen=True)
class Env:
    """What decides how far the rules of a way reach: the rules (by myrules.key), the machine groups and the ATT&CK techniques."""

    rules: Mapping[tuple, Mapping]
    groups: list[machines.Machines]
    techniques: Mapping[str, Mapping]

    @classmethod
    def of(cls, rules: Iterable[Mapping], groups: list[machines.Machines], att: Attack) -> 'Env':
        """The surroundings of one rule set with these machine groups."""
        return cls({myrules.key(r): r for r in rules}, groups, att.techniques)

    def here(self, tid: str) -> list[str]:
        """The machine groups a technique can happen on."""
        return machines.about(self.groups, (self.techniques.get(tid) or {}).get('platforms') or [])

    def reach(self, tid: str, rules: Iterable[Iterable[str]], only: list[str]) -> tuple[str, list[str]]:
        """(state, names of machine groups) of a way with these rules. only = the groups the way can happen on, when the user said so.

        full = a rule for all machines, or the rules together reach every group the way can happen on; part = some of them (named);
        elsewhere = the rules run only on groups it cannot happen on (named); logged = every rule has score 0, which gives no alert."""
        mine = [self.rules[k] for k in map(rule_key, rules) if k in self.rules]
        alerting = [r for r in mine if int(r.get('score') or 0) > 0]
        if not alerting:
            return (LOGGED if mine else FULL), []
        on = {a.casefold(): a for r in alerting for a in r.get('applies_to') or ['all']}
        if 'all' in on:
            return FULL, []
        need = only or self.here(tid)
        here = [a for k, a in on.items() if not need or k in {n.casefold() for n in need}]
        if need and len(here) == len({n.casefold() for n in need}):
            return FULL, []
        return (PART, sorted(here, key=str.casefold)) if here else (ELSEWHERE, sorted(on.values(), key=str.casefold))


def covered(w: Mapping) -> bool:
    """Does the way count as covered? Runs and files from before the states have none: a rule was enough."""
    return w['choice'] == RULE and w.get('state', FULL) == FULL


def only_on(names: Iterable[str]) -> str:
    """“workstations only”"""
    return f'{machines.listed(names)} only'


def rules_text(w: Mapping) -> str:
    """The rules of a way, with what limits them: "SIEM: Name; workstations only"."""
    text, state = ', '.join(w['rules']), w.get('state', FULL)
    if state == LOGGED:
        return f'{text}: logged only, no alert'
    if state == PART:
        return f'{text}; {only_on(w["at"])}'
    return f'{text} runs on {only_on(w["at"])}' if state == ELSEWHERE else text


# ------------------------------------------------------------------ one technique
def rows(core: str, ways: dict, tid: str, env: Env | None = None) -> list[dict]:
    """MITRE's ways of a technique, then the user's own: [{'way', 'own', 'steps', 'logs', 'choice' ('' = none yet), 'rules' (labels),
    'repeats' (the way it is counted as one with), 'like' (a hint: alike()), 'machines' (the only groups it can happen on; [] = no
    limit), and with env: 'state', 'at' (Env.reach)}]."""
    saved = {norm(e['way']): e for e in ways.get(tid) or []}
    listed = [{'own': False, **w} for w in catalogue(core).get(tid, [])]
    names = {norm(w['way']) for w in listed}
    listed += [
        {'way': e['way'], 'own': True, 'steps': [], 'seen': [], 'logs': []} for k, e in saved.items() if k not in names
    ]
    for w in listed:
        e = saved.get(norm(w['way']), {})
        w['choice'] = e.get('choice', '')
        w['rules'] = [_label(r) for r in e.get('rules') or []]
        w['repeats'] = e.get('repeats', '')
        w['machines'] = e.get('machines') or []
        if env and w['choice'] == RULE:
            w['state'], w['at'] = env.reach(tid, e['rules'], w['machines'])
        w['like'] = alike(core).get(tid, {}).get(norm(w['way']), '')
    return listed


def none_listed(core: str, tid: str) -> bool:
    """MITRE's list is there, and has no way for this technique: there is nothing to review, so it is never "not reviewed"."""
    return bool(catalogue(core)) and not catalogue(core).get(tid)


def reviewed(ways_rows: list[dict]) -> bool:
    """Every way has a choice (and there is at least one way)."""
    return bool(ways_rows) and all(w['choice'] for w in ways_rows)


def count(ways_rows: list[dict]) -> tuple[int, int]:
    """(covered ways, counted ways). A way with several rules counts once."""
    return sum(map(covered, ways_rows)), sum(w['choice'] not in REASONS for w in ways_rows)


def partly(ways_rows: Iterable[Mapping]) -> int:
    """How many counted ways have a rule on some of their machines only. They are not among the covered ones."""
    return sum(w['choice'] == RULE and w.get('state') == PART for w in ways_rows)


def left_out(ways_rows: Iterable[Mapping]) -> dict[str, int]:
    """How many ways are not counted, per reason: {'na': 1, 'other': 2} (without the reasons that are not used)."""
    return {k: n for k, n in Counter(w['choice'] for w in ways_rows).items() if k in REASONS}


def left_text(left: Mapping[str, int], where: str = 'here') -> str:
    """left_out() in words: "2 counted as repeats; 1 cannot happen here" ('' = every way is counted)."""
    n, na = left.get(OTHER, 0), left.get(NA, 0)
    out = [f'{n} counted as {"a repeat" if n == 1 else "repeats"}'] if n else []
    return '; '.join(out + ([f'{na} cannot happen {where}'] if na else []))


def tally(r: Mapping, where: str = 'here') -> str:
    """The count of a reviewed technique in words. It never says a bare "2 of 2" when ways were left out: "2 of 2 ways; 6 counted
    as repeats". Runs from before the second reason keep their words."""
    left = left_text(left_out(r['list']), where) if 'not_counted' in r else ''
    some = f'{n} more on some machines only' if (n := partly(r['list'])) else ''
    one = 'the catalogue lists one way' if sum(not w.get('own') for w in r['list']) == 1 else ''
    count_ = f'{r["covered"]} of {r["applicable"]} way{"" if r["applicable"] == 1 else "s"}'
    return '; '.join(x for x in (count_, some, left, one) if x)


def lines(r: Mapping, where: str = 'here') -> list[dict]:
    """The ways of a reviewed technique as labelled lines: [{'kind': 'covered' | 'part' | 'open' | 'out', 'label': 'Not covered (4)', 'by': the
    one rule that covers all of them ('' = named per way), 'ways': [text]}], without empty lines."""
    ws = r['list']
    own = lambda w: w['way'] + (' (own way)' if w.get('own') else '')
    full = [w for w in ws if covered(w)]
    by = {tuple(w['rules']) for w in full}
    shared = ', '.join(by.pop()) if len(by) == 1 and len(full) > 1 else ''
    some = [w for w in ws if w['choice'] == RULE and w.get('state') == PART]
    open_ = [w for w in ws if w['choice'] not in REASONS and w not in full and w not in some]

    def reason(w: Mapping) -> str:
        if w['choice'] == NA:
            return f'cannot happen {where}'
        return f'a repeat of “{w["repeats"]}”' if w.get('repeats') else 'marked as a repeat, without the way it repeats'

    parts = [
        ('covered', 'Covered', shared, [own(w) + ('' if shared else f' ({", ".join(w["rules"])})') for w in full]),
        ('part', 'Partly covered', '', [f'{own(w)} ({rules_text(w)})' for w in some]),
        ('open', 'Not covered', '', [own(w) + (f' ({rules_text(w)})' if w['choice'] == RULE else '') for w in open_]),
        ('out', 'Not counted', '', [f'{own(w)} ({reason(w)})' for w in ws if w['choice'] in REASONS]),
    ]
    return [{'kind': k, 'label': f'{label} ({len(t)})', 'by': b, 'ways': t} for k, label, b, t in parts if t]


def mostly_left_out(ways_rows: list[dict]) -> bool:
    """More than half of the ways of a technique are not counted: a count that can hide gaps."""
    return 2 * sum(left_out(ways_rows).values()) > len(ways_rows)


def sentence(ways_rows: list[dict]) -> str:
    """The drafted sentence: "Covered: <way> (<rule>, <rule>); ... Not covered: <way>; ...", then the ways that are not counted,
    per reason; a repeat with the way it is counted as one with."""

    def text(w: dict) -> str:
        extra = '; '.join(x for x in ('own way' if w['own'] else '', rules_text(w)) if x)
        return w['way'] + (f' ({extra})' if extra else '')

    some = [w for w in ways_rows if w['choice'] == RULE and w.get('state') == PART]
    open_ = [w for w in ways_rows if w['choice'] in (RULE, NONE) and not covered(w) and w not in some]
    lists = [('Covered', [text(w) for w in ways_rows if covered(w)])]
    lists += [('Partly covered', [text(w) for w in some]), ('Not covered', [text(w) for w in open_])]
    lists += [
        (
            f'Not counted, {reason[0].lower()}{reason[1:]}',
            [text(w) for w in ways_rows if w['choice'] == c and not w.get('repeats')],
        )
        for c, reason in REASONS.items()
    ]
    named = dict.fromkeys(w['repeats'] for w in ways_rows if w.get('repeats'))
    lists += [(f'Counted as one with {n}', [text(w) for w in ways_rows if w.get('repeats') == n]) for n in named]
    return ' '.join(f'{label}: {"; ".join(ws)}.' for label, ws in lists if ws)


def result(core: str, ways: dict, tid: str, env: Env | None = None) -> dict | None:
    """What a run keeps about a reviewed technique: {'covered', 'some' (covered on some machines only; left out when 0),
    'applicable' (= counted), 'not_counted', 'text', 'list'}; None = not reviewed.
    Runs from before the second reason have no 'not_counted': their pages keep their words."""
    ws = rows(core, ways, tid, env)
    if not reviewed(ws):
        return None
    done, applicable = count(ws)
    limited = lambda w: {'state': w['state'], 'at': w['at']} if w.get('state', FULL) != FULL else {}
    keep = [
        {k: w[k] for k in ('way', 'own', 'choice', 'rules')}
        | {k: w[k] for k in ('repeats', 'machines') if w[k]}
        | limited(w)
        for w in ws
    ]
    return {
        'covered': done,
        **({'some': n} if (n := partly(ws)) else {}),
        'applicable': applicable,
        'not_counted': len(ws) - applicable,
        'text': sentence(ws),
        'list': keep,
    }


def open_ways(result_: Mapping | None) -> list[Mapping]:
    """The counted ways of a technique that no rule covers, not even on some machines."""
    ws = (result_ or {}).get('list') or []
    return [w for w in ws if w['choice'] not in REASONS and not covered(w) and w.get('state') != PART]


def is_partly(technique: Mapping) -> bool:
    """A gap of the third kind: seen and detected, but a counted way has no rule. Techniques without visibility or
    without detection are in the two other gap rows already."""
    w = technique.get('ways')
    return bool(w) and technique['visibility'] > 0 and technique['detection'] > 0 and w['covered'] < w['applicable']


def totals(techniques: list[dict]) -> dict:
    """Of a run's techniques: {'reviewed', 'covered', 'applicable', 'not_counted', 'full', 'partly'}."""
    ws = [t['ways'] for t in techniques if t.get('ways')]
    return {
        'reviewed': len(ws),
        'covered': sum(w['covered'] for w in ws),
        **({'some': n} if (n := sum(w.get('some', 0) for w in ws)) else {}),
        'applicable': sum(w['applicable'] for w in ws),
        'not_counted': sum(w.get('not_counted', 0) for w in ws),
        'full': sum(1 for w in ws if w['applicable'] and w['covered'] == w['applicable']),
        'partly': sum(1 for t in techniques if is_partly(t)),
    }


def summary(core: str, ways: dict, env: Env | None = None) -> dict:
    """totals() of a rule set as it is now."""
    return totals([{'ways': r, 'visibility': 0, 'detection': 0} for t in ways if (r := result(core, ways, t, env))])


def comparable(result_: Mapping | None) -> list[tuple] | None:
    """The choices of a run's technique in one form, whether the run is from before several rules per way or after."""
    if not result_:
        return None
    rules = lambda w: w.get('repeats') or '; '.join(
        w['rules'] if 'rules' in w else [w['rule']] if w.get('rule') else []
    )
    limit = lambda w: ': '.join([w['state'], ', '.join(w['at'])]) if w.get('state', FULL) != FULL else ''
    return [(w['way'], w['own'], w['choice'], rules(w), limit(w)) for w in result_['list']]


def fingerprint(core: str, ways: dict, technique_ids: Iterable[str], env: Env | None = None) -> str:
    """Changes when a result for these techniques would change; '' when none of them is reviewed. Made from the form choices had
    before several rules per way, so results from then are not called out of date."""
    found = {}
    for t in sorted(set(technique_ids)):
        if t in ways and (r := result(core, ways, t, env)):
            found[t] = [
                dict(zip(('way', 'own', 'choice', 'rule'), x[:4], strict=True)) | ({'limit': x[4]} if x[4] else {})
                for x in comparable(r)
            ]
    return hashlib.sha256(json.dumps(found, sort_keys=True).encode()).hexdigest()[:16] if found else ''


# ------------------------------------------------------------------ one rule: the ways it detects
def of_rule(ways: dict, rule: Mapping) -> dict[str, list[str]]:
    """{technique: [ways this rule detects]}"""
    k = myrules.key(rule)
    out: dict[str, list[str]] = {}
    for tid, entries in ways.items():
        for e in entries:
            if any(rule_key(r) == k for r in e.get('rules') or []):
                out.setdefault(tid, []).append(e['way'])
    return out


def rule_summary(core: str, ways: dict, rule: Mapping, env: Env | None = None) -> list[dict]:
    """For the rules table, per technique: {'id', 'n' (ways this rule detects; 0 = none chosen yet), 'covered' and 'of' (the counted
    ways of the technique, with all rules of the set), 'left' (left_text()), 'reviewed', 'known' (are there ways at all), 'tagged'}."""
    mine = of_rule(ways, rule)
    tagged = list(rule.get('techniques') or [])
    out = []
    for tid in tagged + [t for t in mine if t not in tagged]:
        ws = rows(core, ways, tid, env)
        n = len(mine.get(tid, []))
        done, applicable = count(ws)
        out.append(
            {
                'id': tid,
                'n': n,
                'covered': done,
                'some': partly(ws),
                'of': applicable,
                'left': left_text(left_out(ws)),
                'reviewed': reviewed(ws),
                'known': bool(ws) or not none_listed(core, tid),
                'tagged': tid in tagged,
            }
        )
    return out


def state_ways(core: str, ways: dict, rule: Mapping, chosen: Mapping[str, Iterable[str]]) -> dict[str, list[dict]]:
    """What to post to apply() so that this rule detects exactly the chosen ways of these techniques. The other rules of a way stay.
    A way that was not counted is counted again when the rule detects it. A name that is not listed is a way of the user's own."""
    label, out = myrules.label(rule), {}
    for tid, names in chosen.items():
        want = {norm(n): n for n in names}
        posted = []
        for w in rows(core, ways, tid):
            on = want.pop(norm(w['way']), None) is not None
            has = [r for r in w['rules'] if r.casefold() != label.casefold()]
            if on == (len(has) < len(w['rules'])):
                continue  # as it is
            has += [label] if on else []
            posted.append({'way': w['way'], 'own': w['own'], 'choice': RULE if has else NONE, 'rules': has})
        posted += [{'way': n, 'own': True, 'choice': RULE, 'rules': [label]} for n in want.values()]
        if posted:
            out[tid] = posted
    return out


def read_column(core: str, ways: dict, rule: Mapping, text: str) -> tuple[dict[str, list[str]], list[str]]:
    """The `ways` cell of a rule in an uploaded file: names separated by ";", each "way" or "T1059.001: way".
    ({technique: [ways]} for every technique of the rule, problems); an empty cell says nothing: ({}, [])."""
    parts = [' '.join(x.split()) for x in str(text or '').split(';') if x.strip()]
    if not parts:
        return {}, []
    known = {t: {norm(w['way']): w['way'] for w in rows(core, ways, t)} for t in rule['techniques']}
    out: dict[str, list[str]] = {t: [] for t in known}
    problems = []
    for part in parts:
        head, colon, rest = part.partition(':')
        tid = head.strip().upper()
        named = bool(colon) and bool(myrules.TID.match(tid))
        name = rest.strip() if named else part
        if named and tid not in known:
            problems.append(f'the way “{name}” is given for {tid}, but the rule does not have this technique.')
            continue
        hits = [t for t in ([tid] if named else known) if norm(name) in known[t]]
        if not hits:
            problems.append(
                f'“{name}” is not a way of {tid if named else ", ".join(known)}. Copy the name from Ways and my rules.'
            )
        elif len(hits) > 1:
            problems.append(
                f'“{name}” is a way of {" and ".join(hits)}. Write the technique first, like “{hits[0]}: {name}”.'
            )
        else:
            out[hits[0]].append(known[hits[0]][norm(name)])
    return out, problems


# ------------------------------------------------------------------ saving: the page and the workbook use the same code
@dataclass
class Outcome:
    """The rule set after a change. Nothing may be saved when there are errors."""

    rules: list[dict]
    ways: dict
    errors: list[str] = field(default_factory=list)
    new_rules: list[dict] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)  # techniques


def apply(core: str, att: Attack, rules: list[dict], ways: dict, posted: Mapping[str, list[dict]]) -> Outcome:
    """Put choices onto a rule set. posted = {technique: [{'way', 'own', 'choice', 'rules' (labels), 'new' (labels), 'repeats' (the way it
    is counted as one with), 'remove', 'unnamed' (from an old file: a repeat may have no name), 'machines' (left out = as it is)}]}.

    - Only what is posted changes; a technique whose posted choices are the saved ones is left alone.
    - A changed technique is reviewed: its ways without a choice become "No rule".
    - 'new' = the labels that may become new rules: tagged with the technique, score 1 (like a newly marked row of the
      old checklist). A rule that exists never gets a tag, because that would change scores."""
    out = Outcome([dict(r) for r in rules], {t: [dict(e) for e in es] for t, es in ways.items()})
    by_label = {myrules.label(r).casefold(): r for r in out.rules}
    made: dict[tuple, dict] = {}
    for tid, choices in posted.items():
        if tid not in att.techniques:
            out.errors.append(att.why_not(tid))
            continue
        now = rows(core, out.ways, tid)
        at = {norm(w['way']): w for w in now}
        changed = False
        for c in choices:
            name = ' '.join(str(c.get('way') or '').split())
            k = norm(name)
            if not name:
                if c.get('choice'):
                    out.errors.append(f'{tid}: write the name of your own way.')
                continue
            where = f'{tid}, “{name}”'
            w = at.get(k)
            if c.get('remove'):
                if w and w['own']:
                    now.remove(at.pop(k))
                    changed = True
                continue
            labels, problem = _choice(c, k, name, w)
            if not problem and labels:
                labels, problem = _rules(c, labels, tid, att, by_label, made)
            if problem:
                out.errors.append(f'{where}: {problem}')
                continue
            if not w:
                w = at[k] = {'way': name, 'own': True, 'choice': '', 'rules': [], 'repeats': '', 'machines': []}
                now.append(w)
                changed = True
            choice = c.get('choice') or ''
            repeats = ' '.join(str(c.get('repeats') or '').split()) if choice == OTHER else ''
            if choice == w['choice'] == OTHER:
                repeats = repeats or w['repeats']
            elif choice == OTHER and not repeats and not c.get('unnamed'):
                out.errors.append(f'{where}: say which way it repeats. A way without that name stays in the count.')
                continue
            if choice and (choice, _same(labels), norm(repeats)) != (
                w['choice'],
                _same(w['rules']),
                norm(w['repeats']),
            ):
                w['choice'], w['rules'], w['repeats'] = choice, labels, repeats
                changed = True
            only = list(dict.fromkeys(str(m) for m in c.get('machines', w['machines'])))
            if _same(only) != _same(w['machines']):
                w['machines'] = only
                changed = True
        if not changed:
            continue
        for w in now:
            w['choice'] = w['choice'] or NONE
        out.errors += [f'{tid}, “{w["way"]}”: {p}' for w in now if (p := _pointer(w, at))]
        if any(w['choice'] == OTHER and not w['repeats'] for w in now) and not count(now)[1]:
            out.errors.append(
                f'{tid}: “{REASONS[OTHER]}” needs a way that is counted, and none is left. Leave one of its ways counted.'
            )
        out.changed.append(tid)
        entries = [_entry(w, by_label) for w in now]
        if entries:
            out.ways[tid] = entries
        else:
            out.ways.pop(tid, None)  # its only way was the user's own, now removed
    out.new_rules = list(made.values())
    out.rules += out.new_rules
    return out


def _pointer(w: dict, at: Mapping[str, dict]) -> str:
    """What is wrong with the way that w is counted as one with ('' = nothing); writes its name as it is listed."""
    if not w['repeats']:
        return ''
    other = at.get(norm(w['repeats']))
    if other is None:
        return f'it is marked as a repeat of “{w["repeats"]}”, which is not a way of this technique.'
    if other is w:
        return 'a way cannot be a repeat of itself.'
    if other['choice'] in REASONS:
        return f'it is marked as a repeat of “{other["way"]}”, which is not counted either. Then neither counts. Count one of them.'
    w['repeats'] = other['way']
    return ''


def _same(labels: Iterable[str]) -> list[str]:
    return sorted({x.casefold() for x in labels})


def _choice(c: Mapping, k: str, name: str, w: dict | None) -> tuple[list[str], str]:
    """(rule labels of a posted choice, problem)."""
    if not k or len(name) > MAX_NAME:
        return [], f'a way needs a name of at most {MAX_NAME} characters, with letters or digits.'
    if not w and not c.get('own'):
        return [], 'this way is not in MITRE’s list. Mark it as your own way, or correct the name.'
    if w and c.get('own') and not w['own']:
        return [], 'this way is in MITRE’s list already.'
    choice = c.get('choice') or ''
    labels = list(dict.fromkeys(x for x in (' '.join(str(r).split()) for r in c.get('rules') or []) if x))
    if choice and choice not in CHOICES:
        return [], f'choose your rules, or a reason why it is not counted: “{"” or “".join(REASONS.values())}”.'
    if labels and choice != RULE:
        return [], 'a rule detects it, and it is also left out of the count. Take off the rule, or the reason.'
    if choice == RULE and not labels:
        return [], 'choose one of your rules, or type the name of a new one.'
    return labels, ''


def _rules(c: Mapping, labels: list[str], tid: str, att: Attack, by_label: dict, made: dict) -> tuple[list[str], str]:
    """(labels of the chosen rules as they are written, problem). Makes the rules that the choice says are new."""
    new, found = _same(c.get('new') or []), []
    for text in labels:
        r = by_label.get(text.casefold())
        if r is None and text.casefold() not in new:
            return [], f'there is no rule “{text}” in this rule set. Pick one from the list, or add it as a new rule.'
        if r is None:
            name, system = myrules.split_label(text, by_label.values())
            r, problems = myrules.check({'name': name, 'system': system, 'techniques': [tid], 'score': 1}, att)
            if problems:
                return [], ' '.join(problems)
            r = made.setdefault(myrules.key(r), r)
            by_label[myrules.label(r).casefold()] = by_label[text.casefold()] = r
        if any(r is m for m in made.values()) and tid not in r['techniques']:
            r['techniques'].append(tid)  # one new rule, chosen for ways of several techniques
        found.append(myrules.label(r))
    return list(dict.fromkeys(found)), ''


def _entry(w: dict, by_label: dict) -> dict:
    """A way as the file keeps it. Its rules are sorted: the file is the same however they were chosen."""
    e = {'way': w['way'], 'choice': w['choice']}
    if e['choice'] == RULE:
        rules = [by_label[x.casefold()] for x in sorted(w['rules'], key=str.casefold)]
        e['rules'] = [[r.get('system') or '', r['name']] for r in rules]
    if w['repeats']:
        e['repeats'] = w['repeats']
    if w['own']:
        e['own'] = True
    if w['machines'] and e['choice'] not in REASONS:
        e['machines'] = sorted(w['machines'], key=str.casefold)
    return e
