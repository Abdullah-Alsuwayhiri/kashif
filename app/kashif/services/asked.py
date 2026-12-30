"""Which rules the user was asked about, per technique: the part `asked` of a rule-set file.

The choices per way (services/ways.py) say which rules catch a way. They do not say whether a rule that is on none of them was asked
about. Without that, a new rule on a technique that was answered with another rule looked like "catches none of the ways". So every
answer leaves a mark: the rule, and what it looked like then. A rule without a mark was never asked about (a rule that is on a way
was, even when the answer is from before the marks). A rule whose telling words, search or machine groups changed since is asked
about again; its earlier answer stays until then.

"Not my rule" is a mark too, with the day it was pressed (`owner`): somebody else has to answer for this rule and this technique. It is not
an answer. Until one comes, nothing is counted as covered by it. Its other fields are written so that Kashif 1.1.0, which does not know
this mark, asks the question again.
"""

import datetime as dt
import hashlib
from collections.abc import Iterable, Mapping

from . import hints, myrules
from . import ways as wy

NEW, NAME, GROUPS, SEARCH = 'new', 'name', 'groups', 'search'  # why a rule is asked about
WAITS = 'owner'  # why it is not asked about, although nobody answered: its owner has to
OWNER = 'waiting for the owner'  # in the place of the rule's words: no rule has them, so an older Kashif asks again


def clean(raw: object) -> dict[str, list[dict]]:
    """The `asked` part of a rule-set file, without entries that cannot be read (the file may be edited by hand)."""
    out: dict[str, list[dict]] = {}
    for tid, entries in (raw if isinstance(raw, dict) else {}).items():
        for e in entries if isinstance(entries, list) else []:
            rule = e.get('rule') if isinstance(e, dict) else None
            if not isinstance(rule, list | tuple) or len(rule) != 2 or not rule[1]:
                continue
            groups = e.get('groups') if isinstance(e.get('groups'), list) else ['all']
            out.setdefault(str(tid), []).append(
                {
                    'rule': [str(rule[0] or ''), str(rule[1])],
                    'words': str(e.get('words') or ''),
                    'groups': [str(g) for g in groups],
                    'search': str(e.get('search') or ''),
                    **({'owner': day} if (day := _day(e.get('owner'))) else {}),
                }
            )
    return out


def _day(value: object) -> str:
    try:
        return dt.date.fromisoformat(str(value)).isoformat()
    except ValueError:
        return ''


def _words(rule: Mapping) -> str:
    return ' '.join(sorted(hints.telling(rule.get('name'))))


def _groups(rule: Mapping) -> list[str]:
    return sorted({str(g).casefold() for g in rule.get('applies_to') or ['all']})


def _search(rule: Mapping) -> str:
    """A checksum: the search itself is kept with the rule only."""
    text = ' '.join(str(rule.get(myrules.LOOKS) or '').split()).casefold()
    return hashlib.sha256(text.encode()).hexdigest()[:16] if text else ''


def mark(rule: Mapping) -> dict:
    """What the rule looks like now."""
    return {
        'rule': [rule.get('system') or '', rule['name']],
        'words': _words(rule),
        'groups': _groups(rule),
        'search': _search(rule),
    }


def not_mine(rule: Mapping, day: str) -> dict:
    """The mark of "Not my rule": who owns the rule has to answer. day = when it was pressed."""
    return {
        'rule': [rule.get('system') or '', rule['name']],
        'words': OWNER,
        'groups': _groups(rule),
        'search': '',
        'owner': day,
    }


def hand_over(
    asked: Mapping[str, list[dict]], rules: Iterable[Mapping], pairs: Iterable[tuple[str, tuple]], day: str
) -> dict[str, list[dict]]:
    """The marks after "Not my rule" on these (technique, rule key) pairs. The other marks stay as they are."""
    by, out = {myrules.key(r): r for r in rules}, {t: list(es) for t, es in asked.items()}
    for t, k in pairs:
        out[t] = [e for e in out.get(t, []) if _key(e) != k] + [not_mine(by[k], day)]
    return out


def waiting(rules: Iterable[Mapping], asked: Mapping[str, list[dict]]) -> list[dict]:
    """The questions that wait for the owner of a rule: [{'technique', 'rule' (label), 'tool', 'day'}], oldest first. Only while the rule
    still names the technique."""
    by = {myrules.key(r): r for r in rules}
    out = [
        {'technique': t, 'rule': myrules.label(r), 'tool': r.get('system') or '', 'day': e['owner']}
        for t, es in asked.items()
        for e in es
        if e.get('owner') and (r := by.get(_key(e))) and t in (r.get('techniques') or [])
    ]
    return sorted(out, key=lambda x: (x['day'], x['tool'].casefold(), x['rule'].casefold(), x['technique']))


def _reason(rule: Mapping, then: Mapping) -> str:
    return WAITS if then.get('owner') else why(rule, then)


def why(rule: Mapping, then: Mapping) -> str:
    """What changed in a rule since it was asked about, when that can change the answer ('' = nothing). Fewer machine groups change
    the count by themselves (ways.Env.reach), and a search that is written down for the first time says nothing new about the rule."""
    now = mark(rule)
    if now['words'] != then['words']:
        return NAME
    if then['search'] and now['search'] and now['search'] != then['search']:
        return SEARCH
    if 'all' not in then['groups'] and not set(now['groups']) <= set(then['groups']):
        return GROUPS
    return ''


def _key(e: Mapping) -> tuple[str, str]:
    return myrules.key({'system': e['rule'][0], 'name': e['rule'][1]})


def open_rules(core: str, rules: Iterable[Mapping], ways: dict, asked: Mapping[str, list[dict]]) -> dict[str, dict]:
    """{technique: {label of a rule that is tagged with it and has no answer yet: why it is asked about}}. Only techniques MITRE lists ways
    for. While a technique is not reviewed, every rule of it is open. A rule that waits for its owner is open too (WAITS)."""
    out: dict[str, dict] = {}
    done: dict[str, bool] = {}
    on = {t: {k for e in es for k in map(wy.rule_key, e.get('rules') or [])} for t, es in ways.items()}
    marks = {t: {_key(e): e for e in es} for t, es in asked.items()}
    for r in rules:
        k = myrules.key(r)
        for tid in r.get('techniques') or []:
            if tid not in done:
                rows = wy.rows(core, ways, tid)
                done[tid] = wy.reviewed(rows)
                if not rows:
                    done[tid] = None
            if done[tid] is None:
                continue
            then = marks.get(tid, {}).get(k)
            reason = _reason(r, then) if then else '' if k in on.get(tid, ()) else NEW
            if reason or not done[tid]:
                out.setdefault(tid, {})[myrules.label(r)] = reason or NEW
    return out


def cleared(old: Mapping, new: Mapping, ways: dict, asked: Mapping[str, list[dict]]) -> dict[str, list[str]]:
    """The answers a rule loses when it is saved as new: {technique it no longer names: the ways it catches there ([] = "none of them")}."""
    k, out = myrules.key(old), {}
    for t in old.get('techniques') or []:
        if t in new.get('techniques', ()):
            continue
        on = [e['way'] for e in ways.get(t, []) if k in map(wy.rule_key, e.get('rules') or [])]
        if on or any(_key(e) == k for e in asked.get(t, [])):
            out[t] = on
    return out


def joined(mine: Mapping[str, list[dict]], more: Mapping[str, list[dict]]) -> dict[str, list[dict]]:
    """The marks of two rule sets; for a rule that is in both, those of the first."""
    out = {t: list(es) for t, es in mine.items()}
    for t, es in more.items():
        have = {_key(e) for e in out.get(t, [])}
        out[t] = [*out.get(t, []), *(e for e in es if _key(e) not in have)]
    return out


def after(
    asked: Mapping[str, list[dict]],
    old: tuple[list[dict], dict],
    new: tuple[list[dict], dict],
    renamed: Mapping[tuple, tuple] | None = None,
    answered: Iterable[tuple[str, tuple]] = (),
) -> dict[str, list[dict]]:
    """The marks after a save. old and new = (rules, ways); renamed = {old key: new key}; answered = the (technique, rule key) pairs the
    user was asked about and answered. A rule whose ways changed in this save was looked at too."""
    renamed = renamed or {}
    marks = {(t, _key(e)): e for t, es in asked.items() for e in es}
    before, now = _on(old[1]), _on(new[1])
    was = {myrules.key(r): r for r in old[0]}
    for t, k in before:  # answers from before there were marks
        if (t, k) not in marks and k in was:
            marks[t, k] = mark(was[k])
    marks = {(t, renamed.get(k, k)): e for (t, k), e in marks.items()}
    before = {(t, renamed.get(k, k)): ws for (t, k), ws in before.items()}
    looked = {*answered, *(x for x in now if now[x] != before.get(x)), *(x for x in before if x not in now)}
    out: dict[str, list[dict]] = {}
    for r in new[0]:
        k = myrules.key(r)
        for t in r.get('techniques') or []:
            e = mark(r) if (t, k) in looked else marks.get((t, k))
            if e:
                out.setdefault(t, []).append({**e, 'rule': [r.get('system') or '', r['name']]})
    return out


def _on(ways: dict) -> dict[tuple, set[str]]:
    """{(technique, rule key): the ways it is on}"""
    out: dict[tuple, set[str]] = {}
    for t, es in ways.items():
        for e in es:
            for r in e.get('rules') or []:
                out.setdefault((t, wy.rule_key(r)), set()).add(wy.norm(e['way']))
    return out
