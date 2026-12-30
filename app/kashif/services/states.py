"""In which state a technique is, first on one machine group and then as a whole. The words are in services/words.py.

It counts techniques. It makes no score: every score comes from techview.py, and there from DeTT&CT's file or from the rule set."""

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from . import myrules, words

# what the logs show: each technique is in exactly one
DARK, SOME, SEEN = 'dark', 'some', 'seen'
# what the rules do: each technique that a rule names is in exactly one; the others have NO_RULE
WATCH, RECORDS, CANNOT, UNSAVED, NO_RULE = 'watch', 'records', 'cannot', 'unsaved', ''
WITH_RULE, PART, NO_SCORE = 'with_rule', 'part', 'no_score'  # the figures of a page, see State.with_rule
WELL = 3  # DeTT&CT's visibility 3 (Good) and 4 (Excellent) are "visible", 1 (Minimal) and 2 (Medium) "weak visibility"
SIGHT = {DARK: words.DARK, SOME: words.SOME, SEEN: words.SEEN}
RULES = {WATCH: words.WATCH, RECORDS: words.RECORDS, CANNOT: words.CANNOT, UNSAVED: words.UNSAVED}


def label(rule: str) -> str:
    """The name of a rule state."""
    return RULES[rule].label


@dataclass(frozen=True)
class State:
    """One technique as a whole."""

    sight: str  # DARK, SOME or SEEN
    rule: str  # WATCH, RECORDS, CANNOT, UNSAVED or NO_RULE
    some_groups: bool = False  # rules watch it, but not on every machine group it can happen on
    with_rule: bool = False  # "With a rule": a rule with a score of 1 or more, and its log, on at least one machine group. The one place
    # that decides it. An assessment that saved a score of 0 says no; one that saved none does not hide the rule
    part: bool = False  # with_rule, but not on every machine group it can happen on
    by_hand: bool = False  # inside an assessment: a detection score of 1 or more, and no rule that names it
    dark_on: list[str] = field(default_factory=list)  # the machine groups without a log for it
    best: int = 0  # DeTT&CT's visibility on the machine group that sees it best
    cannot_on: list[str] = field(
        default_factory=list
    )  # the machine groups where a rule for it cannot fire: no log there


def dark(group: Mapping) -> bool:
    """No log shows the technique on this machine group: DeTT&CT's visibility is 0, or DeTT&CT has no score for the group."""
    return not group['visibility']['score']


def rule_on(group: Mapping, saved: bool = False) -> str:
    """What the rules do on one machine group. saved = inside an assessment: the detection score saved there decides, not the rule's."""
    if not group['from_rules']:
        return NO_RULE
    if dark(group):
        return CANNOT
    d = group['detection']
    score = d.get('score', -1) if saved else group['from_rules']['score']
    return WATCH if score >= 1 else RECORDS if score == 0 else UNSAVED


def cannot_fire(technique: Mapping, rule: Mapping) -> list[str]:
    """The machine groups where this rule cannot fire for this technique, [] = nowhere. The one meaning of "cannot fire" in Kashif: the rule
    runs on the group and no log there shows the technique. A rule that runs on none of the groups the technique can happen on cannot fire
    either: then these are the groups the rule names."""
    here = [g for g in technique['groups'] if myrules.covers(rule, [g['group']])]
    return [g['group'] for g in here if dark(g)] if here else list(rule.get('applies_to') or [])


def that_cannot(view: Mapping, rules: Iterable[dict]) -> list[tuple[dict, dict[str, list[str]]]]:
    """[(rule, {technique: the machine groups where it cannot fire})] of the rules that cannot fire on at least one machine group. A technique
    that can happen on none of the machine groups is not in it."""
    by_id = {t['id']: t for t in view['techniques']}
    found = [
        (
            r,
            {
                t: on
                for t in dict.fromkeys(r.get('techniques') or [])
                if t in by_id and (on := cannot_fire(by_id[t], r))
            },
        )
        for r in rules
    ]
    return [(r, on) for r, on in found if on]


def of(technique: Mapping, named: bool, saved: bool = False, elsewhere: Iterable[str] = ()) -> State:
    """The state of a technique of techview.view(). named = a rule names it, on whatever machines the rule runs. elsewhere = the machine groups
    of the rules that run on none of its groups."""
    groups = technique['groups']
    no_log = [g['group'] for g in groups if dark(g)]
    on = [rule_on(g, saved) for g in groups]
    first = lambda *order: next((s for s in order if s in on), CANNOT)
    rule = first(WATCH, RECORDS, UNSAVED) if named else NO_RULE
    # "With a rule" is one thing on every page: an assessment has no score for all machines when a rule runs on some of them only
    runs = [s == WATCH or (s == UNSAVED and rule_on(g) == WATCH) for g, s in zip(groups, on, strict=True)]
    with_rule = rule in (WATCH, UNSAVED) and any(runs)
    return State(
        sight=DARK if len(no_log) == len(groups) else SOME if no_log else SEEN,
        rule=rule,
        some_groups=rule == WATCH and any(s != WATCH for s in on),
        with_rule=with_rule,
        part=with_rule and not all(runs),
        by_hand=saved and not named and any(g['detection'].get('score', -1) >= 1 for g in groups),
        dark_on=no_log,
        best=max((g['visibility']['score'] or 0 for g in groups), default=0),
        cannot_on=list(
            dict.fromkeys([g['group'] for g, s in zip(groups, on, strict=True) if s == CANNOT] + [*elsewhere])
        ),
    )


def is_in(state: State, key: str) -> bool:
    """Is a technique in this list? The filters of the map, of its table and of a result ask here, so each has the number of count()."""
    if key in SIGHT:
        return state.sight == key
    if key == 'you_see':
        return state.sight != DARK
    if key == 'no_rule':
        return state.rule == NO_RULE and state.sight != DARK
    if key == 'well':
        return state.best >= WELL
    if key == 'little':
        return 0 < state.best < WELL
    if key == PART:
        return state.part
    if key == WITH_RULE:
        return state.with_rule
    if key == NO_SCORE:
        return state.rule == UNSAVED and not state.with_rule
    if key == CANNOT:
        return bool(state.cannot_on) or state.rule == CANNOT
    return state.rule == key


def names(rules: Iterable[Mapping]) -> set[str]:
    """The techniques that a rule names, also a rule that has no score yet."""
    return {t for r in rules for t in r.get('techniques') or []}


def of_view(view: Mapping, rules: Iterable[Mapping], saved: bool = False) -> dict[str, State]:
    """{technique: its state} for every technique of a view."""
    by: dict[str, list[Mapping]] = {}
    for r in rules:
        for tid in dict.fromkeys(r.get('techniques') or []):
            by.setdefault(tid, []).append(r)
    out = {}
    for t in view['techniques']:
        mine, here = by.get(t['id'], []), [g['group'] for g in t['groups']]
        away = [x for r in mine if not any(myrules.covers(r, [g]) for g in here) for x in cannot_fire(t, r)]
        out[t['id']] = of(t, bool(mine), saved, away)
    return out


def count(states: Iterable[State]) -> dict[str, int]:
    """How many techniques, each counted once: 'techniques'; 'dark', 'some', 'seen', 'you_see' (seen + some), which is 'well' (DeTT&CT's
    visibility is 3 or 4 on at least one machine group) + 'little' (1 or 2); 'watch', 'records', 'unsaved'; 'with_rule' (see
    State; of them 'part': not on every machine group) and 'no_score' ('unsaved' without those); 'cannot' (a rule for it cannot fire on at
    least one machine group: another group can have one, so it can be in 'watch' too); 'no_rule' (you see it, no rule names it)."""
    states = list(states)
    sight, rule = Counter(s.sight for s in states), Counter(s.rule for s in states)
    return {
        'techniques': len(states),
        **{k: sight[k] for k in SIGHT},
        'you_see': sight[SEEN] + sight[SOME],
        'well': sum(s.best >= WELL for s in states),
        'little': sum(0 < s.best < WELL for s in states),
        **{k: rule[k] for k in RULES},
        **{k: sum(is_in(s, k) for s in states) for k in (WITH_RULE, PART, NO_SCORE)},
        'cannot': sum(is_in(s, CANNOT) for s in states),
        'no_rule': sum(is_in(s, 'no_rule') for s in states),
    }
