"""The states of a technique (services/states.py) on hand-made examples: each technique is in exactly one of each family."""

import itertools

import pytest

from kashif.services import states
from kashif.services.states import CANNOT, DARK, NO_RULE, RECORDS, SEEN, SOME, UNSAVED, WATCH


def group(name, visibility, rule=None, saved=None):
    return {
        'group': name,
        'visibility': {'score': visibility, 'by_hand': False},
        'detection': {'saved': False} if saved is None else {'saved': True, 'score': saved, 'by_hand': False},
        'from_rules': None if rule is None else {'score': rule, 'rules': [['SIEM', 'R']]},
        'logs': {'known': False},
    }


def technique(*groups):
    return {'id': 'T1', 'visibility': None, 'detection': None, 'groups': list(groups)}


def of(*groups, named=None, saved=False):
    named = any(g['from_rules'] for g in groups) if named is None else named
    return states.of(technique(*groups), named, saved)


@pytest.mark.parametrize(
    'visibility,sight,dark_on',
    [
        ((1, 0, 0), SOME, ['b', 'c']),
        ((4, 0), SOME, ['b']),
        ((4, None), SOME, ['b']),  # a group without any log for it: DeTT&CT gives it no score at all
        ((0, 0, 0), DARK, ['a', 'b', 'c']),
        ((None, 0), DARK, ['a', 'b']),
        ((1, 4), SEEN, []),
        ((1,), SEEN, []),
    ],
)
def test_what_the_logs_show(visibility, sight, dark_on):
    s = of(*(group(n, v) for n, v in zip('abc', visibility, strict=False)))
    assert (s.sight, s.dark_on, s.rule) == (sight, dark_on, NO_RULE)


@pytest.mark.parametrize(
    'groups,rule,some_groups',
    [
        ([group('a', 3, 2)], WATCH, False),
        ([group('a', 3, 0)], RECORDS, False),
        ([group('a', 0, 4), group('b', None, 4)], CANNOT, False),  # a rule for all groups, in the dark
        ([group('workstations', 3), group('servers', 0, 4)], CANNOT, False),  # the rule runs where no log shows it
        ([group('a', 3, 2), group('b', 3, 0)], WATCH, True),
        ([group('a', 3, 2), group('b', 3)], WATCH, True),
        ([group('a', 3, 2), group('b', 0, 2)], WATCH, True),
        ([group('a', 0, 2), group('b', 3, 0)], RECORDS, False),
    ],
)
def test_what_the_rules_do(groups, rule, some_groups):
    s = of(*groups)
    assert (s.rule, s.some_groups) == (rule, some_groups)


def test_a_rule_for_other_machines_only_cannot_fire():
    """It names the technique, and runs on no machine group the technique can happen on."""
    assert of(group('workstations', 4), named=True).rule == CANNOT


def test_inside_an_assessment_the_saved_score_decides():
    assert of(group('a', 3, 4, saved=0), saved=True).rule == RECORDS
    assert of(group('a', 3, 0, saved=2), saved=True).rule == WATCH
    # a rule for workstations only: nobody saved a score per group, the one for all is -1
    s = of(group('workstations', 3, 4, saved=-1), group('servers', 3, saved=-1), saved=True)
    assert s.rule == UNSAVED and s.sight == SEEN
    assert (
        of(group('a', 3, 4), saved=True).rule == UNSAVED and of(group('a', 3, 4)).rule == WATCH
    )  # Home knows no saved one
    assert of(group('a', 0, 4, saved=4), saved=True).rule == CANNOT
    by_hand = of(group('a', 3, saved=3), saved=True)
    assert by_hand.rule == NO_RULE and by_hand.by_hand


def test_a_rule_without_a_score_has_a_state_of_its_own():
    assert states.names([{'score': -1, 'techniques': ['T1']}, {'score': 0, 'techniques': ['T2']}]) == {'T1', 'T2'}
    assert of(group('a', 3, -1)).rule == of(group('a', 3, -1, saved=-1), saved=True).rule == UNSAVED
    assert of(group('a', 0, -1)).rule == CANNOT  # no log shows it: a score would not help
    assert states.label(UNSAVED) == 'Rule without score'
    assert states.label(WATCH) == 'With a rule'


def test_with_a_rule_is_one_thing_on_every_page():
    """A rule for some machines only is a rule, also in an assessment, which has no score for all machines then."""
    pc, other = group('workstations', 3, 4, saved=-1), group('servers', 3, saved=-1)
    for saved in (False, True):
        s = of(pc, other, saved=saved)
        assert s.with_rule and s.part and states.is_in(s, 'with_rule') and not states.is_in(s, 'no_score')
        n = states.count([s])
        assert (n['with_rule'], n['part'], n['no_score']) == (1, 1, 0)
    whole = of(group('a', 3, 2, saved=2), saved=True)
    assert whole.with_rule and not whole.part
    assert not of(group('a', 3, 4, saved=0), saved=True).with_rule  # a score of 0 was saved
    assert not of(group('a', 0, 4, saved=-1), saved=True).with_rule  # no log
    assert states.is_in(of(group('a', 3, -1, saved=-1), saved=True), 'no_score')


def test_every_technique_is_in_exactly_one_state_of_each_family():
    scores, rules, kept = (None, 0, 1, 4), (None, -1, 0, 3), (None, -1, 0, 2)
    one = [group('a', *x) for x in itertools.product(scores, rules, kept)]
    two = [group('b', *x) for x in itertools.product((None, 0, 2), (None, 0, 1), (None, 0, 2))]
    for saved in (False, True):
        every = [of(a, b, saved=saved) for a, b in itertools.product(one, two)] + [of(a, saved=saved) for a in one]
        named = [
            any(g['from_rules'] for g in gs) for gs in [*itertools.product(one, two), *((a,) for a in one)]
        ]  # in the same order
        n = states.count(every)
        assert n['dark'] + n['some'] + n['seen'] == n['techniques'] == len(every)
        assert n['you_see'] == n['some'] + n['seen']
        nowhere = sum(
            s.rule == CANNOT for s in every
        )  # `cannot` also has those with a rule that can fire on another group
        assert n['watch'] + n['records'] + nowhere + n['unsaved'] == sum(named) and n['cannot'] > nowhere
        assert all(s.sight != DARK for s in every if s.rule in (WATCH, RECORDS, UNSAVED))
