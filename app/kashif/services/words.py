"""The words for what Kashif knows about a technique, each with one meaning. Every page, the report and the export take them from here.

A state is a fact about logs or about rules. It is no judgement: no rule was ever tested."""

import datetime as dt
from typing import NamedTuple


def many(n: int, one: str, more: str = '') -> str:
    """A number and its word: 1 rule, 2 rules."""
    return f'{n} {one if n == 1 else more or one + "s"}'


class Word(NamedTuple):
    """`label` is on the screen, `means` is the one sentence that explains it."""

    label: str
    means: str


# what the logs show
WELL = Word('Visible', 'Visibility 3 or 4 on the best machine group.')
LITTLE = Word('Weak visibility', 'Visibility 1 or 2 on the best machine group.')
DARK = Word('Not visible', 'No collected log shows the technique, on any machine group.')
SOME = Word(
    'Some machines only',
    'At least one machine group has a log that shows the technique, and at least one other has none.',
)
SEEN = Word('All machines', 'Every machine group where the technique can happen has a log that shows it.')

# what the rules do
WATCH = Word(
    'With a rule',
    'A rule with a score of 1 or more names the technique, and its log is collected on the same machine group. One group is enough.',
)
PART = Word('Rule on some machines', 'With a rule, but not on every machine group where the technique can happen.')
RECORDS = Word('Records only', 'A rule with score 0: it writes the event down and tells nobody.')
CANNOT = Word(
    'Rule without logs',
    'A rule names the technique, but on at least one machine group where the rule runs no log shows it.',
)
UNSAVED = Word('Rule without score', 'A rule names the technique and the log is there, but the rule has no score.')
NO_RULE = Word('Visible, no rule', 'A log shows the technique, weak visibility included, and no rule names it.')
NO_SCORE = 'no score'  # in the place of a score
SOME_GROUPS_TAG = 'some machines only'
BY_HAND_TAG = 'score set by hand'

# the scores and the counts
RULE_SCORE = Word('Score', 'The score of the rule, on the detection scale from 0 to 5.')
DETECTION = Word(
    'Detection score',
    'One score for five things: how much of the technique the rule catches, how fast, how hard it is to get around, how little it misses, '
    'and how few false alarms it gives.',
)
WAYS = Word(
    'Ways',
    'One technique can be done in several ways. The count says how many of them have a rule. It is a guide, not a measurement: the list was '
    'written with the help of a language model.',
)
NOT_ANSWERED = Word(
    'Not reviewed', 'No answer yet which ways the rules cover. The ways of this technique are not in the count.'
)
WAITING = Word('Waiting for the owner', 'Marked “Not my rule”. The owner of the rule has to answer.')
NOT_REVIEWED = Word('Not reviewed', 'The quality of this log is still the starting value.')
OLD_NUMBERS = Word('Outdated', 'The logs, rules, answers or scores changed after the calculation.')
NOT_CALCULATED = Word('Not calculated', 'There is no calculation for these logs yet.')

NOT_TESTED = 'Rules are not tested: a score is what a person entered.'
NO_LOG = 'no logs'  # "servers: no logs"

# not on any page: each says more than Kashif knows, or something else than it means. "false alarms" is the one exception.
BANNED = (
    'ready',
    'partly ready',
    'blind',
    'quick win',
    'quick wins',
    'darker is more',
    'alarm',
    'alarms',
    'alert',
    'alerts',
    'alerting',
)
ALLOWED = ('false alarms',)


def day(when: object) -> str:
    """A date as every page writes it, from the start of an ISO date: 29 Dec 2026. Anything else stays as it is."""
    try:
        d = dt.date.fromisoformat(str(when)[:10])
    except ValueError:
        return str(when)
    return f'{d.day} {d:%b %Y}'


def moment(when: object) -> str:
    """The date and the time, where two things of one day have to be told apart: 30 Dec 2026, 10:51."""
    text = str(when)
    return f'{day(text)}, {text[11:16]}' if len(text) >= 16 and text[13] == ':' else day(text)
