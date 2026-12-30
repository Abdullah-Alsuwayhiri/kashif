"""The words of services/words.py, and the words no page may use."""

import glob
import os
import re

import kashif
from kashif.services import states, words

ROOT = os.path.dirname(kashif.__file__)
NEW = sorted(
    os.path.relpath(f, ROOT)
    for pattern in ('templates/*.html', 'static/*.js', 'web/*.py', 'services/*.py')
    for f in glob.glob(os.path.join(ROOT, pattern))
)
# the list of these words itself, and words that no page shows: notes for programmers, and words that Kashif looks for in rules
NOT_SHOWN = {f'services/{x}.py' for x in ('words', 'hints', 'matrix', 'myrules', 'plugins', 'ways', 'wizard')}


def banned_in(text):
    text = text.replace('role="alert"', '')  # how a message is read aloud, not a word on the page
    for ok in words.ALLOWED:
        text = text.replace(ok, '')
    return sorted({w for w in words.BANNED if re.search(rf'\b{re.escape(w)}\b', text, re.I)})


def test_the_search_finds_a_banned_word_and_knows_the_one_exception():
    assert banned_in('The rule gives no Alert.') == ['alert'] and banned_in('how few false alarms it gives') == []
    assert banned_in('nothing is already there') == [] and banned_in('A quick win') == ['quick win']


def test_no_banned_word_in_the_new_files():
    for f in set(NEW) - NOT_SHOWN:
        text = open(os.path.join(ROOT, f)).read()
        if f == 'services/words.py':
            text = text[: text.index('# not on any page')]  # the list itself
        assert banned_in(text) == [], f


def test_every_state_has_a_word_and_each_word_one_meaning():
    every = [w for w in vars(words).values() if isinstance(w, words.Word)]
    assert all(w.label and w.means.endswith('.') for w in every)
    assert len({w.means for w in every}) == len(every)
    # one word for "nobody answered yet", for a way and for a log: the column says which
    assert {w.label for w in every if [x.label for x in every].count(w.label) > 1} == {'Not reviewed'}
    assert set(states.SIGHT) | set(states.RULES) == {'dark', 'some', 'seen', 'watch', 'records', 'cannot', 'unsaved'}
