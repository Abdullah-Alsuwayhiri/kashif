"""Making the technique file again must not throw away a manual visibility score for no reason."""

import datetime as dt
import io

from ruamel.yaml import YAML

from kashif.engine.attack import attack
from kashif.services import techfiles as tf
from kashif.services.wizard import carry_detection
from tests.conftest import CORE


def _tech(tid, auto, manual=None):
    book = [{'date': dt.datetime(2026, 1, 1, 10), 'score': auto, 'comment': '', 'auto_generated': True}]
    if manual is not None:
        book.append(
            {
                'date': dt.datetime(2026, 2, 1, 10),
                'score': manual,
                'comment': 'only half of the machines',
                'auto_generated': False,
            }
        )
    det = [
        {
            'applicable_to': ['all'],
            'location': [],
            'comment': '',
            'score_logbook': [{'date': None, 'score': -1, 'comment': ''}],
        }
    ]
    return {
        'technique_id': tid,
        'technique_name': tid,
        'detection': det,
        'visibility': [{'applicable_to': ['all'], 'comment': '', 'score_logbook': book}],
    }


def _file(techs):
    buf = io.StringIO()
    doc = {
        'version': 1.2,
        'file_type': 'technique-administration',
        'name': 'x',
        'domain': 'enterprise-attack',
        'platform': ['Windows'],
        'techniques': techs,
    }
    YAML().dump(doc, buf)
    return buf.getvalue()


def test_manual_score_survives_when_its_automatic_score_did_not_move():
    old = _file([_tech('T1566.001', 3, manual=1), _tech('T1059.001', 1, manual=2), _tech('T1105', 2)])
    new = _file([_tech('T1566.001', 3), _tech('T1059.001', 3), _tech('T1105', 4)])  # a log source was added
    text, kept, dropped, kept_vis = carry_detection(new, old, attack(CORE))
    by = {t['technique_id']: t for t in YAML(typ='safe').load(text)['techniques']}
    assert kept_vis == ['T1566.001'] and kept == []
    vis = by['T1566.001']['visibility'][0]
    assert tf.current(vis)['score'] == 1 and len(vis['score_logbook']) == 2  # the user's score and its history
    assert dropped == [('T1059.001', 2, 'only half of the machines')]  # automatic went 1 -> 3: decide again
    assert tf.current(by['T1059.001']['visibility'][0])['score'] == 3
    assert tf.current(by['T1105']['visibility'][0])['score'] == 4  # never manual: just the new automatic score


def test_the_empty_entry_of_an_unseen_technique_is_not_a_manual_score():
    """A rule on a technique no log source can see: DeTT&CT's format needs a visibility entry, nobody set it."""
    att = attack(CORE)
    old = _tech('T1047', 0)
    old['visibility'][0]['score_logbook'] = [{'date': None, 'score': 0, 'comment': ''}]
    old['detection'][0]['score_logbook'] = [{'date': dt.datetime(2026, 2, 1, 10), 'score': 1, 'comment': ''}]
    # still unseen: the entry is written again and shown as not changed by hand
    text, kept, dropped, kept_vis = carry_detection(_file([_tech('T1105', 2)]), _file([old]), att)
    assert kept == ['T1047'] and dropped == [] and kept_vis == []
    row = tf.technique_rows(tf.load(text), att, only=['T1047'])[0]
    assert row['visibility'][0]['manual'] is False and row['visibility'][0]['score'] == 0
    # now seen: the new automatic score is used and nothing is reported as reset
    text, _, dropped, _ = carry_detection(_file([_tech('T1047', 3)]), _file([old]), att)
    row = tf.technique_rows(tf.load(text), att, only=['T1047'])[0]
    assert dropped == [] and row['visibility'][0]['score'] == 3


def test_a_score_of_zero_set_by_a_person_is_manual():
    assert tf.is_manual(_tech('T1105', 2, manual=0)['visibility'][0])
    assert not tf.is_manual(_tech('T1105', 2)['visibility'][0])
