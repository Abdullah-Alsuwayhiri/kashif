"""The guide behind "? Explain this page": a small window with a picture of the page, that explains it point by point (static/guide.js).

The pictures and the places of the points are made by scripts/guide_pictures.sh from the real pages, with invented data. boxes.json has,
for each picture, its size, the place of every point, and a fingerprint of the page it was made from (tests/test_guide.py compares it).
SCORES are the two windows without a picture, behind the "?" of a detection or visibility score that is chosen by hand.
To change a text, change it here. To explain another page: add it to GUIDES and to PICTURES, put `help='<name>'` into its page head (or
the macro of _tour.html), describe its example in tests/guide_pages.py, and run the script.
"""

import functools
import json
import os

FOLDER = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'static', 'guide')

# name -> title, what the page is for, and at most four points in a few short sentences each
GUIDES = {
    'logs': {
        'title': 'New log sources',
        'page': 'New log sources',  # the page in the picture, for the pages that only offer this guide
        'why': 'The logs that are collected, and the machines they come from. Every number starts from here.',
        'points': (
            'The machine groups, for example workstations and servers, and the platform of each. The platform decides which techniques '
            'can happen; the name does not.',
            'The products, and the logs of each. Tick only what is really collected: the findings of a tool are not its logs. A log that '
            'is ticked and not collected makes the map too good, and nothing shows the mistake.',
            'The starting quality. It can be changed later, for each log.',
        ),
    },
    'rules': {
        'title': 'Rules',
        'why': 'The rules of one set, the techniques they name, and the ways of each technique they cover.',
        'points': (
            'The rule set. One set is enough to start.',
            'Upload rules: an Excel or CSV file. Every row is shown before anything is saved.',
            'Review ways: one question for each rule and technique. With many rules, the rules for one threat come first.',
        ),
    },
    'questions': {
        'title': 'Review ways',
        'why': 'One technique can be done in several ways. A rule may cover only some of them.',
        'points': (
            'The rule.',
            'The technique. It can be done in several ways.',
            'Yes: the rule finds this way. A rule that looks for schtasks misses the PowerShell way: No. That is a gap.',
            'Details: the rare cases. Not applicable, a duplicate, or covered by another rule.',
        ),
    },
    'yesno': {
        'title': 'Review ways',
        'why': 'One technique can be done in several ways. These techniques have one way each.',
        'points': (
            'The rule.',
            'The technique. It has one known way.',
            'Yes: the rule finds one of the steps. Not sure: No. That is a gap.',
        ),
    },
    'detection': {
        'title': 'Rules',
        'why': 'The scores come from the rules of the set.',
        'points': (
            'The score: how good the rule is. Another number changes it. The “?” explains the scale.',
            'The ways a rule covers.',
            'One button saves all scores together.',
        ),
    },
}

# The window behind the "?" of a score. The names and the order of the five questions are those of DeTT&CT's scoring_table.xlsx ("Detection
# scores - by aspects": coverage, timing, bypass, false negatives, false positives); `scale` adds plain words to its official score names.
SCORES = {
    'detection': {
        'title': 'Detection score',
        'why': 'One score for five questions, from the scoring table of DeTT&CT:',
        'asks': (
            ('Coverage', 'how much of the technique does it catch?'),
            ('Speed', 'does it report right away, or later?'),
            ('Bypass', 'how easily can an attacker avoid it?'),
            ('Misses', 'how many real attacks would go unnoticed?'),
            ('False positives', 'how often is it wrong?'),
        ),
        'scale': {0: 'records only'},
        'examples': {
            -1: 'No rule, and the logs are not used for this technique.',
            0: 'The logs are kept and can be searched during an investigation, but no rule reports it.',
            1: 'A simple signature: one known file name, process name, hash, domain or IP. Easy to get around.',
            2: 'A correlation rule, for example an Office program starting a command shell, or an email link followed by a click.',
            3: 'Behaviour analytics that catch many known ways of doing the technique, in real time.',
            4: 'Real-time analytics that catch almost all known ways of doing the technique; hard to get around.',
            5: 'Like 4, and every known way of doing the technique is covered.',
        },
        'end': 'The ways help with the first question. A score is what a person enters: Kashif tests no rule.',
    },
    'visibility': {
        'title': 'Visibility',
        'why': '',
        'asks': (),
        'scale': {0: 'nothing', 1: 'one part', 2: 'more parts', 3: 'almost all', 4: 'all known parts'},
        'end': 'Auto: DeTT&CT counts how many of the logs that the technique needs are collected. Their quality is not part of it. '
        'With weak logs, a lower score can be set by hand.',
    },
}


@functools.cache
def boxes() -> dict:
    """What the script measured: {name: {'w', 'h', 'page' (fingerprint), 'points': [[left, top, width, height] in pixels]}}."""
    with open(os.path.join(FOLDER, 'boxes.json'), encoding='utf-8') as f:
        return json.load(f)


def of(name: str) -> dict:
    """Everything the window needs."""
    return {'name': name, **GUIDES[name], 'box': boxes().get(name) or {}}
