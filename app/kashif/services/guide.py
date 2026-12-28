"""The first-time guide: a small window with a picture of the page, that explains it point by point (static/guide.js).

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
        'title': 'Log sources',
        'page': 'Set up my log sources',  # the page in the picture, for the pages that only offer this guide
        'why': 'Which logs do you collect, and from which machines? Every number in Kashif starts from here.',
        'points': (
            'Name your machine groups, for example workstations and servers, and tick the platform of each. The platform decides which '
            'attacks matter; the name does not.',
            'Tick only the logs you really collect. Alerts are not logs. Not sure? Leave it empty. A log that is ticked but not collected '
            'makes you look safer than you are, and nothing shows the mistake.',
            'Set the quality where you know it. You can change it later.',
        ),
    },
    'rules': {
        'title': 'Detection rules',
        'why': 'Add your rules, then see which attacks they really catch.',
        'points': (
            'Your rules live in a rule set. One set is enough to start.',
            'Upload your list: an Excel or CSV file. You see every row before anything is saved.',
            'Press Continue. Kashif asks what each rule catches. Many rules? Start with the ones for one threat.',
        ),
    },
    'questions': {
        'title': 'Which attacks do your rules catch?',
        'why': 'One attack can be done in several ways. A rule may catch only some of them.',
        'points': (
            'This is the rule you added.',
            'The attack, from MITRE. It can be done in several ways.',
            'Tick what your rule would catch. It looks for schtasks? Then it misses the PowerShell way. Leave that one empty: that is your gap.',
            'Details has the rare cases: it cannot happen here, it is a repeat, or another rule catches it.',
        ),
    },
    'yesno': {
        'title': 'Which attacks do your rules catch?',
        'why': 'One attack can be done in several ways. A rule may catch only some of them. These attacks have one way each.',
        'points': (
            'This is the rule you added.',
            'The attack, from MITRE. It has one known way.',
            'Yes, if your rule would raise an alert. Not sure? Say No: that is your gap.',
        ),
    },
    'detection': {
        'title': 'My detection',
        'why': 'These scores came from your rules.',
        'points': (
            'Detection: how strong the rule is. Press the ? beside Detection or Visibility for help with that score.',
            'Ways: how many of the attack’s methods it catches.',
            'Change what you disagree with, then save.',
        ),
    },
}

# The window behind the "?" of a score. The names and the order of the five questions are those of DeTT&CT's scoring_table.xlsx ("Detection
# scores - by aspects": coverage, timing, bypass, false negatives, false positives); `scale` adds plain words to its official score names.
SCORES = {
    'detection': {
        'title': 'How good is your detection of this attack?',
        'why': 'One score for five questions, from DeTT&CT’s scoring table:',
        'asks': (
            ('Coverage', 'how much of the attack does it catch?'),
            ('Speed', 'does it alert right away, or later?'),
            ('Bypass', 'how easily can an attacker avoid it?'),
            ('Misses', 'how many real attacks would go unnoticed?'),
            ('False alarms', 'how many alerts are wrong?'),
        ),
        'scale': {0: 'logged only, no alert'},
        'examples': {
            -1: 'No rule, and the logs are not used for this technique.',
            0: 'The logs are kept and you can search them during an investigation, but nothing alerts.',
            1: 'A simple signature: one known file name, process name, hash, domain or IP. Easy to get around.',
            2: 'A correlation rule, for example an Office program starting a command shell, or an email link followed by a click.',
            3: 'Behaviour analytics that catch many known ways of doing the technique, alerting in real time.',
            4: 'Real-time analytics that catch almost all known ways of doing the technique; hard to get around.',
            5: 'Like 4, and every known way of doing the technique is covered.',
        },
        'end': 'The ways help you with the first question. The other four only you know. Choose the score that fits best.',
    },
    'visibility': {
        'title': 'How much of this attack can your logs show?',
        'why': '',
        'asks': (),
        'scale': {0: 'nothing', 1: 'one part', 2: 'more parts', 3: 'almost all', 4: 'all known parts'},
        'end': 'Auto means DeTT&CT counted how many of the log sources this attack needs you have. It does not look at their quality. '
        'If your logs are weak, choose a lower score by hand.',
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
