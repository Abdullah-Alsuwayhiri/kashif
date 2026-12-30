"""The smallest report: which techniques do the rules name?"""

import datetime

import kashif_plugin as k


def report(params, data):
    if not data['scores']['pairs']:
        raise k.No('No map for these log sources. Calculate it on the page Map first.')
    named = {tid for r in data['rules']['sets'][0]['rules'] for tid in r['techniques']}
    known = [t['id'] for t in data['scores']['pairs'][0]['techniques'] if t['id'] in named]
    # a cell only says which technique it is about; Kashif writes the scores
    columns = [
        ('t', 'Technique', 'technique'),
        ('v', 'Visibility', 'visibility'),
        ('r', 'Score of the rule', 'rule_score'),
    ]
    rows = [{'t': tid, 'v': tid, 'r': tid} for tid in known]
    return k.answer(
        'Hello from a plugin',
        [
            k.section(
                'named',
                'Techniques with a rule',
                k.rows_of('techniques that a rule names', 'named-techniques'),
                k.table('named-techniques', columns, rows),
                k.text(f'The plugin wrote this at {datetime.datetime.now():%H:%M:%S.%f}.'),
            )
        ],
        downloads=[('named-techniques', 'named-techniques')],
    )


k.run(report)
