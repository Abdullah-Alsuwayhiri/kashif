# Fill detection scores into a DeTT&CT technique file from a rules list (CSV: name,tool,techniques,score,note[,machine groups]).
# The manual step of the workflow: each technique gets the HIGHEST score of the rules that list it, and "location"
# lists those rules as "System: Rule name". The detection entry is written for all systems, so a rule that applies
# to some groups of machines only (machine groups) does not count. Default rules list: samples/sample-rules-email.csv.
# Usage: python fill_detection.py <technique file from `ds -y`> <output file> [rules.csv]
import csv
import datetime
import os
import sys

from ruamel.yaml import YAML

src, dst = sys.argv[1], sys.argv[2]
rules_csv = (
    sys.argv[3]
    if len(sys.argv) > 3
    else os.path.join(os.path.dirname(__file__), '..', '..', '..', 'samples', 'sample-rules-email.csv')
)
if not os.path.exists(rules_csv):
    rules_csv = '/srv/samples/sample-rules-email.csv'
D = datetime.date(2026, 1, 20)

DET = {}  # technique -> (score, [locations], comment)
with open(rules_csv, newline='') as f:
    for r in csv.DictReader(f):
        if (r.get('machine groups') or 'all').strip().lower() not in ('', 'all'):
            continue
        for tid in r['techniques'].replace(',', ' ').split():
            s, loc, notes = DET.get(tid, (-1, [], []))
            loc.append(f"{r['tool']}: {r['name']}" if r['tool'] else r['name'])
            if r.get('note') and r['note'] not in notes:
                notes.append(r['note'])
            DET[tid] = (max(s, int(r['score'])), loc, notes)

y = YAML()
y.preserve_quotes = True
with open(src) as f:
    doc = y.load(f)
doc['name'] = str(doc['name']) + '-detection'
done = set()
for t in doc['techniques']:
    tid = t['technique_id']
    if tid in DET:
        s, loc, notes = DET[tid]
        t['detection'] = [
            {
                'applicable_to': ['all'],
                'location': loc,
                'comment': '; '.join(notes),
                'score_logbook': [{'date': D, 'score': s, 'comment': 'Rule logic review, not tested'}],
            }
        ]
        done.add(tid)
missing = set(DET) - done
if missing:
    print('[!] techniques not in file:', sorted(missing))
    sys.exit(1)
with open(dst, 'w') as f:
    y.dump(doc, f)
print('written', dst, '- techniques filled:', len(done))
