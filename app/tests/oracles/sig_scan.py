import collections
import os
import sys

import yaml

root = sys.argv[1]
T = [
    't1566.001',
    't1566.002',
    't1566',
    't1204',
    't1204.001',
    't1204.002',
    't1071',
    't1071.001',
    't1071.004',
    't1020',
    't1048.003',
    't1048',
    't1132.001',
    't1132.002',
    't1132',
]
res = collections.defaultdict(list)
for d, _, fs in os.walk(root):
    if '/deprecated' in d:
        continue
    for f in fs:
        if not f.endswith('.yml'):
            continue
        p = os.path.join(d, f)
        try:
            docs = list(yaml.safe_load_all(open(p)))
        except Exception:
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            tags = [t.lower() for t in doc.get('tags', []) or []]
            for t in T:
                if 'attack.' + t in tags:
                    ls = doc.get('logsource', {}) or {}
                    kind = 'correlation' if 'correlation' in doc else 'single'
                    res[t].append(
                        (
                            doc.get('status'),
                            doc.get('level'),
                            kind,
                            ls.get('product'),
                            ls.get('category'),
                            ls.get('service'),
                            doc.get('title'),
                            p.replace(root + '/', ''),
                        )
                    )
for t in T:
    print(f'\n=== {t}: {len(res[t])}')
    c = collections.Counter((r[3], r[4], r[5]) for r in res[t])
    for k, v in c.most_common():
        print('  ', v, k)
    print('   correlation:', sum(1 for r in res[t] if r[2] == 'correlation'))
