"""Sigma suggestions per technique (read-only), SigmaHQ commit 698f091 from CORE.

Same selection as the oracle app/tests/oracles/sig_scan.py: every .yml under a rules folder, 'deprecated' left out, a rule matches a
technique when its tags contain 'attack.<technique id>'. Shown per technique: status, level, logsource
(product / category / service), folder. Sigma tags are a hint, not the truth: read the rule and its
stage before using it. Matching a rule's logsource to your data sources needs the reviewed logsource mapping
(CTID SMAP + Sigma taxonomy, planned) – not done here, so nothing is filtered or approved automatically.
"""

import functools
import os
from collections.abc import Iterable

from ruamel.yaml import YAML

FOLDERS = [
    'rules',
    'rules-threat-hunting',
    'rules-emerging-threats',
    'rules-placeholder',
    'rules-compliance',
    'rules-dfir',
]


@functools.lru_cache(maxsize=2)
def index(core: str) -> dict:
    """Index of the SigmaHQ rules in CORE: {'rules': [...], 'by_tech': {technique id: [rules]}}."""
    root = os.path.join(core, 'sigma')
    y = YAML(typ='safe')
    rules = []
    for folder in FOLDERS:
        for d, _, files in os.walk(os.path.join(root, folder)):
            if '/deprecated' in d:
                continue
            for f in sorted(files):
                if not f.endswith('.yml'):
                    continue
                p = os.path.join(d, f)
                try:
                    with open(p) as fh:
                        docs = list(y.load_all(fh))
                except Exception:
                    continue
                for doc in docs:
                    if not isinstance(doc, dict):
                        continue
                    tags = [str(t).lower() for t in doc.get('tags') or []]
                    techs = sorted(
                        {
                            t[len('attack.') :].upper()
                            for t in tags
                            if t.startswith('attack.t') and t[len('attack.t') : len('attack.t') + 4].isdigit()
                        }
                    )
                    if not techs:
                        continue
                    ls = doc.get('logsource') or {}
                    rules.append(
                        {
                            'title': doc.get('title'),
                            'id': doc.get('id'),
                            'status': doc.get('status'),
                            'level': doc.get('level'),
                            'techniques': techs,
                            'product': ls.get('product'),
                            'category': ls.get('category'),
                            'service': ls.get('service'),
                            'kind': 'correlation' if 'correlation' in doc else 'single',
                            'path': os.path.relpath(p, root),
                            'folder': folder,
                            'description': ' '.join(str(doc.get('description') or '').split()),
                        }
                    )
    by_tech = {}
    for r in rules:
        for t in r['techniques']:
            by_tech.setdefault(t, []).append(r)
    return {'rules': rules, 'by_tech': by_tech}


def suggestions(core: str, technique_ids: Iterable[str]) -> list[dict]:
    """[{'id', 'exact': [rules], 'parent': [rules tagged only with the parent technique]}]"""
    idx = index(core)['by_tech']
    out = []
    for tid in technique_ids:
        exact = sorted(
            idx.get(tid, []), key=lambda r: (r['folder'], r['product'] or '', r['category'] or '', r['title'] or '')
        )
        parent = []
        if '.' in tid:
            parent = [r for r in idx.get(tid.split('.')[0], []) if tid not in r['techniques']]
        groups = {}
        for r in exact:
            key = ' / '.join(x for x in (r['product'], r['category'], r['service']) if x) or '(no logsource)'
            groups.setdefault(key, []).append(r)
        out.append(
            {'id': tid, 'exact': exact, 'groups': sorted(groups.items(), key=lambda kv: -len(kv[1])), 'parent': parent}
        )
    return out


def rule_path(core: str, rel: str) -> str:
    """Absolute path of a Sigma rule file inside CORE; FileNotFoundError for anything else."""
    root = os.path.realpath(os.path.join(core, 'sigma'))
    p = os.path.realpath(os.path.join(root, rel))
    if not p.startswith(root + os.sep) or not p.endswith('.yml') or not os.path.isfile(p):
        raise FileNotFoundError(rel)
    return p
