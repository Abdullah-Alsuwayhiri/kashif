"""The SigmaHQ rules (commit 0e3b749, Detection Rule License 1.1) from CORE, as a rule source (services/plugins.py).

Same selection as the oracle app/tests/oracles/sig_scan.py: every .yml under a rules folder, 'deprecated' left out, a rule matches a
technique when its tags contain 'attack.<technique id>'. Shown per technique: status, level, logsource
(product / category / service), folder. Sigma tags are a hint, not the truth: read the rule and its
stage before using it. Matching a rule's logsource to your data sources needs the reviewed logsource mapping
(CTID SMAP + Sigma taxonomy, planned) – not done here, so nothing is filtered or approved automatically.
"""

import functools
import os

from ruamel.yaml import YAML

from .files import file_in

KASHIF_INTERFACE = 1
# logsource product -> ATT&CK platforms; a product that is not listed = platform not stated, and never hidden
PLATFORMS = {
    'windows': ['Windows'],
    'linux': ['Linux'],
    'macos': ['macOS'],
    'azure': ['IaaS', 'Identity Provider', 'Office Suite'],
    'aws': ['IaaS'],
    'gcp': ['IaaS'],
    'm365': ['Office Suite', 'Identity Provider', 'SaaS'],
    'okta': ['Identity Provider'],
    'onelogin': ['Identity Provider'],
    'github': ['SaaS'],
    'bitbucket': ['SaaS'],
    'kubernetes': ['Containers'],
}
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


def platforms(rule: dict) -> list[str]:
    """ATT&CK platforms of a rule, from its logsource; [] = not stated."""
    if str(rule.get('service') or '').startswith('google_workspace'):
        return ['Office Suite', 'Identity Provider', 'SaaS']
    return PLATFORMS.get(str(rule.get('product') or '').lower(), [])


def rules(core: str) -> list[dict]:
    """The rules in the form of the plugin interface."""
    path = lambda *xs: ' / '.join(str(x) for x in xs if x)
    return [
        {
            **r,
            'platforms': platforms(r),
            'logs': path(r['product'], r['category'] or r['service']) or '-',
            'group': path(r['product'], r['category'], r['service']),
        }
        for r in index(core)['rules']
    ]


def register(kashif: type) -> None:
    """Add the source."""
    kashif.add(
        kashif.RuleSource(
            id='sigma',
            name='Sigma',
            ref='SigmaHQ',
            licence='Detection Rule License 1.1',
            commit='0e3b749e0d85cd943706ed610a1447f0d54e8388',
            url='https://github.com/SigmaHQ/sigma',
            rules=rules,
            read=lambda core, path: file_in(os.path.join(core, 'sigma'), path),
            id_pattern=r'\S+',  # as before there were other sources
        )
    )
