"""Splunk's public detections (security_content v5.26.0, Apache License 2.0) from CORE, as a rule source.

- Left out: the "deprecated" folder and rules without an ATT&CK technique.
- Splunk has no severity level. Its rule type (TTP, Anomaly, Hunting, Correlation) is shown as it is.
- Splunk names no platform. It is derived from the rule's data sources (PLATFORMS below). A rule whose sources are all
  known gets their platforms; when one of them does not tell (network traffic, web servers, no source at all), the
  platform is "not stated", and a rule without a stated platform is never hidden.
"""

import os

import yaml

from .files import file_in, load_yaml

KASHIF_INTERFACE = 1
FOLDER = 'splunk'
# start of a data-source name -> ATT&CK platforms; the first match counts
PLATFORMS = [
    ('Sysmon for Linux', ['Linux']),
    ('Linux ', ['Linux']),
    ('Sysmon EventID', ['Windows']),
    ('Windows ', ['Windows']),
    ('Powershell ', ['Windows']),
    ('NTLM Operational', ['Windows']),
    ('AWS ', ['IaaS']),
    ('ASL AWS ', ['IaaS']),
    ('Azure Active Directory', ['Identity Provider', 'Office Suite']),
    ('Azure ', ['IaaS']),
    ('O365', ['Office Suite', 'Identity Provider', 'SaaS']),
    ('Office 365', ['Office Suite', 'Identity Provider', 'SaaS']),
    ('M365', ['Office Suite', 'SaaS']),
    ('G Suite', ['Office Suite', 'SaaS']),
    ('Google Workspace', ['Office Suite', 'Identity Provider', 'SaaS']),
    ('Okta', ['Identity Provider']),
    ('PingID', ['Identity Provider']),
    ('Cisco Duo', ['Identity Provider']),
    ('GitHub', ['SaaS']),
    ('CircleCI', ['SaaS']),
    ('Kubernetes', ['Containers']),
    ('Cisco Isovalent', ['Containers', 'Linux']),
    ('VMWare ESXi', ['ESXi']),
    ('Cisco IOS', ['Network Devices']),
    ('Cisco ASA', ['Network Devices']),
    ('Cisco SD-WAN', ['Network Devices']),
]
# an agent for several systems: says nothing by itself, the other sources of the rule tell the platform
NEUTRAL = ('CrowdStrike ProcessRollup2',)


def platforms(data_sources: list[str]) -> list[str]:
    """ATT&CK platforms of a rule's data sources; [] = not stated."""
    out: list[str] = []
    for name in (x.strip() for s in data_sources for x in s.split(' AND ')):
        if name.startswith(NEUTRAL):
            continue
        found = next((p for start, p in PLATFORMS if f'{name} '.startswith(start)), None)
        if found is None:
            return []
        out += [p for p in found if p not in out]
    return out


def rules(core: str) -> list[dict]:
    """Every detection that names an ATT&CK technique."""
    root, out = os.path.join(core, FOLDER, 'detections'), []
    if not os.path.isdir(root):
        raise FileNotFoundError('the Splunk rules are not in the reference data; run scripts/collect_core.py again')
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x != 'deprecated')
        for f in sorted(files):
            if not f.endswith('.yml'):
                continue
            p = os.path.join(d, f)
            try:
                doc = load_yaml(p)
            except yaml.YAMLError:
                continue
            tags = (doc or {}).get('tags') or {}
            if not tags.get('mitre_attack_id'):
                continue
            logs = [str(x) for x in doc.get('data_source') or []]
            out.append(
                {
                    'id': doc['id'],
                    'title': doc['name'],
                    'techniques': sorted({str(t).upper() for t in tags['mitre_attack_id']}),
                    'platforms': platforms(logs),
                    'logs': '; '.join(logs),
                    'type': doc.get('type'),
                    'status': doc.get('status'),
                    'folder': os.path.relpath(d, root),
                    'path': os.path.relpath(p, os.path.join(core, FOLDER)),
                    'description': ' '.join(str(doc.get('description') or '').split()),
                }
            )
    return out


def register(kashif: type) -> None:
    """Add the source."""
    kashif.add(
        kashif.RuleSource(
            id='splunk',
            name='Splunk',
            ref='Splunk',
            licence='Apache License 2.0',
            commit='8c50bcae820ab961c017fd9c65e0d037d0e050ab',
            url='https://github.com/splunk/security_content',
            rules=rules,
            read=lambda core, path: file_in(os.path.join(core, FOLDER), path),
            mark=' (Splunk)',
        )
    )
