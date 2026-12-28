#!/usr/bin/env python3
"""Collect Kashif CORE data from pinned official sources and write core/manifest.yaml.

Stdlib only (runs on the host without pip). Re-runnable: it rebuilds core/ from scratch.

    python3 scripts/collect_core.py [--data DIR] [--vendor DIR]

Sources (all pinned; see PINS below):
  attack/    MITRE ATT&CK STIX 2.1, v18.1, laid out the way DeTT&CT --local-stix-path expects
  dettect/   DeTT&CT v2.2.0 data-source lists (official names and platforms)
  sigma/     SigmaHQ rules, release r2026-04-01 = commit 0e3b749: the last release whose tags fit ATT&CK 18.1
             (later releases tag with technique IDs that 18.1 does not have, so their rules would not be found)
  mappings/  CTID Sensor Mappings to ATT&CK (SMAP) + Sigma taxonomy appendix (for log-source matching, planned)
After collection core/ is made read-only.
"""

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ATTACK_COMMIT = '7ad8a86f41edc91dd37de0487b0c2f44ae3a3af7'  # tag v18.1 of mitre-attack/attack-stix-data
ATTACK_RAW = f'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{ATTACK_COMMIT}/'


PINS = {
    'dettect': {
        'repo': 'https://github.com/rabobank-cdc/DeTTECT',
        'ref': 'v2.2.0',
        'commit': 'ada07a5f04d3a52f7dddf89867a15da73aed98a3',
        'licence': 'GPL-3.0',
        'vendor': 'DeTTECT',
    },
    'sigma': {
        'repo': 'https://github.com/SigmaHQ/sigma',
        'ref': '0e3b749',
        'commit': '0e3b749e0d85cd943706ed610a1447f0d54e8388',
        'licence': 'Detection Rule License (DRL) 1.1 (rules)',
        'vendor': 'sigma',
    },
    'splunk': {
        'repo': 'https://github.com/splunk/security_content',
        'ref': 'v5.26.0',
        'commit': '8c50bcae820ab961c017fd9c65e0d037d0e050ab',
        'licence': 'Apache-2.0',
        'vendor': 'splunk',
    },
    'smap': {
        'repo': 'https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack',
        'ref': 'main',
        'commit': '17617f08420941583593746cd2d611ef4f428afb',
        'licence': 'Apache-2.0',
        'vendor': 'smap',
    },
    'sigma_spec': {
        'repo': 'https://github.com/SigmaHQ/sigma-specification',
        'ref': 'main',
        'commit': 'ba9251aa834b11a70dbf80836b453dba99c5159e',
        'licence': 'Public domain (specification)',
        'vendor': 'sigma-spec',
    },
    'ways': {
        'repo': 'https://github.com/center-for-threat-informed-defense/summiting-the-pyramid',
        'ref': '9110b92',
        'commit': '9110b92961af6686955b666db4a8b720150ab4e4',
        'licence': 'Apache-2.0',
        'vendor': 'stp',
    },
}

# single files, not a clone: fetch_vendor.sh checks the same checksums
WAYS_FILES = {
    'DCC/implementation_catalog_with_attack_components.xlsx': 'ce48b90be8f898ad7e223afbfca99afd681bceb536e201794beb06310b52231d',
    'LICENSE': 'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4',
}

SIGMA_DIRS = [
    'rules',
    'rules-threat-hunting',
    'rules-emerging-threats',
    'rules-placeholder',
    'rules-compliance',
    'rules-dfir',
    'deprecated',
    'LICENSE',
    'README.md',
]

SPLUNK_DIRS = ['detections', 'LICENSE', 'README.md']


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def file_entry(core, rel, upstream_path):
    p = os.path.join(core, rel)
    return {'path': rel, 'upstream_path': upstream_path, 'sha256': sha256(p), 'size': os.path.getsize(p)}


def git_show(vendor_dir, commit, path):
    return subprocess.run(['git', '-C', vendor_dir, 'show', f'{commit}:{path}'], check=True, capture_output=True).stdout


def verify_vendor(vendor_dir, commit):
    head = subprocess.run(
        ['git', '-C', vendor_dir, 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True
    ).stdout.strip()
    # The content is read from the pinned commit object itself, so HEAD only needs to contain it.
    subprocess.run(['git', '-C', vendor_dir, 'cat-file', '-e', f'{commit}^{{commit}}'], check=True)
    return head


def copy_from_git(vendor_dir, commit, upstream_path, dest):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, 'wb') as f:
        f.write(git_show(vendor_dir, commit, upstream_path))


def download(url, dest):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    req = urllib.request.Request(url, headers={'User-Agent': 'kashif-collect-core'})
    with urllib.request.urlopen(req, timeout=300) as r, open(dest, 'wb') as f:
        shutil.copyfileobj(r, f)


def make_writable(path):
    for root, _dirs, files in os.walk(path):
        os.chmod(root, os.stat(root).st_mode | stat.S_IWUSR)
        for n in files:
            p = os.path.join(root, n)
            os.chmod(p, os.stat(p).st_mode | stat.S_IWUSR)


def make_readonly(path):
    for root, _dirs, files in os.walk(path):
        for n in files:
            p = os.path.join(root, n)
            os.chmod(p, os.stat(p).st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
    for root, _dirs, _files in os.walk(path, topdown=False):
        os.chmod(root, os.stat(root).st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def yq(v):
    """Quote a scalar for YAML output."""
    if isinstance(v, bool):
        return 'true' if v else 'false'
    if isinstance(v, int):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)


def to_yaml(obj, indent=0):
    sp = '  ' * indent
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, dict | list) and v:
                out.append(f'{sp}{k}:')
                out.append(to_yaml(v, indent + 1))
            elif isinstance(v, list):
                out.append(f'{sp}{k}: []')
            else:
                out.append(f'{sp}{k}: {yq(v)}')
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                inner = to_yaml(item, indent + 1).split('\n')
                first = inner[0].lstrip()
                out.append(f'{sp}- {first}')
                out.extend(inner[1:])
            else:
                out.append(f'{sp}- {yq(item)}')
    return '\n'.join(out)


def collect_attack(core, sources):
    base = 'attack/stix-18.1'
    files = []
    layout = [('index.json', 'index.json'), ('LICENSE.txt', 'LICENSE.txt')]
    for dom in ['enterprise', 'mobile', 'ics']:
        layout.append((f'{dom}-attack/{dom}-attack.json', f'{dom}-attack/{dom}-attack-18.1.json'))
    for rel, up in layout:
        download(ATTACK_RAW + up, os.path.join(core, base, rel))
        files.append(file_entry(core, f'{base}/{rel}', up))
    # verify the bundle really is 18.1
    with open(os.path.join(core, base, 'enterprise-attack/enterprise-attack.json')) as f:
        bundle = json.load(f)
    coll = [o for o in bundle['objects'] if o['type'] == 'x-mitre-collection']
    ver = coll[0].get('x_mitre_version') if coll else None
    if ver != '18.1':
        sys.exit(f'[FAIL] enterprise bundle version is {ver}, expected 18.1')
    sources.append(
        {
            'id': 'attack-stix',
            'name': 'MITRE ATT&CK STIX 2.1 data',
            'version': '18.1',
            'repo': 'https://github.com/mitre-attack/attack-stix-data',
            'ref': 'v18.1',
            'commit': ATTACK_COMMIT,
            'licence': 'MITRE ATT&CK terms of use (LICENSE.txt)',
            'note': 'Laid out for DeTT&CT --local-stix-path: <dir>/{enterprise,mobile,ics}-attack/<domain>.json + index.json',
            'verified': f'x-mitre-collection x_mitre_version = {ver}',
            'files': files,
        }
    )


def collect_dettect(core, vendor, sources):
    pin = PINS['dettect']
    vd = os.path.join(vendor, pin['vendor'])
    verify_vendor(vd, pin['commit'])
    files = []
    for up, rel in [
        ('data/data_source_platforms.json', 'dettect/data_source_platforms.json'),
        ('data/dettect_data_sources.json', 'dettect/dettect_data_sources.json'),
        ('editor/src/data/data_sources.json', 'dettect/editor_data_sources.json'),
        ('editor/src/constants.js', 'dettect/editor_constants.js'),
        ('scoring_table.xlsx', 'dettect/scoring_table.xlsx'),
        ('LICENSE', 'dettect/LICENSE'),
    ]:
        copy_from_git(vd, pin['commit'], up, os.path.join(core, rel))
        files.append(file_entry(core, rel, up))
    sources.append(
        {
            'id': 'dettect',
            'name': 'DeTT&CT data-source lists and scoring table',
            'version': '2.2.0',
            'repo': pin['repo'],
            'ref': pin['ref'],
            'commit': pin['commit'],
            'licence': pin['licence'],
            'files': files,
        }
    )


def collect_rules(core, vendor, sources, name, title, dirs):
    """The rule files of one public source, straight from its pinned commit, with a sha256 list of every file."""
    pin = PINS[name]
    vd = os.path.join(vendor, pin['vendor'])
    verify_vendor(vd, pin['commit'])
    tar = subprocess.run(
        ['git', '-C', vd, 'archive', '--format=tar', pin['commit']] + dirs, check=True, capture_output=True
    ).stdout
    dest = os.path.join(core, name)
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        t.extractall(dest, filter='data')
    lines, count = [], 0
    for root, _, names in os.walk(dest):
        for n in names:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, dest)
            lines.append(f'{sha256(p)}  {rel}')
            count += 1
    lines.sort(key=lambda s: s.split('  ', 1)[1])
    with open(os.path.join(dest, 'FILES.sha256'), 'w') as f:
        f.write('\n'.join(lines) + '\n')
    rules = sum(1 for ln in lines if ln.endswith('.yml'))
    tree = subprocess.run(
        ['git', '-C', vd, 'rev-parse', pin['commit'] + '^{tree}'], check=True, capture_output=True, text=True
    ).stdout.strip()
    sources.append(
        {
            'id': name,
            'name': title,
            'version': pin['ref'],
            'repo': pin['repo'],
            'ref': pin['ref'],
            'commit': pin['commit'],
            'git_tree': tree,
            'licence': pin['licence'],
            'included': dirs,
            'file_count': count,
            'rule_files': rules,
            'files': [file_entry(core, f'{name}/FILES.sha256', '(generated list: sha256 of every file)')],
        }
    )


def collect_ways(core, vendor, sources):
    """The ways of each technique: MITRE's implementation catalogue, unmodified."""
    pin, files = PINS['ways'], []
    for up, want in WAYS_FILES.items():
        rel = 'ways/' + os.path.basename(up)
        src = os.path.join(vendor, pin['vendor'], up)
        if sha256(src) != want:
            sys.exit(f'[FAIL] {src}: wrong checksum; run scripts/fetch_vendor.sh')
        os.makedirs(os.path.join(core, 'ways'), exist_ok=True)
        shutil.copyfile(src, os.path.join(core, rel))
        files.append(file_entry(core, rel, up))
    sources.append(
        {
            'id': 'ways',
            'name': 'CTID Summiting the Pyramid: technique implementation catalogue',
            'version': 'main@9110b92',
            'repo': pin['repo'],
            'ref': pin['ref'],
            'commit': pin['commit'],
            'licence': pin['licence'],
            'note': 'Written with the help of a language model, as the README beside it describes. A guide, not a measurement.',
            'files': files,
        }
    )


def collect_mappings(core, vendor, sources):
    pin = PINS['smap']
    vd = os.path.join(vendor, pin['vendor'])
    verify_vendor(vd, pin['commit'])
    listing = subprocess.run(
        ['git', '-C', vd, 'ls-tree', '-r', '--name-only', pin['commit'], 'mappings/stix/enterprise'],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    files = []
    for up in listing + ['LICENSE.txt', 'mappings/input/enterprise-attack-v13.1-datasources.csv']:
        rel = 'mappings/smap/' + up.replace('mappings/', '', 1)
        copy_from_git(vd, pin['commit'], up, os.path.join(core, rel))
        files.append(file_entry(core, rel, up))
    sources.append(
        {
            'id': 'ctid-smap',
            'name': 'CTID Sensor Mappings to ATT&CK (SMAP)',
            'version': 'main@17617f0',
            'repo': pin['repo'],
            'ref': pin['ref'],
            'commit': pin['commit'],
            'licence': pin['licence'],
            'note': 'Pinned at collection time (no release tag). Not used yet; review before use.',
            'files': files,
        }
    )
    pin = PINS['sigma_spec']
    vd = os.path.join(vendor, pin['vendor'])
    verify_vendor(vd, pin['commit'])
    files = []
    for up in ['specification/sigma-appendix-taxonomy.md', 'specification/sigma-appendix-tags.md', 'LICENSE']:
        rel = 'mappings/sigma-spec/' + os.path.basename(up)
        copy_from_git(vd, pin['commit'], up, os.path.join(core, rel))
        files.append(file_entry(core, rel, up))
    sources.append(
        {
            'id': 'sigma-taxonomy',
            'name': 'Sigma specification: taxonomy and tags appendices',
            'version': 'main@ba9251a',
            'repo': pin['repo'],
            'ref': pin['ref'],
            'commit': pin['commit'],
            'licence': pin['licence'],
            'note': 'Pinned at collection time (no release tag). Not used yet.',
            'files': files,
        }
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', default=os.environ.get('KASHIF_DATA', os.path.expanduser('~/kashif-data')))
    ap.add_argument('--vendor', default=os.path.join(ROOT, 'vendor'))
    a = ap.parse_args()
    core = os.path.join(a.data, 'core')
    if os.path.exists(core):
        make_writable(core)
        shutil.rmtree(core)
    os.makedirs(core)
    sources = []
    collect_attack(core, sources)
    collect_dettect(core, a.vendor, sources)
    collect_rules(core, a.vendor, sources, 'sigma', 'SigmaHQ rules', SIGMA_DIRS)
    collect_rules(core, a.vendor, sources, 'splunk', 'Splunk security content (detections)', SPLUNK_DIRS)
    collect_mappings(core, a.vendor, sources)
    collect_ways(core, a.vendor, sources)
    manifest = {
        'manifest_version': 1,
        'description': 'Kashif CORE data. Read-only. Every file comes from a pinned official source.',
        'collected_at': dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat(),
        'collected_by': 'scripts/collect_core.py',
        'pinned': {
            'dettect': '2.2.0',
            'attack': '18.1',
            'sigma_commit': '0e3b749',
            'splunk': '5.26.0',
            'navigator': '5.3.2',
            'ways_commit': '9110b92',
        },
        'sources': sources,
    }
    with open(os.path.join(core, 'manifest.yaml'), 'w') as f:
        f.write('# Generated by scripts/collect_core.py - do not edit by hand\n')
        f.write(to_yaml(manifest) + '\n')
    make_readonly(core)
    n = sum(len(s['files']) for s in sources)
    print(f'[OK] CORE collected in {core}: {len(sources)} sources, {n} manifest files')


if __name__ == '__main__':
    main()
