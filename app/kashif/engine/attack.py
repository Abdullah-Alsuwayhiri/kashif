"""ATT&CK Enterprise 16.1 from the local STIX bundle in CORE: tactics (matrix order), techniques,
groups and campaigns with the techniques they use. Revoked and deprecated objects are left out."""

import functools
import json
import os


def _ext_id(o: dict) -> str | None:
    for r in o.get('external_references', []):
        if r.get('source_name') == 'mitre-attack':
            return r.get('external_id')
    return None


def _live(o: dict) -> bool:
    return not o.get('revoked') and not o.get('x_mitre_deprecated')


class Attack:
    """ATT&CK Enterprise 16.1 tactics, techniques, groups and campaigns loaded from CORE."""

    def __init__(self, core: str) -> None:
        self.core = core
        p = os.path.join(core, 'attack', 'stix-16.1', 'enterprise-attack', 'enterprise-attack.json')
        with open(p) as f:
            objs = json.load(f)['objects']
        coll = [o for o in objs if o['type'] == 'x-mitre-collection']
        self.version = coll[0]['x_mitre_version'] if coll else '?'
        tactics = {o['id']: o for o in objs if o['type'] == 'x-mitre-tactic' and _live(o)}
        matrix = next(o for o in objs if o['type'] == 'x-mitre-matrix')
        self.tactics = [
            {'id': _ext_id(tactics[t]), 'name': tactics[t]['name'], 'short': tactics[t]['x_mitre_shortname']}
            for t in matrix['tactic_refs']
            if t in tactics
        ]
        order = {t['short']: i for i, t in enumerate(self.tactics)}
        self.techniques = {}
        stix_to_tid = {}
        for o in objs:
            if o['type'] != 'attack-pattern' or not _live(o):
                continue
            tid = _ext_id(o)
            phases = sorted(
                {k['phase_name'] for k in o.get('kill_chain_phases', []) if k.get('kill_chain_name') == 'mitre-attack'},
                key=lambda p: order.get(p, 99),
            )
            self.techniques[tid] = {
                'id': tid,
                'name': o['name'],
                'tactics': phases,
                'platforms': o.get('x_mitre_platforms', []),
                'sub': bool(o.get('x_mitre_is_subtechnique')),
                'parent': tid.split('.')[0] if '.' in tid else None,
            }
            stix_to_tid[o['id']] = tid
        for t in self.techniques.values():
            t['subs'] = sorted(x for x in self.techniques if x.startswith(t['id'] + '.'))
        self.groups, self.campaigns = {}, {}
        stix_actor = {}
        for o in objs:
            if o['type'] in ('intrusion-set', 'campaign') and _live(o):
                d = {
                    'id': _ext_id(o),
                    'name': o['name'],
                    'aliases': [a for a in o.get('aliases', []) if a != o['name']],
                    'techniques': set(),
                    'kind': 'group' if o['type'] == 'intrusion-set' else 'campaign',
                }
                (self.groups if d['kind'] == 'group' else self.campaigns)[d['id']] = d
                stix_actor[o['id']] = d
        for r in objs:
            if r['type'] == 'relationship' and r.get('relationship_type') == 'uses' and _live(r):
                a, t = stix_actor.get(r['source_ref']), stix_to_tid.get(r['target_ref'])
                if a and t:
                    a['techniques'].add(t)
        for d in list(self.groups.values()) + list(self.campaigns.values()):
            d['techniques'] = sorted(d['techniques'])
        self.group_use = {}
        for g in self.groups.values():
            for t in g['techniques']:
                self.group_use[t] = self.group_use.get(t, 0) + 1

    def outside(self, tid: str) -> dict | None:
        """A technique of ATT&CK for ICS or Mobile 16.1 (not Enterprise): {'id', 'name', 'domain'}, else None."""
        return _other_domains(self.core).get(tid)

    def name(self, tid: str) -> str:
        """Technique name for display: Enterprise name, 'Name (ICS)' / 'Name (Mobile)', or a plain note; never '?'."""
        if tid in self.techniques:
            return self.techniques[tid]['name']
        o = self.outside(tid)
        return f"{o['name']} ({o['domain']}, outside Enterprise)" if o else 'not in ATT&CK 16.1'

    def tactic_name(self, short: str) -> str:
        """Display name of a tactic from its short name (the short name if unknown)."""
        return next((t['name'] for t in self.tactics if t['short'] == short), short)

    def search(self, q: str | None, kinds: tuple[str, ...] = ('group', 'campaign')) -> list[dict]:
        """Search groups / campaigns by ID, name or alias (case-insensitive)."""
        q = (q or '').strip().lower()
        pool = ([*self.groups.values()] if 'group' in kinds else []) + (
            [*self.campaigns.values()] if 'campaign' in kinds else []
        )
        if not q:
            return sorted(pool, key=lambda d: d['name'].lower())
        hits = [
            d
            for d in pool
            if q in d['id'].lower() or q in d['name'].lower() or any(q in a.lower() for a in d['aliases'])
        ]
        return sorted(hits, key=lambda d: (d['id'].lower() != q, d['name'].lower()))


OTHER_DOMAINS = {'ics-attack': 'ICS', 'mobile-attack': 'Mobile'}


@functools.lru_cache(maxsize=2)
def _other_domains(core: str) -> dict:
    """Technique IDs and names of ATT&CK for ICS and Mobile 16.1 (the local bundles in CORE)."""
    out = {}
    for dom, label in OTHER_DOMAINS.items():
        p = os.path.join(core, 'attack', 'stix-16.1', dom, f'{dom}.json')
        if not os.path.exists(p):
            continue
        with open(p) as f:
            for o in json.load(f)['objects']:
                if o['type'] == 'attack-pattern' and _live(o):
                    tid = _ext_id(o)
                    if tid:
                        out.setdefault(tid, {'id': tid, 'name': o['name'], 'domain': label})
    return out


@functools.lru_cache(maxsize=2)
def attack(core: str) -> Attack:
    """The ATT&CK data of a CORE folder (cached)."""
    return Attack(core)
