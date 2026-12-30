"""An invented environment for the plugins: two machine groups, 25 techniques, seven collected logs. The answers are worked out by hand in
tests/test_ext_environment.py. The same data is the sample for plugin authors (kashif/plugin_sdk/sample): python -m tests.ext_env writes it.

The IDs and names of the techniques are ATT&CK's. Who uses them, the logs, the rules and every score are invented."""

import json
import os

WS, SRV = 'workstations', 'servers'
QUESTIONS = ('device_completeness', 'data_field_completeness', 'timeliness', 'consistency', 'retention')
PC, CMD, FILE, MOD, FLOW = (
    'Process Creation',
    'Command Execution',
    'File Creation',
    'Module Load',
    'Network Traffic Flow',
)
LOGS = [  # log, machine group, the five scores, did somebody review them
    (PC, WS, (4, 4, 4, 4, 4), True),
    (PC, SRV, (4, 4, 4, 4, 4), True),
    (CMD, WS, (1, 4, 4, 4, 4), True),  # weak
    (CMD, SRV, (3, 3, 3, 3, 3), True),
    (FILE, WS, (1, 1, 1, 1, 1), False),  # low, but nobody reviewed it: never "weak"
    (MOD, WS, (4, 4, 1, 4, 2), True),  # weak
    (FLOW, SRV, (4, 4, 4, 4, 4), True),
    ('Logon Session Creation', WS, (0, 0, 0, 0, 0), True),  # in the file, and not collected
]
RULES = [  # name, technique, score, machine groups
    ('PowerShell is written down', 'T1059.001', 0, ['all']),
    ('Download of a tool', 'T1105', 3, ['all']),
    ('LSASS on workstations', 'T1003.001', 4, [WS]),
    ('Share on workstations', 'T1021.002', 2, [WS]),
    ('WMI', 'T1047', 2, ['all']),
    ('Injection', 'T1055', 2, ['all']),
    ('Registry', 'T1112', 3, ['all']),
    ('Task', 'T1053.005', 2, ['all']),
    ('Document opened', 'T1204.002', 3, ['all']),
    ('Mass encryption', 'T1486', 4, ['all']),
    ('Shell', 'T1059.003', 2, ['all']),
    ('Clean-up on workstations', 'T1070', 3, [WS]),
    ('Scan', 'T1018', -1, ['all']),
    ('Process list on kiosks', 'T1057', 2, ['kiosks']),
]
HAND, UNKNOWN = 'by hand', 'unknown'
MORE = ('Script Execution', 'OS API Execution')
# technique: name, ATT&CK groups, published rules, {machine group: (visibility, needed, collected, HAND or UNKNOWN)}
TECHNIQUES = {
    'T1059': ('Command and Scripting Interpreter', 40, 1, {WS: (4, [PC], [PC])}),
    'T1059.001': ('PowerShell', 30, 1, {WS: (4, [PC, CMD], [PC])}),
    'T1059.003': ('Windows Command Shell', 12, 1, {WS: (3, [PC], [PC])}),
    'T1105': ('Ingress Tool Transfer', 25, 1, {WS: (3, [PC], [PC]), SRV: (3, [PC], [PC])}),
    'T1003.001': ('LSASS Memory', 8, 1, {WS: (4, [PC], [PC]), SRV: (3, [PC], [PC])}),
    'T1021.002': ('SMB/Windows Admin Shares', 7, 1, {WS: (3, [PC], [PC]), SRV: (0, ['Network Share Access'], [])}),
    'T1566.001': ('Spearphishing Attachment', 10, 0, {WS: (3, [FILE], [FILE]), SRV: (0, [FILE], [])}),
    'T1047': ('Windows Management Instrumentation', 6, 1, {WS: (2, [CMD, MOD, *MORE], [CMD, MOD])}),
    'T1055': ('Process Injection', 9, 0, {WS: (2, [*MORE], [], HAND)}),
    'T1112': ('Modify Registry', 4, 0, {WS: (3, [], [], UNKNOWN)}),
    'T1053.005': ('Scheduled Task', 11, 1, {WS: (3, [PC, CMD], [PC, CMD])}),
    'T1204.002': ('Malicious File', 13, 0, {WS: (3, [FILE], [FILE])}),
    'T1486': (
        'Data Encrypted for Impact',
        15,
        1,
        {g: (0, ['File Modification', 'Cloud Storage Modification'], []) for g in (WS, SRV)},
    ),
    'T1071': ('Application Layer Protocol', 50, 0, {WS: (1, [], [], UNKNOWN)}),
    'T1091': ('Replication Through Removable Media', 1, 0, {WS: (4, [PC], [PC])}),
    'T1083': ('File and Directory Discovery', 45, 1, {WS: (1, [CMD, *MORE], [CMD])}),
    'T1190': (
        'Exploit Public-Facing Application',
        14,
        1,
        {SRV: (0, ['Application Log Content', 'File Modification'], [])},
    ),
    'T1078': (
        'Valid Accounts',
        16,
        0,
        {g: (0, ['Logon Session Creation', 'User Account Authentication'], []) for g in (WS, SRV)},
    ),
    'T1070': ('Indicator Removal', 3, 0, {WS: (3, [PC], [PC]), SRV: (1, [PC, *MORE], [PC])}),
    'T1018': ('Remote System Discovery', 2, 0, {WS: (3, [PC], [PC])}),
    'T1082': ('System Information Discovery', 20, 1, {WS: (4, [PC], [PC])}),
    'T1016': ('System Network Configuration Discovery', 20, 0, {WS: (3, [PC], [PC])}),
    'T1033': ('System Owner/User Discovery', 20, 0, {WS: (3, [PC], [PC])}),
    'T1057': ('Process Discovery', 5, 0, {WS: (3, [PC], [PC])}),
    'T1007': ('System Service Discovery', 0, 0, {WS: (3, [PC], [PC])}),
}
SAVED = {
    ('T1053.005', WS): 3,
    ('T1003.001', WS): 4,
}  # detection scores somebody saved; the first differs from the rule's


def _from_rules(tid, group):
    on = [r for r in RULES if r[1] == tid and ('all' in r[3] or group in r[3])]
    return {'score': max(r[2] for r in on), 'rules': [['SIEM', r[0]] for r in on]} if on else None


def _group(tid, group, visibility, needed, collected, special=''):
    rules, saved = _from_rules(tid, group), SAVED.get((tid, group))
    detection = {'saved': True, 'score': saved, 'by_hand': saved != rules['score']} if saved else {'saved': False}
    logs = {'known': True, 'needed': sorted(needed), 'collected': sorted(collected)}
    return {
        'group': group,
        'visibility': {'score': visibility, 'by_hand': special == HAND},
        'detection': detection,
        'from_rules': rules,
        'logs': {'known': False} if special == UNKNOWN else logs,
    }


# of the 25 techniques, by hand: seen on every group 20 and on some only 2; the best group has 3 or 4 for 18, 1 or 2 for 4
COUNTS = {
    'techniques': 25,
    'dark': 3,
    'some': 2,
    'seen': 20,
    'you_see': 22,
    'well': 18,
    'little': 4,
    'watch': 10,
    'records': 1,
    'cannot': 2,
    'unsaved': 1,
    'no_rule': 9,
}


def parts(reviewed=None):
    """{part: document} as services/ext/data.py builds it. reviewed = True or False: every log is like that."""
    version = {'data': '1.0'}
    ways = [('A task made with schtasks', 'rule', ['SIEM: Task']), ('A task made with PowerShell', 'none', [])]
    return {
        'log_sources': version
        | {
            'sets': [
                {
                    'name': 'sample-logs',
                    'version': '0000001',
                    'machine_groups': [{'name': g, 'platforms': ['Windows']} for g in (WS, SRV)],
                    'logs': [
                        {
                            **{'log': log, 'group': g, 'products': ['WinEventLog:Sysmon'], 'comment': ''},
                            **{'registered': '2026-01-01', 'connected': '2026-01-01', 'collected': any(five)},
                            'quality': {
                                q: {'score': n, 'reviewed': seen if reviewed is None else reviewed}
                                for q, n in zip(QUESTIONS, five, strict=True)
                            },
                        }
                        for log, g, five, seen in LOGS
                    ],
                }
            ]
        },
        'rules': version
        | {
            'sets': [
                {
                    'name': 'sample-rules',
                    'version': '0000002',
                    'rules': [
                        {'tool': 'SIEM', 'name': n, 'techniques': [t], 'score': x, 'machine_groups': g, 'note': ''}
                        for n, t, x, g in RULES
                    ],
                }
            ]
        },
        'ways': version
        | {
            'sets': [
                {
                    'name': 'sample-rules',
                    'techniques': [
                        {
                            **{'id': 'T1053.005', 'counted': 2, 'covered': 1, 'on_some_machines': 0, 'not_counted': 0},
                            'ways': [
                                {
                                    **{'way': w, 'own': False, 'choice': c, 'rules': r},
                                    **{'covered': c == 'rule', 'machine_groups': []},
                                }
                                for w, c, r in ways
                            ],
                        }
                    ],
                }
            ]
        },
        'scores': version
        | {
            'pairs': [
                {
                    **{'log_sources': 'sample-logs', 'rules': 'sample-rules', 'machine_groups': [WS, SRV]},
                    'made': {
                        **{'from': 'assessment', 'at': '2026-01-02T08:00:00+00:00'},
                        **{'log_sources_changed_since': False, 'rules_changed_since': False},
                    },
                    'techniques': [
                        {
                            'id': tid,
                            'visibility': max(x[0] for x in on.values()),
                            'groups': [_group(tid, g, *x) for g, x in on.items()],
                        }
                        for tid, (_, _, _, on) in TECHNIQUES.items()
                    ],
                    # the rule for every machine and no log on both groups; the rule for kiosks, which these logs do not name
                    'cannot_fire': [
                        {'rule': ['SIEM', 'Mass encryption'], 'technique': 'T1486', 'machine_groups': [WS, SRV]},
                        {
                            'rule': ['SIEM', 'Process list on kiosks'],
                            'technique': 'T1057',
                            'machine_groups': ['kiosks'],
                        },
                    ],
                    'cannot_happen': 7,
                    'counts': COUNTS,
                }
            ]
        },
        'reference.attack': version
        | {
            'version': '18.1',
            'tactics': ['Execution'],
            'techniques': [
                {
                    **{'id': tid, 'name': name, 'tactics': ['Execution'], 'platforms': ['Windows']},
                    'parent': tid.split('.')[0] if '.' in tid else None,
                    'sub_techniques': [x for x in TECHNIQUES if x.startswith(tid + '.')],
                    'groups': used,
                    'group_names': [f'Invented group {i + 1}' for i in range(used)],
                }
                for tid, (name, used, _, _) in TECHNIQUES.items()
            ],
        },
        'reference.sigma': version
        | {
            'sources': [
                {
                    'id': 'sigma',
                    'name': 'Sigma',
                    'rules': [
                        {
                            **{'id': f'00000000-0000-0000-0000-{i:012d}', 'title': f'Invented rule for {tid}'},
                            **{'techniques': [tid], 'platforms': ['Windows'], 'logs': 'windows / process_creation'},
                            **{'level': 'medium', 'status': 'test'},
                        }
                        for i, (tid, x) in enumerate(TECHNIQUES.items())
                        if x[2]
                    ],
                }
            ]
        },
    }


PARAMS = {'environment': {'log_sources': 'sample-logs', 'rules': 'sample-rules'}, 'weak': '2'}


def write(folder, data, params=None):
    """The folder in/ of a run: request.json and data/<part>.json."""
    os.makedirs(os.path.join(folder, 'data'), exist_ok=True)
    with open(os.path.join(folder, 'request.json'), 'w', encoding='utf-8') as f:
        json.dump({'interface': '1.0', 'data': '1.0', 'params': params or PARAMS}, f)
    for name, doc in data.items():
        with open(os.path.join(folder, 'data', f'{name}.json'), 'w', encoding='utf-8') as f:
            json.dump(doc, f, indent=1)


SAMPLE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'kashif', 'plugin_sdk', 'sample')
if __name__ == '__main__':
    os.makedirs(SAMPLE, exist_ok=True)
    texts = [{'tool': 'SIEM', 'name': 'Download of a tool', 'search_text': 'an invented search'}]
    sets = [{'name': PARAMS['environment']['rules'], 'rules': texts}]
    for part, content in (parts() | {'rules.search_text': {'data': '1.0', 'sets': sets}}).items():
        with open(os.path.join(SAMPLE, f'{part}.json'), 'w', encoding='utf-8') as out:
            json.dump(content, out, indent=1)
            out.write('\n')
