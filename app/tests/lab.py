"""The lab: invented log sources, rules and one threat, built through Kashif's own pages on an empty data folder.

What it must give: 92% average visibility (22 of 24), 37% average detection (11 of 30), 5 of 14 known ways. T1566.001 stays unanswered.
In a test: build(client). Against a running Kashif: python -m tests.lab http://127.0.0.1:PORT"""

import html
import re
import sys
import time

from tests.formparse import form_fields
from tests.shown import shown

SOURCES = [
    *(f'Active Directory {x}' for x in ('Credential Request', 'Object Access', 'Object Creation', 'Object Deletion')),
    *('Active Directory Object Modification', 'Application Log Content', 'Command Execution', 'Drive Access'),
    *('Drive Modification', 'Driver Load', 'File Access', 'File Creation', 'File Deletion', 'File Metadata'),
    *('File Modification', 'Firewall Rule Modification', 'Host Status', 'Logon Session Creation'),
    *('Logon Session Metadata', 'Module Load', 'Named Pipe Metadata', 'Network Connection Creation'),
    *('Network Share Access', 'Network Traffic Content', 'Network Traffic Flow', 'OS API Execution', 'Process Access'),
    *('Process Creation', 'Process Modification', 'Process Termination', 'Scheduled Job Creation'),
    *('Scheduled Job Modification', 'Service Creation', 'Service Metadata', 'User Account Authentication'),
    *('User Account Creation', 'User Account Deletion', 'User Account Metadata', 'User Account Modification'),
    *(f'Windows Registry Key {x}' for x in ('Access', 'Creation', 'Modification')),
]
TASK_CLI, TASK_PS = (f'Create Windows scheduled task via {x}' for x in ('schtasks CLI', 'PowerShell cmdlet'))
RULES = [  # name, tool, technique, score, the ways it covers
    ('Scheduled task created', 'SIEM', 'T1053.005', 2, [TASK_CLI, TASK_PS]),
    ('PowerShell in-memory', 'SIEM', 'T1059.001', 3, ['PowerShell in\u2011memory execution']),
    ('LSASS memory dump', 'EDR', 'T1003.001', 4, ['Dump LSASS Memory']),
    ('SMB admin share', 'SIEM', 'T1021.002', 2, ['SMB Admin Share Access']),
]
REPEATS = {
    'T1053.005': {
        'Scheduled task creation via schtasks CLI': TASK_CLI,
        'Scheduled task creation via PowerShell CIM': TASK_PS,
    },
    'T1021.002': {'SMB/Windows Admin Share Access': 'SMB Admin Share Access'},
}
CANNOT = {'T1486': ['Hypervisor VM Disk Encryption', 'Cloud Object Encryption via API']}
THREAT = ['T1053.005', 'T1059.001', 'T1003.001', 'T1021.002', 'T1486', 'T1566.001']
WORKSTATIONS = [('workstations', ['Windows'])]


def _post(c, url, fields):
    data = {}
    for k, v in fields:
        data.setdefault(k, []).append(str(v))
    r = c.post(url, data=data, follow_redirects=True)
    assert r.status_code < 400, (url, r.status_code, re.findall(r'(?s)class="box error.*?</div>', r.text)[:2])
    return r


def add_logs(c, name='lab-logs', groups=WORKSTATIONS, sources=SOURCES):
    products = ('WinEventLog:Security', 'WinEventLog:Sysmon')
    fields = [('name', name), ('quality', 3)] + [('ds', x) for x in sources] + [('preset', p) for p in products]
    for i, (group, platforms) in enumerate(groups):
        fields += [(f'sys-{i}-name', group)] + [(f'sys-{i}-platform', p) for p in platforms]
    return _post(c, '/datasources/new', fields)


def add_rule(c, name, tool, tid, score, ways=(), on=('all',), rule_set='lab-rules'):
    base = re.search(r'name="base" value="([^"]*)"', c.get(f'/rules/add?set={rule_set}').text)[1]
    offered = re.findall(r'name="detects/[^"]+" value="([^"]*)"', c.get(f'/rules/form-ways?t={tid}').text)
    assert set(ways) <= set(map(html.unescape, offered)), (tid, offered)
    fields = [('base', base), ('name', name), ('system', tool), ('techniques', tid), ('score', score), ('note', '')]
    fields += [('looks_for', '')] + [('applies_to', x) for x in on]
    if ways:
        fields += [('shown', tid)] + [(f'detects/{tid}', w) for w in ways]
    return _post(c, f'/rules/save?set={rule_set}', fields)


def leave_out(c, rule_set='lab-rules'):
    """The ways that are repeats, and those that cannot happen here."""
    for tid in [*REPEATS, *CANNOT]:
        url = f'/rules/ways?set={rule_set}&show=all&q={tid}'
        fields = form_fields(c.get(url).text, 'ways-form')
        at = {v: k.split('/', 1)[1] for k, v in fields if k.startswith(f'way/{tid}/')}
        chosen = {f'reviewed/{tid}': '1'}
        for way, keep in REPEATS.get(tid, {}).items():
            chosen |= {f'reason/{at[way]}': 'other', f'repeats/{at[way]}': keep}
        chosen |= {f'reason/{at[way]}': 'na' for way in CANNOT.get(tid, [])}
        _post(c, url, [(k, v) for k, v in fields if k not in chosen] + list(chosen.items()))


def _wait(c, url):
    for _ in range(300):
        r = c.get(url, follow_redirects=True)
        if 'http-equiv="refresh"' not in r.text:
            return r
        time.sleep(1)
    raise TimeoutError(url)


def assess(c, title='Lab threat', logs='lab-logs', rule_set='lab-rules', techniques=THREAT):
    """(assessment, page with the results); step 3 is saved with the scores Kashif fills in."""
    r = _post(c, '/assess/new/build', [('group_name', title)] + [('technique', t) for t in techniques])
    aid = re.search(r'/assess/([^/]+)/logs', str(r.url))[1]
    _post(c, f'/assess/{aid}/logs', [('file', logs)])
    _wait(c, f'/assess/{aid}/logs')
    page = c.get(f'/assess/{aid}/detection', follow_redirects=True)
    if str(page.url).endswith('/rules'):
        _post(c, f'/assess/{aid}/rules', [('set', rule_set)])
        _wait(c, f'/assess/{aid}/logs')
        page = c.get(f'/assess/{aid}/detection', follow_redirects=True)
    _post(c, f'/assess/{aid}/detection', form_fields(page.text, 'tech-form'))
    return aid, _wait(c, f'/assess/{aid}/results')


def build(c):
    """The whole lab: (assessment, page with the results)."""
    add_logs(c)
    _post(c, '/rules/new', [('name', 'lab-rules')])
    for r in RULES:
        add_rule(c, *r)
    leave_out(c)
    return assess(c)


NUMBERS = {'avg_visibility': '92%', 'avg_detection': '37%', 'ways_all': '5 of 14'}


def numbers(page):
    return {k: shown(page, k) for k in NUMBERS}


if __name__ == '__main__':
    import httpx

    at = sys.argv[1]
    with httpx.Client(base_url=at, timeout=120, headers={'Origin': at}) as client:
        aid_, results = build(client)
    print(aid_, numbers(results), 'as expected' if numbers(results) == NUMBERS else f'EXPECTED {NUMBERS}')
