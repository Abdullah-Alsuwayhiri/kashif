"""Where a log usually comes from: "Windows 4688, Sysmon 1" for Process Creation. A help to pick the right name, never a score or a count.

One line for each of the 110 names of logs. The second and third value of a source say where it is from, and a test looks it up:
- a name of ATT&CK, such as "WinEventLog:Security": an entry that ATT&CK 18.1 has for this log (x_mitre_log_sources of its data component);
- "CTID:...": the CTID sensor mappings in the reference data have this event for this log. Used where ATT&CK has nothing clear;
- "Microsoft": the documentation of Microsoft, in MICROSOFT below. Used where CTID does not have the event either.
At most three, Windows first. A log without a clear entry says so. The four names of DeTT&CT itself have plain words."""

from collections.abc import Iterable
from typing import TYPE_CHECKING

from . import datasources as dsf

if TYPE_CHECKING:
    from ..engine.core import Catalogue

NONE = 'no common source'
TITLE = 'Usually comes from'

OF_DETTECT = {
    'DHCP': 'your DHCP server',
    'Email': 'your mail gateway',
    'Internal DNS': 'your DNS server',
    'Web': 'your web proxy',
}

# the logs that most techniques need, by DeTT&CT's own list for every technique, the most needed first (tests/test_usual_sources.py)
FIRST = (
    'Process Creation',
    'Command Execution',
    'File Creation',
    'Network Connection Creation',
    'File Modification',
    'Network Traffic Content',
    'Module Load',
    'Application Log Content',
    'Network Traffic Flow',
    'File Access',
    'Windows Registry Key Modification',
    'Process Access',
    'File Metadata',
    'Logon Session Creation',
    'OS API Execution',
)

_SEC, _SYS, _MON, _PS = (f'WinEventLog:{x}' for x in ('Security', 'System', 'Sysmon', 'PowerShell'))
_AUDIT, _AWS, _M365 = 'auditd:SYSCALL', 'AWS:CloudTrail', 'm365:unified'
_CTID_WIN, _CTID_MON = 'CTID:WinEvtx', 'CTID:Sysmon'
# event: (the page, the words of the page about it), read on 2026-12-30
MICROSOFT = {
    '4728': (
        'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management',
        'A member was added to a security-enabled global group.',
    ),
    '21': (
        'https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon',
        'WmiEvent (WmiEventConsumerToFilter activity detected)',
    ),
}
_aws = lambda word: ('AWS CloudTrail', _AWS, word)
_azure = lambda word, log='azure:activity': (
    'Azure activity log' if log == 'azure:activity' else 'Azure audit log',
    log,
    word,
)
_gcp = lambda word: ('Google Cloud audit log', 'gcp:audit', word)
_m365 = lambda word: ('Microsoft 365 audit log', _M365, word)

# log: [(what a person reads, the name of ATT&CK's entry, a word of its channel)]
CHOSEN: dict[str, list[tuple[str, str, str]]] = {
    'Active DNS': [],
    'Active Directory Credential Request': [('Windows 4768', _SEC, '4768'), ('Windows 4769', _SEC, '4769')],
    'Active Directory Object Access': [('Windows 4662', _SEC, '4662'), ('Windows 4661', _SEC, '4661')],
    'Active Directory Object Creation': [('Windows 5137', _CTID_WIN, '5137')],
    'Active Directory Object Deletion': [('Windows 5141', _CTID_WIN, '5141')],
    'Active Directory Object Modification': [('Windows 5136', _SEC, '5136'), ('Windows 4739', _SEC, '4739')],
    'Application Log Content': [
        ('Windows Application log', 'WinEventLog:Application', '1000'),
        ('Linux syslog', 'linux:syslog', 'daemons'),
        _m365(''),
    ],
    'Certificate Registration': [],
    'Cloud Service Disable': [_aws('StopLogging'), _azure('diagnostic-settings')],
    'Cloud Service Enumeration': [_aws('DescribeInstances'), _azure('ListApplications', 'azure:audit')],
    'Cloud Service Metadata': [_aws('GetSecretValue'), _m365('InboxRule')],
    'Cloud Service Modification': [_aws('CreateFunction'), _azure('RoleAssignment'), _m365('')],
    'Cloud Storage Access': [_aws('GetObject'), _m365('FileAccessed')],
    'Cloud Storage Creation': [_aws('CreateBucket')],
    'Cloud Storage Deletion': [_aws('DeleteBucket')],
    'Cloud Storage Enumeration': [
        _aws('ListBuckets'),
        _azure('List Blobs'),
        ('Google Cloud storage log', 'gcp:storage', 'storage.objects.list'),
    ],
    'Cloud Storage Metadata': [_m365('AnonymousLinkCreated')],
    'Cloud Storage Modification': [_aws('PutBucketPolicy'), _m365('SharingSet')],
    'Command Execution': [('PowerShell 4103', _PS, '4103'), ('PowerShell 4104', _PS, '4104'), ('Linux auditd (execve)', _AUDIT, 'execve')],
    'Container Creation': [('Kubernetes audit log', 'kubernetes:audit', 'create'), ('Docker events', 'docker:events', 'created')],
    'Container Enumeration': [('Docker daemon log', 'docker:daemon', 'docker ps'), _aws('ListClusters')],
    'Container Start': [('Kubernetes events', 'kubernetes:events', 'ContainerStarted'), ('Docker events', 'docker:events', 'start')],
    'Domain Registration': [],
    'Drive Access': [('Sysmon 9', _MON, '9'), ('Linux auditd', _AUDIT, '/dev/sd')],
    'Drive Creation': [('Windows Kernel-PnP 400', _SYS, '400'), ('Windows Kernel-PnP 410', _SYS, '410'), ('Linux auditd', _AUDIT, 'mknod')],
    'Drive Modification': [],
    'Driver Load': [('Sysmon 6', _MON, '6'), ('Linux syslog', 'linux:syslog', 'module loads')],
    'Driver Metadata': [],
    'File Access': [('Windows 4663', _SEC, '4663'), ('Linux auditd (open)', _AUDIT, 'open')],
    'File Creation': [('Sysmon 11', _MON, '11'), ('Linux auditd (creat)', _AUDIT, 'creat')],
    'File Deletion': [('Sysmon 23', _MON, '23'), ('Linux auditd (unlink)', _AUDIT, 'unlink')],
    'File Metadata': [('Windows 4670', _SEC, '4670'), ('Sysmon 15', _MON, '15')],
    'File Modification': [('Windows 4663', _SEC, '4663'), ('Sysmon 2', _MON, '2'), ('Linux auditd (write)', _AUDIT, 'write')],
    'Firewall Disable': [('Windows 5025', _CTID_WIN, '5025'), _aws('security group'), ('VMware ESXi log', 'esxi:vmkernel', 'firewall rules')],
    'Firewall Enumeration': [],
    'Firewall Metadata': [],
    'Firewall Rule Modification': [
        ('Windows Firewall log', 'WinEventLog:Microsoft-Windows-Windows Firewall With Advanced Security/Firewall', 'new rule'),
        ('your firewall’s change log', 'Firewall Audit Logs', 'Config Change'),
        _aws('AuthorizeSecurityGroupIngress'),
    ],
    'Firmware Modification': [('network device log', 'networkdevice:syslog', 'Image Upgrade')],
    'Group Enumeration': [('Windows 4798', _CTID_WIN, '4798'), ('Windows 4799', _CTID_WIN, '4799'), _aws('ListGroups')],
    'Group Metadata': [('Microsoft 365 SharePoint log', 'm365:sharepoint', 'role bindings')],
    'Group Modification': [('Windows 4728', 'Microsoft', '4728'), ('Windows 4732', _CTID_WIN, '4732'), ('Windows 4756', _CTID_WIN, '4756')],
    'Host Status': [('Windows 1074', _SEC, '1074'), ('Windows 6006', _SEC, '6006'), ('Linux syslog', 'linux:syslog', 'kernel panic')],
    'Image Creation': [('Docker daemon log', 'docker:daemon', 'docker build'), ('Kubernetes audit log', 'kubernetes:audit', 'create'), _aws('RegisterImage')],
    'Image Deletion': [],
    'Image Metadata': [('Docker events', 'docker:events', 'docker.events')],
    'Image Modification': [('Docker registry log', 'docker:registry', 'push event'), _aws('ModifyImageAttribute')],
    'Instance Creation': [_aws('RunInstances'), _azure('virtualMachines/write'), _gcp('instances.insert')],
    'Instance Deletion': [_azure('VIRTUALMACHINES/DELETE'), _gcp('instances.delete')],
    'Instance Enumeration': [_aws('DescribeInstances'), _azure('VIRTUALMACHINES/LIST'), _gcp('instances.list')],
    'Instance Metadata': [_aws('DescribeInstances')],
    'Instance Modification': [_aws('RevertSnapshot'), _azure('VIRTUALMACHINES/RESTORE'), _gcp('instances.restore')],
    'Instance Start': [_aws('StartInstances')],
    'Instance Stop': [_aws('StopInstances')],
    'Kernel Module Load': [('macOS osquery', 'macos:osquery', 'kext')],
    'Logon Session Creation': [('Windows 4624', _SEC, '4624'), ('Windows 4648', _SEC, '4648'), ('Linux auth.log', 'linux:syslog', 'auth.log')],
    'Logon Session Metadata': [('Windows 4624', _SEC, '4624'), ('Windows 4634', _SEC, '4634'), ('Windows 4672', _SEC, '4672')],
    'Malware Content': [],
    'Malware Metadata': [],
    'Module Load': [('Sysmon 7', _MON, '7')],
    'Named Pipe Metadata': [('Sysmon 17', _MON, '17')],
    'Network Connection Creation': [('Windows 5156', _SEC, '5156'), ('Sysmon 3', _MON, '3'), ('Zeek conn.log', 'NSM:Flow', 'conn.log')],
    'Network Share Access': [('Windows 5140', _SEC, '5140'), ('Windows 5145', _SEC, '5145')],
    'Network Traffic Content': [
        ('Zeek or Suricata', 'NSM:Flow', 'Suricata'),
        ('packet capture', 'NSM:Flow', 'PCAP'),
        ('web proxy log', 'WebProxy:AccessLogs', 'proxy'),
    ],
    'Network Traffic Flow': [
        ('NetFlow', 'NSM:Flow', 'NetFlow'),
        ('firewall log', 'NSM:Firewall', 'Outbound connections'),
        ('AWS VPC flow logs', 'AWS:VPCFlowLogs', 'flow'),
    ],
    'OS API Execution': [('your EDR', 'EDR:memory', 'API'), ('Linux auditd', _AUDIT, '')],
    'Passive DNS': [],
    'Pod Creation': [('Kubernetes audit log', 'kubernetes:audit', 'create')],
    'Pod Enumeration': [('Kubernetes API server log', 'kubernetes:apiserver', 'list')],
    'Pod Modification': [],
    'Process Access': [('Sysmon 10', _MON, '10'), ('Linux auditd (ptrace)', _AUDIT, 'ptrace')],
    'Process Creation': [('Windows 4688', _SEC, '4688'), ('Sysmon 1', _MON, '1'), ('Linux auditd (execve)', _AUDIT, 'execve')],
    'Process Metadata': [('your EDR', 'EDR:Telemetry', 'Process lineage')],
    'Process Modification': [('Sysmon 8', _MON, '8')],
    'Process Termination': [('Windows 4689', _CTID_WIN, '4689'), ('Sysmon 5', _MON, '5'), ('Linux auditd', _AUDIT, 'exit_group')],
    'Response Content': [],
    'Response Metadata': [],
    'Scheduled Job Creation': [
        ('Windows 4698', _SEC, '4698'),
        ('Windows Task Scheduler 106', 'WinEventLog:TaskScheduler', '106'),
        ('Linux cron log', 'linux:cron', ''),
    ],
    'Scheduled Job Metadata': [
        ('Windows Task Scheduler 106', _SYS, '106'),
        ('Windows Task Scheduler 200', _SYS, '200'),
        ('Linux cron log', 'linux:cron', 'cron'),
    ],
    'Scheduled Job Modification': [('Windows 4702', _SEC, '4702')],
    'Script Execution': [('PowerShell 4103', _PS, '4103'), ('PowerShell 4104', _PS, '4104')],
    'Service Creation': [('Windows 4697', _SEC, '4697'), ('Windows 7045', _SYS, '7045'), ('Linux syslog', 'linux:syslog', 'systemctl')],
    'Service Metadata': [('Windows 7035', _SYS, '7035'), ('Linux syslog', 'linux:syslog', 'service stopped')],
    'Service Modification': [('Windows 7040', _SYS, '7040')],
    'Snapshot Creation': [_aws('CreateSnapshot'), _azure('SNAPSHOTS/WRITE')],
    'Snapshot Deletion': [_aws('DeleteSnapshot'), ('VMware ESXi log', 'esxi:hostd', 'snapshot')],
    'Snapshot Enumeration': [],
    'Snapshot Metadata': [_aws('DescribeSnapshots')],
    'Snapshot Modification': [_aws('ModifySnapshotAttribute')],
    'Social Media': [],
    'User Account Authentication': [('Windows 4625', _SEC, '4625'), ('Windows 4768', _SEC, '4768'), ('Windows 4776', _SEC, '4776')],
    'User Account Creation': [('Windows 4720', _SEC, '4720'), _aws('CreateUser'), _azure('Add user', 'azure:audit')],
    'User Account Deletion': [('Windows 4726', _SEC, '4726')],
    'User Account Metadata': [('Windows 4738', _SEC, '4738'), _aws('GetAccountPasswordPolicy')],
    'User Account Modification': [('Windows 4738', _SEC, '4738'), ('Windows 4724', _SEC, '4724'), ('Windows 4732', _SEC, '4732')],
    'Volume Creation': [_aws('CreateVolume')],
    'Volume Deletion': [_aws('DeleteVolume')],
    'Volume Enumeration': [],
    'Volume Metadata': [],
    'Volume Modification': [_aws('ModifyVolume')],
    'WMI Creation': [('Sysmon 19', _CTID_MON, '19'), ('Sysmon 20', _CTID_MON, '20'), ('Sysmon 21', 'Microsoft', '21')],
    'Web Credential Creation': [
        ('Windows AD FS log', 'WinEventLog:ADFS', 'Token issuance'),
        _aws('AssumeRole'),
        ('Azure sign-in log', 'azure:signinlogs', 'tokens issued'),
    ],
    'Web Credential Usage': [_aws('AssumeRoleWithSAML'), ('Azure sign-in log', 'azure:signinlogs', 'TokenIssued'), _m365('OAuthTokenIssued')],
    'Windows Registry Key Access': [('Windows 4663', _SEC, '4663'), ('Windows 4656', _SEC, '4656')],
    'Windows Registry Key Creation': [('Sysmon 12', _MON, '12')],
    'Windows Registry Key Deletion': [('Sysmon 12', _CTID_MON, '12')],
    'Windows Registry Key Modification': [('Windows 4657', _SEC, '4657'), ('Sysmon 13', _MON, '13')],
}  # fmt: skip


def of(log: str) -> str:
    """The text for one log, by the name in the file or on the page."""
    name = dsf.clean_name(log)
    return OF_DETTECT.get(name) or ', '.join(text for text, _, _ in CHOSEN.get(name, ())) or NONE


def in_order(names: Iterable[str]) -> list[str]:
    """The names as a list to pick from: first the logs that most techniques need, then all others by alphabet."""
    at = {n: i for i, n in enumerate(FIRST)}
    return sorted(names, key=lambda n: (at.get(dsf.clean_name(n), len(at)), dsf.clean_name(n).casefold()))


def groups(cat: 'Catalogue', used: Iterable[str]) -> list[tuple[str, list[str]]]:
    """[(title, names)]: the list of the form "Add a log", without the logs that are in the set."""
    gone = set(used)
    names = [n for n in in_order(cat.names) if n not in gone]
    first = [n for n in names if dsf.clean_name(n) in FIRST]
    parts = (('Most techniques need these', first), ('All others, from A to Z', names[len(first) :]))
    return [(title, x) for title, x in parts if x]
