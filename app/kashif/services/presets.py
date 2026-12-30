"""Product presets: "I collect Sysmon" -> the official data sources Sysmon's events give.

The mapping is ATT&CK's own (from version 18): every data component lists the log sources that record it,
for example Process Creation <- "WinEventLog:Sysmon" (EventCode=1), "WinEventLog:Security" (EventCode=4688),
"auditd:SYSCALL" (execve). Turned round, that gives for each log source the data components it feeds.
A preset pre-ticks names in the "Set up my log sources" list and says which systems they start on (systems_for);
the user reviews both. A log source gives a component only when that event is switched on in the user's
set-up, which Kashif cannot see: the page says so.
"""

from collections import Counter
from typing import TYPE_CHECKING

from . import suggest

if TYPE_CHECKING:
    from ..engine.attack import Attack
    from ..engine.core import Catalogue

MIN_NAMES = 5  # log sources that feed fewer data components are not worth a preset
SMALL = {
    'WinEventLog:PowerShell'
}  # the one small log source that is offered all the same: a product everybody knows, 3 kinds
# ATT&CK's analytics have a few stray platform references (1 of 139 for AWS:CloudTrail says Windows). A platform
# counts for a product when at least MIN_USES of its analytics, or MIN_SHARE of them, are for that platform.
MIN_USES, MIN_SHARE = 3, 0.2
# A sensor on the network sees the traffic of every machine there, but not what happens inside a cloud service.
NETWORK_SENSOR = 'NSM:'
CLOUD = {'SaaS', 'Office Suite', 'Identity Provider', 'IaaS'}
# A plain word beside ATT&CK's own name. The file always keeps ATT&CK's name.
PLAIN = {
    'WinEventLog:Security': 'Windows Security log',
    'WinEventLog:Sysmon': 'Sysmon',
    'WinEventLog:System': 'Windows System log',
    'WinEventLog:Application': 'Windows Application log',
    'WinEventLog:PowerShell': 'PowerShell log',
    'auditd:SYSCALL': 'Linux auditd, system calls',
    'auditd:CONFIG_CHANGE': 'Linux auditd, configuration',
    'linux:syslog': 'Linux syslog',
    'linux:osquery': 'osquery on Linux',
    'linux:Sysmon': 'Sysmon for Linux',
    'macos:unifiedlog': 'macOS Unified Log',
    'macos:osquery': 'osquery on macOS',
    'macos:endpointsecurity': 'macOS Endpoint Security',
    'fs:fsusage': 'macOS fs_usage',
    'fs:fileevents': 'macOS file events',
    'm365:unified': 'Microsoft 365 audit log',
    'm365:exchange': 'Exchange Online',
    'm365:defender': 'Microsoft Defender XDR',
    'azure:signinlogs': 'Entra ID sign-in log',
    'azure:audit': 'Entra ID audit log',
    'azure:activity': 'Azure activity log',
    'saas:okta': 'Okta',
    'saas:github': 'GitHub',
    'AWS:CloudTrail': 'AWS CloudTrail',
    'gcp:audit': 'Google Cloud audit log',
    'kubernetes:audit': 'Kubernetes audit log',
    'kubernetes:apiserver': 'Kubernetes API server',
    'docker:daemon': 'Docker daemon',
    'docker:events': 'Docker events',
    'containerd:runtime': 'containerd',
    'ebpf:syscalls': 'eBPF system calls',
    'esxi:vmkernel': 'ESXi vmkernel',
    'esxi:hostd': 'ESXi hostd',
    'esxi:shell': 'ESXi shell',
    'esxi:syslog': 'ESXi syslog',
    'esxi:vpxd': 'vCenter vpxd',
    'networkdevice:syslog': 'Network device syslog',
    'networkdevice:config': 'Network device configuration',
    'NSM:Flow': 'Network sensor, flows',
    'NSM:Connections': 'Network sensor, connections',
}
# the same products as products.yaml writes them (that name goes into the file when it is picked from a list)
ALSO = {
    'Windows Security Log': 'Windows Security log',
    'PowerShell Script Block Logging': 'PowerShell log',
    'Microsoft 365 Audit Log': 'Microsoft 365 audit log',
    'Azure Activity Log': 'Azure activity log',
    'GCP Audit Logs': 'Google Cloud audit log',
}
NAMES = {k.casefold(): v for k, v in (PLAIN | ALSO).items()}
# products of products.yaml that stand in PLAIN already, under ATT&CK's name
SAME = {
    *('Sysmon', 'Windows Security Log', 'PowerShell Script Block Logging', 'Linux auditd', 'macOS Unified Log'),
    *(
        'Microsoft Entra ID',
        'Okta',
        'Microsoft 365 Audit Log',
        'Azure Activity Log',
        'AWS CloudTrail',
        'GCP Audit Logs',
    ),
}


def product_name(stored: str) -> str:
    """The one name a product has on the pages. The files keep the name they have."""
    return NAMES.get(str(stored).casefold(), str(stored))


def platforms(att: 'Attack', product: str) -> list[str]:
    """The platforms ATT&CK's own analytics use this log source on."""
    uses = att.log_source_platforms.get(product) or {}
    total = sum(uses.values())
    return sorted(p for p, n in uses.items() if n >= MIN_USES or n / total >= MIN_SHARE)


def _main(att: 'Attack', product: str) -> list[str]:
    uses = att.log_source_platforms.get(product) or {}
    total = sum(uses.values())
    return sorted(p for p, n in uses.items() if n / total >= MIN_SHARE)


def techniques_per_kind(att: 'Attack') -> Counter[str]:
    """{kind of log: how many techniques ATT&CK wants it for}, from ATT&CK's own analytics."""
    out: Counter[str] = Counter()
    for rows in att.analytics.values():
        out.update({x['component'] for a in rows for x in a['logs'] if x['component']})
    return out


def without_list() -> list[tuple[str, list[str]]]:
    """[(kind of product, names)]: well-known products that ATT&CK has no list of logs for. The person ticks what they receive."""
    groups = ((g, [p for p in items if p not in SAME]) for g, items in suggest.curated_products())
    return [(g, items) for g, items in groups if items]


def presets(att: 'Attack', cat: 'Catalogue') -> list[dict]:
    """[{'product': ATT&CK log source name, 'plain': the same in plain words, 'names': official data-source names in list order,
    'platforms': platforms it is used on (empty = not known: offered on every platform), 'main': its main platforms (MIN_SHARE),
    'top': the names that most techniques need}]"""
    order = {n: i for i, n in enumerate(cat.names)}
    needed = techniques_per_kind(att)
    out = []
    for product, comps in att.log_sources.items():
        names = sorted({c for c in comps if cat.is_official(c)}, key=order.get)
        if product in SMALL or (
            len(names) >= MIN_NAMES and ':' in product
        ):  # "File", "Process": a generic word, not a product
            out.append(
                {
                    'product': product,
                    'plain': PLAIN.get(product, product),
                    'names': names,
                    'platforms': platforms(att, product),
                    'main': _main(att, product),
                    'top': sorted(names, key=lambda n: (-needed[n], n))[:3],
                }
            )
    return sorted(out, key=lambda e: (e['product'].split(':')[0].lower(), -len(e['names']), e['product'].lower()))


def systems_for(att: 'Attack', product: str, systems: list[dict]) -> list[str]:
    """Names of the systems this product's logs come from, for the start of a new file.
    systems = [{'name', 'platforms'}]; a system without platforms has all of them. Only the main platforms of a product count
    (MIN_SHARE of ATT&CK's uses): the wider list of platforms() would put WinEventLog:Sysmon on Linux machines."""
    everywhere = lambda s: not s['platforms'] or 'all' in [p.lower() for p in s['platforms']]
    if product.startswith(NETWORK_SENSOR):
        return [s['name'] for s in systems if everywhere(s) or not set(s['platforms']) <= CLOUD]
    for wanted in (set(_main(att, product)), set(platforms(att, product))):
        if found := [s['name'] for s in systems if everywhere(s) or wanted & set(s['platforms'])]:
            return found
    return []


def products_for(att: 'Attack', cat: 'Catalogue', chosen: list[str]) -> dict[str, list[str]]:
    """{data-source name: [chosen products that give it]}, to write the product into the new file."""
    out: dict[str, list[str]] = {}
    for e in presets(att, cat):
        if e['product'] in chosen:
            for n in e['names']:
                out.setdefault(n, []).append(e['product'])
    return out
