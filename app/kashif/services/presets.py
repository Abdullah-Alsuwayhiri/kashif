"""Product presets: "I collect Sysmon" -> the official data sources Sysmon's events give.

The mapping is ATT&CK's own (from version 18): every data component lists the log sources that record it,
for example Process Creation <- "WinEventLog:Sysmon" (EventCode=1), "WinEventLog:Security" (EventCode=4688),
"auditd:SYSCALL" (execve). Turned round, that gives for each log source the data components it feeds.
A preset pre-ticks names in the "Set up my log sources" list and says which systems they start on (systems_for);
the user reviews both. A log source gives a component only when that event is switched on in the user's
set-up, which Kashif cannot see: the page says so.
"""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..engine.attack import Attack
    from ..engine.core import Catalogue

MIN_NAMES = 5  # log sources that feed fewer data components are not worth a preset
# ATT&CK's analytics have a few stray platform references (1 of 139 for AWS:CloudTrail says Windows). A platform
# counts for a product when at least MIN_USES of its analytics, or MIN_SHARE of them, are for that platform.
MIN_USES, MIN_SHARE = 3, 0.2
# A sensor on the network sees the traffic of every machine there, but not what happens inside a cloud service.
NETWORK_SENSOR = 'NSM:'
CLOUD = {'SaaS', 'Office Suite', 'Identity Provider', 'IaaS'}


def platforms(att: 'Attack', product: str) -> list[str]:
    """The platforms ATT&CK's own analytics use this log source on."""
    uses = att.log_source_platforms.get(product) or {}
    total = sum(uses.values())
    return sorted(p for p, n in uses.items() if n >= MIN_USES or n / total >= MIN_SHARE)


def presets(att: 'Attack', cat: 'Catalogue') -> list[dict]:
    """[{'product': ATT&CK log source name, 'names': official data-source names in list order,
    'platforms': platforms it is used on (empty = not known: offered on every platform)}]"""
    order = {n: i for i, n in enumerate(cat.names)}
    out = []
    for product, comps in att.log_sources.items():
        names = sorted({c for c in comps if cat.is_official(c)}, key=order.get)
        if len(names) >= MIN_NAMES and ':' in product:  # "File", "Process": a generic word, not a product
            out.append({'product': product, 'names': names, 'platforms': platforms(att, product)})
    return sorted(out, key=lambda e: (e['product'].split(':')[0].lower(), -len(e['names']), e['product'].lower()))


def systems_for(att: 'Attack', product: str, systems: list[dict]) -> list[str]:
    """Names of the systems this product's logs come from, for the start of a new file.
    systems = [{'name', 'platforms'}]; a system without platforms has all of them. Only the main platforms of a product count
    (MIN_SHARE of ATT&CK's uses): the wider list of platforms() would put WinEventLog:Sysmon on Linux machines."""
    everywhere = lambda s: not s['platforms'] or 'all' in [p.lower() for p in s['platforms']]
    if product.startswith(NETWORK_SENSOR):
        return [s['name'] for s in systems if everywhere(s) or not set(s['platforms']) <= CLOUD]
    uses = att.log_source_platforms.get(product) or {}
    total = sum(uses.values())
    main = {p for p, n in uses.items() if n / total >= MIN_SHARE}
    for wanted in (main, set(platforms(att, product))):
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
