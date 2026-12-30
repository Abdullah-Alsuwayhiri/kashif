"""Where a log usually comes from: one line for each name, and every source is in ATT&CK, in the CTID mappings or in the documentation of Microsoft."""

import json
import os
import re
from collections import Counter

from kashif.engine import runs as runsmod
from kashif.engine.core import catalogue
from kashif.services import coverage, lightmap, usual_sources
from kashif.services import datasources as dsf
from kashif.web import common
from tests.conftest import CORE
from tests.test_map import calculate, set_of


def entries():
    """{log: [(name, channel)]} as ATT&CK has it."""
    with open(os.path.join(CORE, 'attack', 'stix-18.1', 'enterprise-attack', 'enterprise-attack.json')) as f:
        objs = json.load(f)['objects']
    live = lambda o: not o.get('revoked') and not o.get('x_mitre_deprecated')
    return {
        o['name']: [(str(x.get('name')), str(x.get('channel'))) for x in o.get('x_mitre_log_sources') or []]
        for o in objs
        if o['type'] == 'x-mitre-data-component' and live(o)
    }


def ctid():
    """{log: [(name, event)]} as the CTID sensor mappings in the reference data have it."""
    found = {}
    for kind in ('WinEvtx', 'Sysmon'):
        with open(
            os.path.join(CORE, 'mappings', 'smap', 'stix', 'enterprise', f'{kind}-mappings-enterprise.json')
        ) as f:
            for o in json.load(f)['objects']:
                if o['type'] == 'x-mitre-sensor-mapping' and not o['revoked']:
                    found.setdefault(o['data_component'], []).append((f'CTID:{kind}', str(o['event_id'])))
    return found


def test_every_log_has_one_line_and_no_more_than_three_sources():
    names = {dsf.clean_name(n) for n in catalogue(CORE).names}
    assert len(names) == 110 and set(usual_sources.CHOSEN) | set(usual_sources.OF_DETTECT) == names
    assert not set(usual_sources.CHOSEN) & set(usual_sources.OF_DETTECT)
    for n in names:
        assert usual_sources.of(n).strip() and len(usual_sources.CHOSEN.get(n, ())) <= 3, n
    assert usual_sources.of('Process Creation').startswith('Windows 4688, Sysmon 1')
    assert usual_sources.of('Web [DeTT&CT data source]') == 'your web proxy'
    assert usual_sources.of('Active DNS') == 'no common source'
    used = {word for chosen in usual_sources.CHOSEN.values() for _, name, word in chosen if name == 'Microsoft'}
    assert used == set(usual_sources.MICROSOFT)


def test_every_source_is_an_entry_for_this_log():
    att, maps = entries(), ctid()
    assert set(att) == set(usual_sources.CHOSEN)
    for log, chosen in usual_sources.CHOSEN.items():
        for text, name, word in chosen:
            there = [c for n, c in [*att[log], *maps.get(log, [])] if n.strip() == name]
            if name == 'Microsoft':  # cannot be looked up offline: the page and its words are noted next to the number
                page, says = usual_sources.MICROSOFT[word]
                assert page.startswith('https://learn.microsoft.com/') and says
                assert (f'CTID:{text.split()[0].replace("Windows", "WinEvtx")}', word) not in maps.get(log, [])
                there = [word]
            fits = rf'(?<!\d){re.escape(word)}(?!\d)' if word.isdecimal() else re.escape(word)
            assert any(re.search(fits, c, re.I) for c in there), (log, text, name, word)
            for number in re.findall(r'\d{1,5}$', text):
                assert number == word, (log, text)
        kinds = ['Windows' in t or 'Sysmon' in t or 'PowerShell' in t for t, _, _ in chosen]
        assert kinds == sorted(kinds, reverse=True), f'{log}: Windows first'


def test_the_first_fifteen_are_the_logs_most_techniques_need(client, monkeypatch):
    """Counted as for "Which log to add first": the logs DeTT&CT itself wants for each technique, here for every platform."""
    monkeypatch.setattr(common, 'BACKGROUND_RUNS', False)
    set_of(client, 'every', **{'sys-0-platform': 'all'})
    calculate(client, 'every')
    run = runsmod.Run(common.S(), lightmap.find(common.S(), 'every').done['id'])
    needs = coverage.layer_sources(os.path.join(run.dir, 'output', 'datasources-layer.json'))
    needed = Counter(x.replace(coverage.DETTECT_SUFFIX, '') for need, _ in needs.values() for x in need)
    assert list(usual_sources.FIRST) == sorted(needed, key=lambda n: (-needed[n], n))[:15]
    order = [dsf.clean_name(n) for n in usual_sources.in_order(catalogue(CORE).names)]
    assert order[:15] == list(usual_sources.FIRST) and order[15:] == sorted(order[15:], key=str.casefold)
    assert len(set(order)) == 110
