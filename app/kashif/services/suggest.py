"""UI suggestions: curated products, products already used, suggested systems, grouped data-source picker."""

import functools
import os
from collections.abc import Container, Iterable
from typing import TYPE_CHECKING

from ruamel.yaml import YAML

from . import datasources as dsf

if TYPE_CHECKING:
    from ..engine.core import Catalogue
    from ..storage.store import Store

HERE = os.path.dirname(__file__)

# one-click system suggestions (name, platforms) – official platform values only
SYSTEMS = [
    ('workstations', ['Windows']),
    ('servers', ['Windows', 'Linux']),
    ('network', ['Network Devices']),
    ('m365', ['Office Suite', 'SaaS']),
    ('identity', ['Identity Provider']),
]


@functools.lru_cache(maxsize=1)
def curated_products() -> list[tuple[str, list[str]]]:
    """Curated product groups from products.yaml: [(group, [products])]."""
    with open(os.path.join(HERE, 'products.yaml')) as f:
        data = YAML(typ='safe').load(f)
    return [(group, list(items)) for group, items in data.items()]


def products_for(ds_name: str) -> list[tuple[str, list[str]]]:
    """Product groups for one log source: "Suggested for <name>" first (product_hints.yaml), then the other
    curated products by group. ds_name '' (new entry template) = the curated groups only."""
    with open(os.path.join(HERE, 'product_hints.yaml')) as f:
        hints = YAML(typ='safe').load(f) or []
    name = (ds_name or '').lower().replace(' [dett&ct data source]', '')
    first = []
    for h in hints:
        if name and any(w.lower() in name for w in h['match']):
            first += [p for p in h['products'] if p not in first]
    out = [(f'Suggested for {ds_name.replace(" [DeTT&CT data source]", "")}', first)] if first else []
    if not first:  # no hint (or new-entry template): the curated groups as they are
        return out + curated_products()
    rest = [p for _, items in curated_products() for p in items if p not in first]
    return out + ([('Other products', rest)] if rest else [])


def used_products(store: 'Store') -> list[str]:
    """Products in the current version of every data-source file."""
    out = set()
    for name in store.list():
        try:
            doc = dsf.load(store.read(name))
        except Exception:
            continue
        for ds in doc.get('data_sources') or []:
            details = ds.get('data_source') or []
            for d in details if isinstance(details, list) else [details]:
                for p in d.get('products') or []:
                    if p is not None and str(p).strip():
                        out.add(str(p).strip())
    return sorted(out, key=str.lower)


def known_products(store: 'Store') -> list[str]:
    """Curated + used, one spelling per lower-case name (curated spelling wins)."""
    seen = {}
    for _, items in curated_products():
        for p in items:
            seen.setdefault(p.lower(), p)
    for p in used_products(store):
        seen.setdefault(p.lower(), p)
    return sorted(seen.values(), key=str.lower)


def all_spellings(store: 'Store') -> list[str]:
    """Every spelling in use (curated + every file), duplicates by case kept, for spelling checks."""
    out = [p for _, items in curated_products() for p in items]
    return out + used_products(store)


def spelling_warnings(products: Iterable[str], known: Iterable[str]) -> list[tuple[str, str]]:
    """'Qradar' vs 'QRadar': same name, other capitals. Warn, never change the user's text."""
    by_low = {}
    for k in known:
        by_low.setdefault(k.lower(), set()).add(k)
    out = []
    for p in products:
        variants = {k for k in by_low.get(p.lower(), set()) if k != p}
        if variants:
            out.append((p, sorted(variants)[0]))
    return out


def grouped_datasources(
    cat: 'Catalogue', system_platforms: Iterable[list[str] | None], exclude: Container[str]
) -> tuple[list[tuple[str, list[str]]], list[tuple[str, list[str]]]]:
    """Data-source picker: [(group label, [names])], names on the file's platforms first,
    the rest under 'Other platforms: <group>'. Groups = ATT&CK data source (STIX 18.1)."""
    plats = set()
    allp = False
    for ps in system_platforms:
        if not ps or 'all' in [p.lower() for p in ps]:
            allp = True
        plats |= set(ps)
    match, other = {}, {}
    for title, entries in cat.grouped():
        for e in entries:
            if e['name'] in exclude:
                continue
            on = allp or bool(set(e['platforms']) & plats)
            (match if on else other).setdefault(title, []).append(e['name'])
    return (list(match.items()), [(f'Other platforms: {t}', n) for t, n in other.items()])
