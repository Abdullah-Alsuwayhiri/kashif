"""The machine groups of a set of log sources (DeTT&CT calls them systems), and which of them a technique can happen on."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class Machines:
    """One group; platforms in lower case, empty = every platform."""

    name: str
    platforms: frozenset[str]


def of(*docs: Mapping | None) -> list[Machines]:
    """The groups of these log-source files. A name that is in several files has the platforms of all of them."""
    found: dict[str, Machines] = {}
    for doc in docs:
        for s in (doc or {}).get('systems') or []:
            name, p = str(s.get('applicable_to') or '').strip(), s.get('platform') or []
            plats = frozenset(str(x).lower() for x in ([p] if isinstance(p, str) else p))
            if not name:
                continue
            old = found.get(name.casefold())
            plats = frozenset() if 'all' in plats else plats
            if old:
                plats = plats | old.platforms if plats and old.platforms else frozenset()
            found[name.casefold()] = Machines(old.name if old else name, plats)
    return list(found.values())


def about(groups: Iterable[Machines], platforms: Iterable[str]) -> list[str]:
    """Names of the groups a technique with these ATT&CK platforms can happen on."""
    plats = {p.lower() for p in platforms}
    return [g.name for g in groups if not g.platforms or g.platforms & plats]


def without_logs(doc: Mapping) -> list[str]:
    """The groups that no log source with a data quality is for: DeTT&CT gives them no visibility score at all."""
    has = set()
    for ds in doc.get('data_sources') or []:
        details = ds.get('data_source') or []
        for d in details if isinstance(details, list) else [details]:
            if any(isinstance(v, int) and v > 0 for v in (d.get('data_quality') or {}).values()):
                has |= {str(a).casefold() for a in d.get('applicable_to') or []}
    return [] if 'all' in has else [g.name for g in of(doc) if g.name.casefold() not in has]


def listed(names: Iterable[str], word: str = 'and') -> str:
    """“a”, “a and b”, “a, b and c”."""
    names = list(names)
    return f' {word} '.join([', '.join(names[:-1]), names[-1]] if len(names) > 1 else names)


def not_registered(techniques: Iterable[Mapping], total: int) -> str:
    """The line about techniques that are left out of the averages; each has 'platforms' ('' = none is left out)."""
    left = list(techniques)
    before = [t for t in left if {p.upper() for p in t['platforms']} == {'PRE'}]
    others = [t for t in left if t not in before]
    out = []
    if others:
        n, plats = len(others), sorted({p for t in others for p in t['platforms']}, key=str.casefold)
        out.append(
            f'{n} of {total} technique{"s" if total != 1 else ""} {"is" if n == 1 else "are"} for {listed(plats, "or")} and you '
            f'have no such machines registered. If you do, add them.'
        )
    if before:
        n = len(before)
        out.append(
            f'{n} of {total} technique{"s" if total != 1 else ""} {"happens" if n == 1 else "happen"} before an attacker reaches '
            'your machines (ATT&CK platform PRE), so no machine group of yours can see '
            f'{"it" if n == 1 else "them"}.'
        )
    if out:
        out.append(f'{"It is" if len(left) == 1 else "They are"} not counted in the averages.')
    return ' '.join(out)
