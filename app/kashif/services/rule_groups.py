"""The machine groups that rules name, against the groups of the log sources.

Groups are defined in the log sources only. A name that no log source has is never cut, guessed or added: a person says which groups it means.
"""

import re
from collections.abc import Iterable, Mapping, Sequence

from . import myrules

ALL = 'all'
NO = ('', 'no', 'n', 'false', '0', '-', '–', 'لا')  # a cell that says “not here”


def norm(name: object) -> str:
    """Two names that differ in upper and lower case or in spaces are the same group."""
    return ' '.join(str(name).split()).casefold()


def of_logs(docs: Iterable[Mapping]) -> list[str]:
    """The machine groups of these log sources, each once."""
    found = sorted({str(x.get('applicable_to')) for doc in docs for x in doc.get('systems') or []})
    return list({g.casefold(): g for g in reversed(found) if g.casefold() != ALL}.values())[::-1]


def words_as_groups(name: str, groups: Sequence[str]) -> list[str]:
    """The groups that a name is made of (“workstations linux servers”), when every word of it belongs to one; else []."""
    known = {tuple(norm(g).split()): g for g in groups}
    words = norm(name).split()
    ends: dict[int, list[str]] = {0: []}
    for end in range(1, len(words) + 1):
        for start in range(end):
            g = known.get(tuple(words[start:end]))
            if start in ends and g:
                ends[end] = [*ends[start], g]
                break
    return list(dict.fromkeys(ends.get(len(words), [])))


def _parts(cell: object) -> list[str]:
    return [n for x in re.split(r'[,;|\n]', str(cell or '')) if (n := ' '.join(x.split()))]


def split_cell(cell: object, groups: Sequence[str]) -> list[str]:
    """The names in one cell of the old column “machine groups”, never cut at a space. A group whose own name has a comma is found."""
    known = {tuple(map(norm, _parts(g))): g for g in groups}
    parts, out = _parts(cell), []
    while parts:
        n = next((n for n in range(len(parts), 1, -1) if tuple(map(norm, parts[:n])) in known), 1)
        out.append(known.get(tuple(map(norm, parts[:n])), parts[0]))
        parts = parts[n:]
    return out


def of_row(row: Mapping, groups: Sequence[str]) -> tuple[list[str], bool, list[str]]:
    """(the machine groups a row of a file names, whether it needs an answer because nothing is marked, what is wrong with its cells).
    A name that a log source has is written as there. A file of Kashif keeps its names."""
    cell, runs = row.get('applies_to'), row.get(myrules.RUNS)
    if isinstance(cell, list | tuple):
        return [str(x) for x in cell], False, []
    known = {norm(g): g for g in groups}
    said = {g: norm(x) for g, x in (runs or {}).items()}
    marked = [known.get(norm(g), g) for g, x in said.items() if x in myrules.HAVE_YES]
    wrong = [
        f'“{myrules.RUNS_ON}{g}”: write “yes”, or leave the cell empty (got “{x[:30]}”).'
        for g, x in said.items()
        if x not in (*myrules.HAVE_YES, *NO)
    ]
    names = [*split_cell(cell, groups), *marked]
    return names, runs is not None and not names and not wrong, wrong


def questions(rows: Iterable[tuple[int, Mapping, bool]], groups: Sequence[str]) -> list[dict]:
    """What a person has to say before these rules are saved; rows = [(number in the file, rule, nothing is marked)].
    A name that no log source has is one question for all its rules, a rule with nothing marked is one of its own:
    [{'field', 'name' ('' = nothing marked), 'rules': [(number, name of the rule)], 'ticked'}]."""
    known = {ALL, *map(norm, groups)}
    out: dict[str, dict] = {}
    for number, rule, unmarked in rows:
        if unmarked:
            out[f'r:{number}'] = {'name': '', 'rules': [(number, rule['name'])], 'ticked': []}
            continue
        for n in {norm(x): x for x in reversed(rule['applies_to'])}.values():
            if norm(n) not in known:
                q = out.setdefault(f'g:{norm(n)}', {'name': n, 'rules': [], 'ticked': words_as_groups(n, groups)})
                q['rules'].append((number, rule['name']))
    return [{'field': k, **q} for k, q in out.items()]


def answered(rule: Mapping, number: int, unmarked: bool, answers: Mapping[str, Sequence[str]]) -> list[str]:
    """The machine groups of a rule after the answers. “all” counts over every other group."""
    names = (
        answers[f'r:{number}']
        if unmarked
        else [g for n in rule['applies_to'] for g in answers.get(f'g:{norm(n)}', [n])]
    )
    return [ALL] if ALL in map(norm, names) else list({norm(n): n for n in reversed(names)}.values())[::-1]


def not_in_logs(rule: Mapping, groups: Sequence[str]) -> list[str]:
    """The machine groups of a saved rule that no log source has."""
    known = {ALL, *map(norm, groups)}
    return [str(g) for g in rule.get('applies_to') or [] if norm(g) not in known]
