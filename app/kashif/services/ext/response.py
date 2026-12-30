"""The answer of a plugin: every field is checked, and Kashif writes the numbers. In a column of a kind that shows a score the plugin only
says which technique (or which log) the cell is about; the value comes from the data Kashif handed over, never from the plugin.

check() returns the answer with the values beside what they are about, as it is kept and drawn (docs/PLUGIN_INTERFACE.md)."""

import csv
import io
import re
from collections.abc import Callable, Mapping
from typing import Any

from ...engine.attack import attack
from ...engine.core import score_scale
from .. import datasources as dsf
from .. import words
from . import manifest

MAX_BLOCKS, MAX_ROWS, MAX_COLUMNS, MAX_CELL, MAX_TEXT, MAX_ITEMS, MAX_TAGS = 200, 5000, 20, 2000, 20_000, 500, 12
TAGS = {'ok': 'fine', 'info': 'information', 'warning': 'warning', 'bad': 'bad'}
SHOW = ('open', 'closed', 'download')
ACTIONS = ('calculate', 'scores', 'review')  # what a note can ask a person to do; Kashif draws the button
NEEDS = {  # kind of a column whose value Kashif writes: the part of the data it comes from
    'visibility': 'scores',
    'detection': 'scores',
    'rule_score': 'scores',
    'ways': 'ways',
    'quality': 'log_sources',
    'attack_groups': 'reference.attack',
    'sigma_count': 'reference.sigma',
}
OTHER = {
    'technique': '',
    'log_source': 'log_sources',
    'rule': 'rules',
    'machine_groups': 'log_sources',
    'look': '',
    'text': '',
    'tag': '',
    'count': '',
}
LOOK = {  # the words of the link in a cell of the kind "look"
    'rule': 'Rules',
    'log_source': 'Log sources',
    'technique': 'Map',
    'scores': 'Saved scores',
}
KINDS = {**NEEDS, **OTHER}
GROUP_COLUMNS = 4  # more machine groups than this stay in one column
IDS = re.compile(r'[a-z][a-z0-9_-]{0,60}')


class Unusable(ValueError):
    """The answer cannot be used; problems = the first three reasons, each a sentence."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__('. '.join(problems) + '.')
        self.problems = problems


class _Wrong(ValueError):
    pass


# ------------------------------------------------------------------ the values Kashif writes
def _same(per_group: list[list]) -> Any:
    """One value where all machine groups have the same, else the list."""
    values = [x for _, x in per_group]
    return values[0] if all(x == values[0] for x in values) else per_group


class Lookup:
    """Finds the value for a cell in the data that was given to the plugin."""

    def __init__(self, core: str, parts: Mapping[str, dict], environment: Mapping | None) -> None:
        self.parts, self.techniques = parts, attack(core).techniques
        pair = environment or {}
        logs, rules = pair.get('log_sources'), pair.get('rules')
        one = lambda part, key, name: next((x for x in parts.get(part, {}).get(key, []) if x['name'] == name), {})
        mine = [p for p in parts.get('scores', {}).get('pairs', []) if (p['log_sources'], p['rules']) == (logs, rules)]
        self.scores = {t['id']: t['groups'] for p in mine for t in p['techniques']}
        self.pair_groups = [str(g) for p in mine for g in p.get('machine_groups') or []]
        self.ways = {t['id']: t for t in one('ways', 'sets', rules).get('techniques', [])}
        self.used = {t['id']: t['groups'] for t in parts.get('reference.attack', {}).get('techniques', [])}
        self.published: dict[str, int] = {}
        for source in parts.get('reference.sigma', {}).get('sources', []):
            for r in source['rules']:
                for tid in set(r['techniques']):
                    self.published[tid] = self.published.get(tid, 0) + 1
        sets = parts.get('log_sources', {}).get('sets', [])
        self.entries = {
            (e['log'], e['group']): e for s in sets if not environment or s['name'] == logs for e in s['logs']
        }
        self.logs = {log for log, _ in self.entries}
        self.logs |= {x for groups in self.scores.values() for g in groups for x in g['logs'].get('needed', [])}
        self.groups = {g['name'] for s in sets for g in s['machine_groups']} | {g for _, g in self.entries}
        self.rules = {(r['tool'], r['name']) for s in parts.get('rules', {}).get('sets', []) for r in s['rules']}
        self.environment = bool(environment)

    def _id(self, ref: object) -> str:
        if not isinstance(ref, str) or ref not in self.techniques:
            raise _Wrong(f'{_shown(ref)} is not a technique')
        return ref

    def _scored(self, ref: object) -> list[dict]:
        tid = self._id(ref)
        if not self.environment:
            raise _Wrong('this kind of column needs a parameter of the type “environment”')
        if tid not in self.scores:
            raise _Wrong(f'the data has no scores for {tid}')
        return self.scores[tid]

    def technique(self, ref: object) -> dict:
        tid = self._id(ref)
        return {'id': tid, 'name': self.techniques[tid]['name']}

    def visibility(self, ref: object) -> Any:
        """As Kashif's own pages: a machine group without a log says so, it is not 0 (lightmap.own_score). All in the dark: 0."""
        out = self.each_visibility(ref)
        return _same(out) if any(x for _, x in out) else 0

    def each_visibility(self, ref: object) -> list[list]:
        """[[machine group, its visibility, None = no log]] for the groups the technique can happen on."""
        out = []
        for g in self._scored(ref):
            no_log = not g['visibility']['score'] and g['logs']['known'] and not g['logs']['collected']
            out.append([g['group'], None if no_log else g['visibility']['score'] or 0])
        return out

    def detection(self, ref: object) -> Any:
        return _same([[g['group'], g['detection'].get('score')] for g in self._scored(ref)])

    def rule_score(self, ref: object) -> Any:
        return _same([[g['group'], g['from_rules']] for g in self._scored(ref)])

    def way_count(self, ref: object) -> dict:
        t = self.ways.get(self._id(ref))
        return {'answered': bool(t), 'covered': t['covered'] if t else 0, 'all': t['counted'] if t else 0}

    def quality(self, ref: object) -> list:
        """[[question, score, or None when nobody reviewed it]]; for a list of machine groups [[group, that]]"""
        if isinstance(ref, list) and ref:
            return _same([[self._log(x)[1], self.quality(x)] for x in ref]) if len(ref) > 1 else self.quality(ref[0])
        log, group = self._log(ref)
        if (log, group) not in self.entries:
            raise _Wrong(f'the data has no quality for “{log}” on “{group}”')
        q = self.entries[log, group]['quality']
        return [[k.replace('_', ' '), q[k]['score'] if q[k]['reviewed'] else None] for k in dsf.DQ_DIMENSIONS]

    def attack_groups(self, ref: object) -> int:
        return int(self.used.get(self._id(ref), 0))

    def sigma_count(self, ref: object) -> dict:
        tid = self._id(ref)
        return {'id': tid, 'n': self.published.get(tid, 0)}

    def _log(self, ref: object) -> tuple[str, str]:
        if (
            not isinstance(ref, dict)
            or set(ref) - {'log', 'group'}
            or not all(isinstance(x, str) for x in ref.values())
        ):
            raise _Wrong('a log is written as {"log": name, "group": machine group}')
        if ref.get('log') not in self.logs:
            raise _Wrong(f'{_shown(ref.get("log"))} is not a log of this data')
        return ref['log'], ref.get('group', '')

    def log_source(self, ref: object) -> dict:
        log, _ = self._log(ref)
        return {'log': log, 'collected': any(e['collected'] for (name, _), e in self.entries.items() if name == log)}

    def rule(self, ref: object) -> dict:
        if not isinstance(ref, dict) or set(ref) != {'tool', 'name'} or (ref['tool'], ref['name']) not in self.rules:
            raise _Wrong('a rule is written as {"tool": ..., "name": ...}, and it has to be in the data')
        return {'tool': ref['tool'], 'name': ref['name']}

    def look(self, ref: object) -> list:
        """Where a person can correct it: [what, value]. The page writes the link; a file writes the words."""
        places: dict[str, Callable[[object], Any]] = {
            'rule': self.rule,
            'log_source': self.log_source,
            'technique': self.technique,
            'scores': self.technique,
        }
        if not isinstance(ref, dict) or len(ref) != 1 or (where := next(iter(ref))) not in places:
            raise _Wrong(f'a place to look at is written as {{"rule": ...}}; possible are {", ".join(places)}')
        return [where, places[where](ref[where])]

    def machine_groups(self, ref: object) -> list[str]:
        names = ref if isinstance(ref, list) else [ref]
        if unknown := [x for x in names if not isinstance(x, str) or x not in self.groups | {'all'}]:
            raise _Wrong(f'{_shown(unknown[0])} is not a machine group of this data')
        return names

    @staticmethod
    def text(ref: object) -> Any:
        """A text, or {'text', 'more'}: what is short stands in the cell, and `more` opens in the row."""
        both = [ref['text'], ref['more']] if isinstance(ref, dict) and set(ref) == {'text', 'more'} else [ref]
        if not all(isinstance(x, str) for x in both):
            raise _Wrong('a text is needed, or {"text": ..., "more": ...}')
        if sum(map(len, both)) > MAX_CELL:
            raise _Wrong(f'the text is longer than {MAX_CELL:,} characters')
        return ref

    @staticmethod
    def tag(ref: object) -> list:
        tags = [ref] if isinstance(ref, list) and ref and isinstance(ref[0], str) else ref
        if not isinstance(tags, list) or len(tags) > MAX_TAGS:
            raise _Wrong(f'a tag is written as [level, words]; at most {MAX_TAGS} of them')
        for t in tags:
            if (
                not isinstance(t, list)
                or len(t) != 2
                or t[0] not in TAGS
                or not isinstance(t[1], str)
                or not 0 < len(t[1]) <= 200
            ):
                raise _Wrong(f'a tag is written as [level, words], and the level is one of {", ".join(TAGS)}')
        return tags

    @staticmethod
    def count(ref: object) -> Any:
        """A whole number, or one for each machine group: [[group, number]]."""
        if (
            isinstance(ref, list)
            and ref
            and all(isinstance(x, list) and len(x) == 2 and isinstance(x[0], str) for x in ref)
        ):
            return [[g, Lookup.count(n)] for g, n in ref] if len(ref) > 1 else Lookup.count(ref[0][1])
        if not isinstance(ref, int) or isinstance(ref, bool) or ref < 0:
            raise _Wrong('a whole number is needed')
        return ref

    def cell(self, kind: str, ref: object) -> Any:
        """The value of one cell. None is a value too: no score saved, or no rule."""
        make: dict[str, Callable[[object], Any]] = {k: getattr(self, k) for k in KINDS if k != 'ways'}
        return {**make, 'ways': self.way_count}[kind](ref)


def _shown(x: object) -> str:
    return f'“{str(x)[:60]}”'


# ------------------------------------------------------------------ the check
def check(doc: object, core: str, parts: Mapping[str, dict], environment: Mapping | None = None) -> dict:
    """The answer with every value filled in. Unusable names the first three things that are wrong."""
    return _Check(Lookup(core, parts, environment)).answer(doc)


class _Check:
    def __init__(self, lookup: Lookup) -> None:
        self.lookup, self.problems, self.tables, self.ids = lookup, [], {}, set()
        self.opens: list[tuple[str, str]] = []  # [(where a note stands, the section it opens)]

    def wrong(self, words_: str) -> None:
        self.problems.append(words_)
        if len(self.problems) == 3:
            raise Unusable(self.problems)

    def answer(self, doc: object) -> dict:
        keys = ('interface', 'title', 'sections', 'proposals', 'downloads')
        if not self.shape(doc, 'the answer', keys):
            raise Unusable(self.problems)
        assert isinstance(doc, dict)
        if doc['interface'] != manifest.INTERFACE:
            self.wrong(f'it is written for interface {_shown(doc["interface"])}; this Kashif has {manifest.INTERFACE}')
        if doc['proposals'] != []:
            self.wrong(f'it has something in “proposals”. {manifest.LATER.rstrip(".")}')
        self.words(doc['title'], 'the title', 200)
        sections = doc['sections'] if isinstance(doc['sections'], list) else []
        if not sections:
            self.wrong('“sections” has to be a list with at least one section')
        blocks = sum(len(s['blocks']) for s in sections if isinstance(s, dict) and isinstance(s.get('blocks'), list))
        if blocks > MAX_BLOCKS or len(sections) > MAX_BLOCKS:
            self.wrong(f'it has more than {MAX_BLOCKS} blocks')
            raise Unusable(self.problems)
        made = [self.section(s, i) for i, s in enumerate(sections, 1)]
        for s in made:
            for b in s['blocks']:
                if 'count_rows_of' in b:
                    if b['count_rows_of'] not in self.tables:
                        self.wrong(
                            f'a figure counts the rows of {_shown(b["count_rows_of"])}, and there is no such table'
                        )
                    b['value'] = len(self.tables.get(b['count_rows_of'], []))
        for what, name in self.opens:
            if name not in {s.get('id') for s in made}:
                self.wrong(f'{what} opens a section, and there is no such section')
        downloads = self.downloads(doc['downloads'])
        if self.problems:
            raise Unusable(self.problems)
        return {'title': doc['title'], 'sections': made, 'downloads': downloads}

    def shape(self, x: object, what: str, must: tuple, may: tuple = ()) -> bool:
        """An object with exactly these keys."""
        if not isinstance(x, dict):
            self.wrong(f'{what} has to be an object')
        elif unknown := [k for k in x if k not in must + may]:
            self.wrong(f'{what} has an unknown key {_shown(unknown[0])}')
        elif missing := [k for k in must if k not in x]:
            self.wrong(f'{what} has no “{missing[0]}”')
        else:
            return True
        return False

    def words(self, x: object, what: str, longest: int, empty: bool = False) -> str:
        if not isinstance(x, str) or not (x.strip() or empty):
            self.wrong(f'{what} has to be a text')
            return ''
        if len(x) > longest:
            self.wrong(f'{what} is longer than {longest:,} characters')
        return x

    def own_id(self, x: object, what: str) -> str:
        if not isinstance(x, str) or not IDS.fullmatch(x) or x in self.ids:
            self.wrong(f'{what} needs an id of its own, of lower-case letters, digits, “-” and “_”')
            return ''
        self.ids.add(x)
        return x

    def section(self, s: Any, i: int) -> dict:
        what = f'section {i}'
        if not self.shape(s, what, ('id', 'title', 'blocks'), ('new_page', 'closed')):
            return {'blocks': []}
        flags = {k: s.get(k, False) for k in ('new_page', 'closed')}
        if not all(isinstance(x, bool) for x in flags.values()) or not isinstance(s['blocks'], list):
            self.wrong(f'{what}: “blocks” has to be a list, and “new_page” and “closed” true or false')
            return {'blocks': []}
        section_id = self.own_id(f'part-{s["id"]}' if isinstance(s['id'], str) else None, what)
        title = self.words(s['title'], f'the title of {what}', 200)
        blocks = [b for n, x in enumerate(s['blocks'], 1) if (b := self.block(x, f'{what}, block {n}'))]
        return {'id': section_id, 'title': title, **flags, 'blocks': blocks}

    def block(self, b: Any, what: str) -> dict | None:
        kind = b.get('type') if isinstance(b, dict) else None
        kinds = {'text': self.text, 'note': self.note, 'list': self.items, 'figure': self.figure, 'table': self.table}
        if not isinstance(kind, str) or kind not in kinds:
            self.wrong(f'{what} has to have a “type”: {", ".join(kinds)}')
            return None
        return kinds[kind](b, what)

    def text(self, b: dict, what: str) -> dict | None:
        if not self.shape(b, what, ('type', 'text')):
            return None
        return {'type': 'text', 'text': self.words(b['text'], what, MAX_TEXT)}

    def note(self, b: dict, what: str) -> dict | None:
        if not self.shape(b, what, ('type', 'level', 'text'), ('opens', 'action')):
            return None
        if b['level'] not in ('info', 'warning'):
            self.wrong(f'{what}: the level has to be info or warning')
        out = {'type': 'note', 'level': b['level'], 'text': self.words(b['text'], what, MAX_TEXT)}
        if 'opens' in b:
            out['opens'] = f'part-{b["opens"]}'
            self.opens.append((what, out['opens']))
        if 'action' in b:
            if b['action'] not in ACTIONS or not self.lookup.environment:
                self.wrong(
                    f'{what}: “action” is one of {", ".join(ACTIONS)}, and needs a parameter of the type “environment”'
                )
            out['action'] = b['action']
        return out

    def items(self, b: dict, what: str) -> dict | None:
        if not self.shape(b, what, ('type', 'items')):
            return None
        if not isinstance(b['items'], list) or len(b['items']) > MAX_ITEMS:
            self.wrong(f'{what}: “items” has to be a list of at most {MAX_ITEMS} texts')
            return None
        return {
            'type': 'list',
            'items': [self.words(x, f'{what}, item {i}', MAX_CELL) for i, x in enumerate(b['items'], 1)],
        }

    def figure(self, b: dict, what: str) -> dict | None:
        counted = 'count_rows_of' in b
        if not self.shape(
            b, what, ('type', 'label', 'count_rows_of') if counted else ('type', 'label', 'value', 'source')
        ):
            return None
        out = {'type': 'figure', 'label': self.words(b['label'], f'{what}, label', 200), 'source': ''}
        if counted:
            out['count_rows_of'] = str(b['count_rows_of'])
        else:
            out['source'] = self.words(b['source'], f'{what}, source', 500, empty=True)
            if not isinstance(b['value'], int) or isinstance(b['value'], bool):
                self.wrong(f'{what}: the value has to be a whole number')
            out['value'] = b['value']
        if '%' in f'{out["label"]}{out["source"]}':
            self.wrong(f'{what}: a figure is a number of things. Percent is not possible')
        return out

    def table(self, b: dict, what: str) -> dict | None:
        if not self.shape(b, what, ('type', 'id', 'columns', 'rows'), ('show', 'print_rows', 'title')):
            return None
        name = self.own_id(b['id'], what)
        what = f'table “{name}”'
        columns, rows = b['columns'], b['rows']
        if b.get('show', 'open') not in SHOW:
            self.wrong(f'{what}: “show” has to be one of {", ".join(SHOW)}')
        on_paper = b.get('print_rows', MAX_ROWS)
        if not isinstance(on_paper, int) or isinstance(on_paper, bool) or not 1 <= on_paper <= MAX_ROWS:
            self.wrong(f'{what}: “print_rows” has to be a whole number from 1 to {MAX_ROWS:,}')
        if not isinstance(columns, list) or not columns or not isinstance(rows, list):
            self.wrong(f'{what} needs a list of columns and a list of rows')
            return None
        if len(columns) > MAX_COLUMNS or len(rows) > MAX_ROWS:
            self.wrong(f'{what} has more than {MAX_COLUMNS} columns or {MAX_ROWS:,} rows')
            return None
        kinds: dict[str, str] = {}
        for i, c in enumerate(columns, 1):
            if self.shape(c, f'{what}, column {i}', ('key', 'title', 'kind')) and self.column(
                c, f'{what}, column {i}', kinds
            ):
                kinds[c['key']] = c['kind']
        if len(kinds) != len(columns):
            return None
        self.tables[name] = rows
        title = self.words(b['title'], f'the title of {what}', 200) if 'title' in b else ''
        heads = [{k: c[k] for k in ('key', 'title', 'kind')} for c in columns]
        made = [self.row(r, kinds, f'{what}, row {i}') for i, r in enumerate(rows, 1)]
        self.group_columns(heads, rows, made)
        show = b.get('show', 'open')
        return {
            'type': 'table',
            'id': name,
            'columns': heads,
            'rows': made,
            'show': show,
            'print_rows': on_paper,
            'title': title,
        }

    def group_columns(self, heads: list[dict], rows: list, made: list[dict]) -> None:
        """A page draws the visibility as one column for each machine group, when there are two to GROUP_COLUMNS of them: the column gets
        their names, and each row its value for each of them (none = the technique cannot happen there)."""
        groups = self.lookup.pair_groups
        if not 1 < len(groups) <= GROUP_COLUMNS:
            return
        for c in (c for c in heads if c['kind'] == 'visibility'):
            c['groups'] = groups
            for r, m in zip(rows, made, strict=True):
                if c['key'] in m:
                    m.setdefault('_at', {})[c['key']] = dict(self.lookup.each_visibility(r[c['key']]))

    def column(self, c: dict, what: str, before: dict) -> bool:
        if not isinstance(c['key'], str) or not IDS.fullmatch(c['key']) or c['key'] in before:
            self.wrong(f'{what} needs a key of its own')
        elif not isinstance(c['kind'], str) or c['kind'] not in KINDS:
            self.wrong(f'{what} has an unknown kind {_shown(c["kind"])}')
        elif (part := KINDS[c['kind']]) and part not in self.lookup.parts:
            self.wrong(
                f'{what} is of the kind “{c["kind"]}”, which needs “{part}”, and its manifest does not ask for that'
            )
        else:
            self.words(c['title'], f'the title of {what}', 200, empty=True)
            return True
        return False

    def row(self, r: object, kinds: Mapping[str, str], what: str) -> dict:
        if not self.shape(r, what, (), tuple(kinds)):
            return {}
        assert isinstance(r, dict)
        out = {}  # a cell the plugin left empty is not in it
        for key, kind in kinds.items():
            if r.get(key) is None:
                continue
            try:
                out[key] = self.lookup.cell(kind, r.get(key))
            except _Wrong as e:
                self.wrong(f'{what}, column “{key}”: {e}')
        return out

    def downloads(self, files: object) -> list[dict]:
        if not isinstance(files, list) or len(files) > 20:
            self.wrong('“downloads” has to be a list of at most 20')
            return []
        for f in files:
            if not self.shape(f, 'a download', ('name', 'format', 'table')):
                continue
            if (
                not isinstance(f['name'], str)
                or not IDS.fullmatch(f['name'])
                or f['format'] != 'csv'
                or f['table'] not in self.tables
            ):
                self.wrong('a download needs a name of lower-case letters, the format csv and the id of a table')
        if len({str(f.get('name')) for f in files if isinstance(f, dict)}) != len(files):
            self.wrong('two downloads have the same name')
        return files


# ------------------------------------------------------------------ the values as text, for the CSV file
def plain(core: str, kind: str, value: Any) -> str:
    """One cell in words, the same words as on the page."""
    if kind in ('visibility', 'detection', 'rule_score') and isinstance(value, list):
        return '; '.join(f'{g}: {_score(core, kind, x)}' for g, x in value)
    if kind in ('visibility', 'detection', 'rule_score'):
        return _score(core, kind, value)
    texts: dict[str, Callable[[Any], str]] = {
        'technique': lambda v: f'{v["id"]} {v["name"]}',
        'ways': lambda v: f'{v["covered"]} of {v["all"]}' if v['answered'] else words.NOT_ANSWERED.label.lower(),
        'quality': _quality,
        'count': lambda v: '; '.join(f'{g}: {n}' for g, n in v) if isinstance(v, list) else str(v),
        'text': lambda v: f'{v["text"]}. {v["more"]}'.strip() if isinstance(v, dict) else v,
        'sigma_count': lambda v: str(v['n']),
        'log_source': lambda v: v['log'],
        'rule': lambda v: f'{v["tool"]}: {v["name"]}' if v['tool'] else v['name'],
        'machine_groups': ', '.join,
        'look': lambda v: LOOK[v[0]],
        'tag': lambda v: '; '.join(t for _, t in v),
    }
    return texts.get(kind, str)(value)


def _quality(value: list) -> str:
    if value and isinstance(value[0][1], list):
        return '. '.join(f'{g}: {_quality(x)}' for g, x in value)
    return '; '.join(f'{q}: {"not reviewed" if x is None else x}' for q, x in value)


def _score(core: str, kind: str, value: Any) -> str:
    if kind == 'rule_score':
        if value is None:
            return 'no rule'
        value = value['score']
        missing = words.NO_SCORE
    else:
        missing = words.NO_LOG if kind == 'visibility' else words.NO_SCORE
    names = {s['value']: s['name'] for s in score_scale(core, 'visibility' if kind == 'visibility' else 'detection')}
    return missing if value is None or value < 0 else f'{value} {names[value]}'


def table_of(answer: Mapping, table_id: str) -> dict:
    """The table with this id."""
    return next(b for s in answer['sections'] for b in s['blocks'] if b['type'] == 'table' and b['id'] == table_id)


def as_csv(core: str, table: Mapping) -> str:
    """The table as a CSV file. A technique has a column for its ID and one for its name. A text that a spreadsheet would run gets a '."""
    safe = lambda x: f"'{x}" if x[:1] in ('=', '+', '-', '@', '\t', '\r') else x
    out = io.StringIO()
    w = csv.writer(out)
    split = lambda c, id_, name: [id_, name] if c['kind'] == 'technique' else None
    w.writerow([safe(x) for c in table['columns'] for x in split(c, 'ID', c['title']) or [c['title']]])
    for r in table['rows']:
        row: list[str] = []
        for c in table['columns']:
            if c['key'] not in r:
                row += split(c, '', '') or ['']
                continue
            v = r[c['key']]
            row += [v['id'], v['name']] if c['kind'] == 'technique' else [plain(core, c['kind'], v)]
        w.writerow([safe(x) for x in row])
    return out.getvalue()
