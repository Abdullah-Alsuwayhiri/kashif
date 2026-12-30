"""The techniques of one threat with what an assessment knows about each: the cells and the lines of steps 2 to 4 and of the report.

It reads the files of the assessment and starts nothing. Visibility and detection are DeTT&CT's, from the technique file of the assessment;
the states are those of services/states.py; `number` is DeTT&CT's score for all machine groups together. A square is drawn with
the score of the machine group that sees the technique best, as on the map."""

import functools
import os
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from dataclasses import field as of_field

from ..config import Settings
from ..engine import runs
from ..engine.attack import attack
from ..storage.store import Store
from . import assessment as asm
from . import datasources as dsf
from . import lightmap, machines, myrules, states, techview, words
from . import threats as thr
from . import wizard as wz


@dataclass
class Cell:
    """One technique of the threat."""

    id: str
    name: str
    tactics: list[str]
    ground: (
        str  # v0 = dark; v1 to v4 = seen; "vp b1" to "vp b4" = seen on some machine groups only, b = the best of them
    )
    number: int  # DeTT&CT's visibility for all machine groups together
    score: int  # the detection score saved in the assessment for all groups together; -1 = none
    state: states.State
    row: lightmap.Row
    detection: list  # [(machine group, detection score saved for it, or None)]
    each: list = of_field(default_factory=list)  # the machine groups as techview.view() gives them

    @property
    def best(self) -> int:
        """The visibility on the machine group that sees it best: the number and the colour of its square."""
        return self.state.best


# the filters of a result, in their order: (key, its name)
FILTERS = (
    ('dark', words.DARK.label),
    ('some', words.SOME.label),
    ('no_rule', words.NO_RULE.label),
    ('part', words.PART.label),
    ('records', words.RECORDS.label),
    ('with_rule', words.WATCH.label),
    ('no_score', words.UNSAVED.label),
    ('cannot', words.CANNOT.label),
)


def step_file(settings: Settings, doc: Mapping) -> str:
    """The data-source layer of step 2 ('' = its run is gone, or an older version of Kashif did not make it)."""
    path = os.path.join(runs.runs_root(settings), doc.get('techgen_run') or '-', 'output', 'datasources-layer.json')
    return path if os.path.exists(path) else ''


def of_assessment(settings: Settings, doc: Mapping, rules: Iterable[dict] = ()) -> dict:
    """techview.view() of the techniques of the assessment's threat, from its files as they are saved now."""
    logs, st = doc.get('datasource') or '', Store(settings)
    ids = wz.threat_techniques(dict(doc), attack(settings.core), Store(settings, 'threats'))
    text = Store(settings, 'techniques').read(doc['techniques'])
    groups = machines.of(dsf.load(st.read(logs))) if st.exists(logs) else []
    return only(techview.view(settings.core, text, groups, step_file(settings, doc), rules), ids)


def only(view: dict, ids: Iterable[str]) -> dict:
    """The view with these techniques only."""
    ids = set(ids)
    return {**view, 'techniques': [t for t in view['techniques'] if t['id'] in ids]}


def cells(core: str, view: Mapping, rules: Iterable[dict] = (), saved: bool = False) -> list[Cell]:
    """Every technique of the view, in the order of the attack. saved = the detection scores of the assessment decide the state."""
    rules = list(rules)
    found = states.of_view(view, rules, saved)
    by_id, out = {t['id']: t for t in view['techniques']}, []
    for r in lightmap.rows(core, view, found, rules, saved):
        t = by_id[r.id]
        number = t['visibility'] or 0
        ground = f'vp b{found[r.id].best}' if r.ground == 'vp' else r.ground
        score = -1 if t['detection'] is None else t['detection']
        each = [(g['group'], g['detection'].get('score')) for g in t['groups']]
        out.append(Cell(r.id, r.name, r.tactics, ground, number, score, found[r.id], r, each, t['groups']))
    return out


def of_run(core: str, run: runs.Run, res: Mapping) -> tuple[dict, list[dict]]:
    """(view, rules) of a finished assessment run, from the files it was made of. The numbers for all machine groups together are those of its
    result (DeTT&CT's layers). A run of 1.0.0 did not keep its rules: then the rules are the ones its scores are based on."""
    texts: dict[str, str] = {}
    for i in run.meta().get('inputs', []):
        with open(os.path.join(run.dir, 'inputs', i['name']), encoding='utf-8') as f:
            texts[i['source'].split('/')[0]] = f.read()
    if 'rules' in texts:
        rules = list(myrules.load(texts['rules']).get('rules') or [])
    else:
        rules = [
            {'name': x, 'system': '', 'techniques': [t['id']], 'score': t['detection'], 'applies_to': [techview.ALL]}
            for t in res['techniques']
            for x in t.get('basis') or []
        ]
    layer = os.path.join(run.dir, 'output', 'datasources-layer.json')
    groups = machines.of(dsf.load(texts['datasources']))
    found = techview.view(core, texts['techniques'], groups, layer if os.path.exists(layer) else '', rules)
    view = only(found, [t['id'] for t in res['techniques']])
    now = {t['id']: t for t in res['techniques']}
    for t in view['techniques']:
        t['visibility'], t['detection'] = now[t['id']]['visibility'], now[t['id']]['detection']
    return view, rules


@functools.lru_cache(maxsize=128)
def _counts(settings: Settings, run_id: str, finished: str) -> dict:
    """What a finished run says never changes; `finished` is here for a run that was put back."""
    run = runs.Run(settings, run_id)
    view, rules = of_run(settings.core, run, asm.load_result(run.dir, settings.core))
    return states.count(c.state for c in cells(settings.core, view, rules, saved=True))


def counts_of_run(settings: Settings, meta: Mapping) -> dict:
    """The counts at the top of the result page (states.count), for the list of assessments."""
    return _counts(settings, meta['id'], str(meta.get('finished')))


def on_group(cells: Iterable[Cell], group: str) -> list[Cell]:
    """The cells of one machine group with its own scores; without the techniques that cannot happen on it."""
    out = []
    for c in cells:
        g = next((x for x in c.each if x['group'] == group), None)
        if g is None:
            continue
        own, no_log = lightmap.own_score(g), states.dark(g)
        s = states.State(states.DARK if no_log else states.SEEN, states.rule_on(g, True))
        saved = g['detection'].get('score', -1)
        out.append(Cell(c.id, c.name, c.tactics, f'v{own or 0}', own, saved, s, c.row, [(group, saved)], [g]))
    return out


def differ(cells: Iterable[Cell]) -> list[Cell]:
    """The techniques whose machine groups do not have the same visibility."""
    return [c for c in cells if len({v for _, v in c.row.visibility}) > 1]


def first_dark(core: str, cells: Iterable[Cell]) -> dict | None:
    """The tactic with the most techniques in the dark, and the kind of log that is missing for most of them: {'tactic', 'ids', 'all' (is
    that every technique of the tactic), 'log' ('' = ATT&CK lists none), 'n' (how many of them it is for)}. None = nothing is in the dark."""
    best = None
    for col in field(core, cells):
        dark = [c for c in col['cells'] if c.state.sight == states.DARK]
        if dark and (best is None or len(dark) > len(best['ids'])):
            log, n = next(iter(Counter(x for c in dark for x in c.row.missing).most_common(1)), ('', 0))
            best = {
                'tactic': col['tactic'],
                'ids': [c.id for c in dark],
                'all': len(dark) == col['count'],
                'log': log,
                'n': n,
            }
    return best


def field(core: str, cells: Iterable[Cell]) -> list[dict]:
    """[{'tactic', 'count', 'cells'}] in the order of ATT&CK, a technique in every tactic it belongs to. Inside a tactic by ID."""
    cells = list(cells)
    out = [{'tactic': n, 'cells': [c for c in cells if n in c.tactics]} for n in lightmap.tactics(core)]
    return [{**x, 'count': len(x['cells'])} for x in out if x['cells']]


def use(core: str, text: str) -> tuple[list[dict], list[dict]]:
    """(field, lines) of a threat file: how many of its groups use each technique. A group that is switched off does not count."""
    att = attack(core)
    groups = [g for g in (thr.load(text).get('groups') or []) if g.get('enabled', True)]
    short = {t['short']: t['name'] for t in att.tactics}
    lines = []
    for tid in sorted({t for g in groups for t in thr.technique_ids(g)}):
        info = att.techniques.get(tid) or {'name': tid, 'tactics': []}
        names = [str(g.get('group_name')) for g in groups if tid in thr.technique_ids(g)]
        tactics = [short[x] for x in short if x in info['tactics']]
        lines.append({'id': tid, 'name': info['name'], 'tactics': tactics, 'groups': names, 'n': len(names)})
    out = [{'tactic': n, 'cells': [x for x in lines if n in x['tactics']]} for n in short.values()]
    at = {n: i for i, n in enumerate(short.values())}
    lines.sort(key=lambda x: (min((at[t] for t in x['tactics']), default=99), x['id']))
    return [{**x, 'count': len(x['cells'])} for x in out if x['cells']], lines
