"""The guided threat assessment ("Am I ready for a specific threat?").

One small versioned file per assessment in <data>/assessments/<id>.yaml keeps the user's choices:
  threat      {'kind': 'scenario', 'scenario': name}                      a saved threat scenario, or
              {'kind': 'attack', 'groups': [...], 'campaigns': [...], 'scenario': name}
              ATT&CK picks run with the official IDs (`g -g G0082 -c C0022`, as before) and are also saved as a
              scenario for reuse;
  datasource  the log-source (data-source) file;
  rules       the rule set (rulesets.py; empty = "my-rules", or not chosen yet);
  techniques  the technique file of these log sources with this rule set (rulesets.technique_file). Kashif makes it with `ds -y` when it does
              not exist or the data-source file changed since it was made (DeTT&CT's own command; detection scores
              of the old file are kept, see carry_detection);
  run         the last assessment run (the DeTT&CT command chain of assessment.run_work).
Nothing here computes scores: visibility comes from DeTT&CT, detection from the user (prefilled from My rules).
"""

import contextlib
import copy
import datetime as dt
import hashlib
import io
import os
import re
from collections.abc import Callable
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq

from ..config import Settings
from ..engine import dettect, runs
from ..engine.attack import Attack, attack
from ..storage.repo import data_lock, locked
from ..storage.store import DISPLAY_TZ, ChangedError, Store, TakenError
from . import assessment, machines, myrules, rulesets, score_saves
from . import coverage as cov
from . import datasources as dsf
from . import techfiles as tf
from . import threats as thr
from . import ways as wy

STEPS = [('threat', 'Threat'), ('logs', 'My logs'), ('detection', 'My detection'), ('results', 'Results')]
GEN_RE = re.compile(r'^Generated from (\S+) \(([0-9a-f]+)\) by run (\S+)')


def astore(settings: Settings) -> Store:
    """The store of assessment files."""
    return Store(settings, 'assessments')


def new_id() -> str:
    """A new assessment ID from the current Riyadh time."""
    return 'a-' + dt.datetime.now(DISPLAY_TZ).strftime('%Y%m%d-%H%M%S')


def dump(doc: dict) -> str:
    """The assessment document as YAML text."""
    y = YAML()
    y.default_flow_style = False
    y.representer.ignore_aliases = lambda *a: True
    buf = io.StringIO()
    y.dump(doc, buf)
    return buf.getvalue()


def load(text: str) -> Any:
    """An assessment document from YAML text (empty dict when empty)."""
    return YAML(typ='safe').load(text) or {}


class Assessment(dict):
    """An assessment document that remembers how it was when it was read, so that save() writes only what this page changed."""

    was: dict

    @classmethod
    def read(cls, text: str) -> 'Assessment':
        """From the file's text."""
        doc = cls(load(text))
        doc.was = copy.deepcopy(dict(doc))
        return doc


@locked
def create(settings: Settings, title: str, threat: dict, sample: bool = False) -> str:
    """Create a new assessment file; returns its ID."""
    st = astore(settings)
    aid = new_id()
    n = 1
    while st.exists(aid):
        n += 1
        aid = new_id() + f'-{n}'
    doc = {
        'version': 1,
        'file_type': 'kashif-assessment',
        'title': title,
        'threat': threat,
        'datasource': '',
        'techniques': '',
        'techgen_run': '',
        'run': '',
        'sample': bool(sample),
        'created': dt.datetime.now(dt.UTC).isoformat(timespec='seconds'),
    }
    st.create(aid, dump(doc), f'New threat assessment: {title}')
    return aid


def get(settings: Settings, aid: str | None) -> Any:
    """The assessment document, or None when the ID is invalid or unknown."""
    st = astore(settings)
    if not re.fullmatch(r'a-\d{8}-\d{6}(-\d+)?', aid or '') or not st.exists(aid):
        return None
    return Assessment.read(st.read(aid))


INPUTS = ('threat', 'datasource', 'techniques', 'rules')  # what an assessment is made from


def check_inputs(settings: Settings, aid: str, doc: Assessment) -> None:
    """ChangedError when the threat, log sources, scores or rule set of this assessment are others by now than when `doc` was
    read. Hold the lock."""
    now = get(settings, aid)
    if now is None or any(now.get(k) != doc.was.get(k) for k in INPUTS):
        raise ChangedError(doc.get('title') or aid)


@locked
def save(settings: Settings, aid: str, doc: dict, message: str) -> None:
    """Save what changed in this document since it was read, as a new version. What another window saved meanwhile stays.
    A plain dictionary (not from get()) replaces the document."""
    now = get(settings, aid)
    if now is None:
        raise ChangedError(doc.get('title') or aid)
    was = getattr(doc, 'was', now)
    for k in {*doc, *was}:
        if doc.get(k) != was.get(k) or (k in doc) != (k in was):
            if k in doc:
                now[k] = doc[k]
            else:
                now.pop(k, None)
    astore(settings).save_version(aid, dump(dict(now)), message)
    doc.clear()
    doc.update(now)
    if isinstance(doc, Assessment):
        doc.was = copy.deepcopy(dict(now))


def listing(settings: Settings) -> list[dict]:
    """All assessments, most recently changed first."""
    st = astore(settings)
    out = []
    for n in st.list():
        try:
            d = load(st.read(n))
        except Exception:
            continue
        h = st.history(n)
        out.append(
            {
                'id': n,
                'title': d.get('title') or n,
                'doc': d,
                'changed': h[0]['date'] if h else '',
                'utc': h[0]['utc'] if h else '',
            }
        )
    out.sort(key=lambda r: r['utc'], reverse=True)
    return out


def step_state(doc: dict) -> dict[str, bool]:
    """Which steps are reachable/done."""
    done = {
        'threat': bool(doc.get('threat')),
        'logs': bool(doc.get('datasource')),
        'detection': bool(doc.get('detection_saved')),
        'results': bool(doc.get('run')),
    }
    return done


def threat_techniques(doc: dict, att: Attack, ts: Store) -> list[str]:
    """Technique IDs of the assessment's threat, for the step-2/3 tables.
    Scenario: from the group file (enabled groups). ATT&CK picks: the 'uses' relationships in ATT&CK 18.1 –
    tests/test_assess_wizard.py checks this equals what DeTT&CT's `g -g/-c` puts in its threat layer."""
    th = doc.get('threat') or {}
    if th.get('kind') == 'attack':
        ids = set()
        for g in th.get('groups', []) + th.get('campaigns', []):
            d = att.groups.get(g) or att.campaigns.get(g)
            if d:
                ids.update(d['techniques'])
        return sorted(ids)
    name = th.get('scenario')
    if name and ts.exists(name):
        return thr.summary(thr.load(ts.read(name)))['techniques']
    return []


def threat_label(doc: dict, att: Attack) -> str:
    """A readable label of the assessment's threat."""
    th = doc.get('threat') or {}
    if th.get('kind') == 'attack':
        return ', '.join(
            (att.groups.get(g) or att.campaigns.get(g) or {'name': g})['name']
            for g in th.get('groups', []) + th.get('campaigns', [])
        )
    return doc.get('title') or th.get('scenario') or '?'  # the name the user gave, not the file name of the saved copy


def attack_scenario_text(att: Attack, ids: list[str]) -> str:
    """Group-administration YAML with one group per ATT&CK group/campaign (keeps 'number of groups')."""
    doc = {
        'version': 1,
        'file_type': 'group-administration',
        'domain': 'enterprise-attack',
        'platform': ['all'],
        'groups': [],
    }
    for i in ids:
        d = att.groups.get(i) or att.campaigns.get(i)
        doc['groups'].append(
            {
                'group_name': f"{d['name']} ({i})",
                'campaign': f'MITRE ATT&CK 18.1 {i}',
                'technique_id': list(d['techniques']),
                'software_id': [],
                'enabled': True,
            }
        )
    y = YAML()
    y.indent(mapping=2, sequence=4, offset=2)
    y.representer.ignore_aliases = lambda *a: True
    buf = io.StringIO()
    y.dump(doc, buf)
    return buf.getvalue()


def unique_name(store: Store, base: str | None) -> str:
    """A name based on base that is not yet used in the store."""
    base = (base or 'threat')[:50].strip('-') or 'threat'
    name, n = base, 1
    while store.exists(name):
        n += 1
        name = f'{base}-{n}'
    return name


def create_unique(store: Store, base: str | None, text: str, message: str) -> str:
    """Save a new file under a free name based on `base`; returns the name."""
    with store.lock():
        name = unique_name(store, base)
        store.create(name, text, message)
        return name


# ------------------------------------------------------------------ technique file behind the scenes
def generated_from(tstore: Store, name: str) -> tuple[str, str, str] | None:
    """(datasource name, datasource version, run id) of the last `ds -y` generation of this technique file."""
    for h in tstore.history(name):
        m = GEN_RE.match(h['message'])
        if m:
            return m.group(1), m.group(2), m.group(3)
        if h['message'].startswith(('Edit scores', 'Generated')):
            continue
        return None
    return None


def made_before(tstore: Store, name: str) -> bool:
    """Was the automatic visibility of this technique file made by a version of Kashif that could lose a data component
    (engine/dettect_fast.py)? A file whose run is gone may have been."""
    g = generated_from(tstore, name) if tstore.exists(name) else None
    if not g:
        return False
    try:
        return runs.before_loader(runs.Run(tstore.s, g[2]).meta())
    except FileNotFoundError:
        return True


def needs_generation(tstore: Store, target: str, ds_name: str, ds_head: str | None) -> str:
    """'new', 'changed' or '' (technique file `target` up to date with this data-source version).
    The version's message says which log sources the file was made from; the content decides: the file must still hold the
    automatic visibility DeTT&CT made then, and the log sources must read the same as then."""
    if not tstore.exists(target):
        return 'new'
    g = generated_from(tstore, target)
    if not g or g[0] != ds_name or made_before(tstore, target):
        return 'changed'
    st = Store(tstore.s)
    if g[1] != ds_head and score_saves.version(st, ds_name, g[1]) != st.read(ds_name):
        return 'changed'
    made = score_saves.made_by_run(tstore.s, g[2])
    return '' if made is not None and score_saves.same_auto_visibility(tstore.read(target), made) else 'changed'


def _same_systems(a: dict, b: dict) -> bool:
    low = lambda o: sorted(str(x).lower() for x in (o.get('applicable_to') or []))
    return low(a) == low(b)


def carry_detection(new_text: str, old_text: str, att: Attack) -> tuple[str, list[str], list[tuple], list[str]]:
    """Keep the user's scores when the technique file is made again from changed log sources.
    Detection objects are copied as they are (DeTT&CT format, logbook included).
    A manual visibility score is the user's own judgement (DeTT&CT: never overwritten without approval). It is
    kept, with its logbook, when the change in the log sources did not move the automatic score it was set
    against. When the automatic score did move, the manual one is dropped and returned so the user sees it and
    can decide again.
    Returns (text, kept detection IDs, dropped overrides [(id, score, reason)], kept override IDs)."""
    y = YAML()
    y.width = 4096
    y.preserve_quotes = True
    y.representer.ignore_aliases = lambda *a: True
    new = y.load(new_text)
    old = y.load(old_text)
    techs = new.get('techniques')
    if techs is None:
        techs = new['techniques'] = CommentedSeq()
    by_id = {str(t['technique_id']): t for t in techs}
    kept, dropped, kept_vis = [], [], []
    for t in old.get('techniques') or []:
        tid = str(t['technique_id'])
        dets = t.get('detection') or []
        real = [
            d
            for d in dets
            if (tf.current(d).get('score', -1) != -1)
            or [x for x in (d.get('location') or []) if str(x).strip()]
            or len(d.get('score_logbook') or []) > 1
        ]
        if real:
            if tid in by_id:
                by_id[tid]['detection'] = dets
            elif tid in att.techniques:
                nt = CommentedMap()
                nt['technique_id'] = tid
                nt['technique_name'] = t.get('technique_name') or att.techniques[tid]['name']
                nt['detection'] = dets
                nt['visibility'] = CommentedSeq(
                    [
                        CommentedMap(
                            [
                                ('applicable_to', ['all']),
                                ('comment', ''),
                                ('score_logbook', [CommentedMap([('date', None), ('score', 0), ('comment', '')])]),
                            ]
                        )
                    ]
                )
                techs.append(nt)
            kept.append(tid)
        for v in t.get('visibility') or []:
            c = tf.current(v)
            if not tf.is_manual(v):
                continue
            was = tf.auto_score(v) or 0
            nt = by_id.get(tid)
            slot = next((i for i, nv in enumerate((nt or {}).get('visibility') or []) if _same_systems(nv, v)), None)
            now = (tf.current(nt['visibility'][slot]).get('score') or 0) if slot is not None else 0
            if nt is not None and slot is not None and was == now:
                nt['visibility'][slot] = v  # same automatic score as before: the user's score still stands
                kept_vis.append(tid)
            else:
                dropped.append((tid, c.get('score'), c.get('comment') or ''))
    buf = io.StringIO()
    y.dump(new, buf)
    return buf.getvalue(), kept, dropped, kept_vis


def _save_generated(
    settings: Settings, run: runs.Run, made: str, text: str, target: str, ds_name: str, ds_rev: str | None
) -> dict:
    """Save the technique file DeTT&CT made, with the user's scores of the stored one. Putting the two together takes a
    moment; when somebody saves scores in it, it is done again with those (the last time under the lock)."""
    fs, att = Store(settings, 'techniques'), attack(settings.core)
    msg = f'Generated from {ds_name} ({ds_rev}) by run {run.id}'
    for last in (False, False, False, True):
        with data_lock(settings) if last else contextlib.nullcontext():
            head, old = fs.current(target) if fs.exists(target) else ('', None)
            new, kept, dropped, kept_vis = (text, [], [], []) if old is None else carry_detection(text, old, att)
            body = f'\n\nDetection scores kept: {", ".join(kept) or "none"}.'
            if kept_vis:
                body += f'\nManual visibility scores kept: {", ".join(kept_vis)}.'
            if dropped:
                body += '\nManual visibility overrides reset (their automatic score changed): '
                body += '; '.join(f'{t} {s} ({r})' for t, s, r in dropped)
            try:
                if old is None:
                    rev = fs.create(target, new, msg)
                else:
                    rev = fs.save_version(target, new, msg + body, was=old)
            except (ChangedError, TakenError):
                continue
        break
    where = f'output/{made} -> techniques/{target}.yaml'
    if old is None:
        run.kashif_step('Save technique file', f'{where} (version {rev})')
        return {}
    run.add_input(f'technique-{target}-before.yaml', old, f'techniques/{target}.yaml', head)
    run.kashif_step(
        'Update technique file',
        f'{where} (version {rev or "same"}); detection scores of the previous version kept for {len(kept)} technique{"" if len(kept) == 1 else "s"}; '
        f'{len(kept_vis)} manual visibility scores kept, {len(dropped)} reset because their automatic score changed',
    )
    return {'kept': kept, 'dropped': [list(d) for d in dropped], 'kept_visibility': kept_vis}


def techgen_work(
    settings: Settings,
    ds_name: str,
    ds_text: str,
    ds_rev: str | None,
    target: str,
    with_layer: bool = False,
    generate: bool = True,
) -> Callable[[runs.Run], dict]:
    """Step 2 run: DeTT&CT's data-source layer (which log sources feed which technique – the same mapping the
    Results page uses) and, when needed, the `ds -y` technique file. generate=False when the
    technique file is already up to date with these log sources (only the layer is made)."""
    stix = os.path.join(settings.core, 'attack', 'stix-18.1')

    def work(run: runs.Run) -> dict:
        plan = ['Health check of the data-source file']
        if generate:
            plan.append('Technique file with auto visibility')
        if with_layer:
            plan.append('Data-source layer (which log sources feed which technique)')
        run.update(plan=plan)
        fd = run.add_input(f'{ds_name}.yaml', ds_text, f'datasources/{ds_name}.yaml', ds_rev)
        rc, out = run.dettect('Health check of the data-source file', ['ds', '-fd', fd, '--health'])
        if dettect.failed(rc, out):
            raise RuntimeError('File check failed: ' + out[-1500:])
        steps = []
        if generate:
            steps.append(
                (
                    'Technique file with auto visibility',
                    ['ds', '-fd', fd, '-y', '--local-stix-path', stix],
                )
            )
        if with_layer:
            steps.append(
                (
                    'Data-source layer (which log sources feed which technique)',
                    ['ds', '-fd', fd, '-l', '--local-stix-path', stix, '-of', 'datasources-layer'],
                )
            )
        for (label, _), (rc, out) in zip(steps, run.dettect_parallel(steps), strict=False):
            if rc != 0 or 'Traceback' in out:
                raise RuntimeError(f'{label} failed: ' + out[-1500:])
        summary = {'technique_file': target}
        if not generate:
            run.kashif_step(
                'Technique file up to date',
                f'techniques/{target}.yaml was made from this version '
                f'({ds_rev}) of the log sources; not made again',
            )
            return summary
        made = [f for f in os.listdir(os.path.join(run.dir, 'output')) if f.endswith('.yaml')]
        if len(made) != 1:
            raise RuntimeError('The analysis did not write the detection-score file.')
        with open(os.path.join(run.dir, 'output', made[0])) as f:
            ttext = f.read()
        summary['techniques'] = len(tf.load(ttext).get('techniques') or [])
        summary.update(_save_generated(settings, run, made[0], ttext, target, ds_name, ds_rev))
        return summary

    return work


def threat_title(groups: list, fallback: str) -> str:
    """A readable title from the group names in the threat file, e.g. 'OilRig, TA505 and 2 more'."""
    names = [str(g).split(' (')[0].split(' - ')[0].strip() for g in groups if g]
    names = list(dict.fromkeys(n for n in names if n))
    if not names:
        return fallback
    return ', '.join(names[:3]) + (f' and {len(names) - 3} more' if len(names) > 3 else '')


def techgen_state(settings: Settings, doc: dict) -> tuple[str, dict | None]:
    """(state, run meta or None): state 'none' | 'running' | 'failed' | 'done'."""
    rid = doc.get('techgen_run')
    if not rid:
        return ('done' if doc.get('datasource') else 'none'), None
    try:
        m = runs.Run(settings, rid).meta()
    except FileNotFoundError:
        return 'done', None
    if m['status'] in ('created', 'running'):
        return 'running', m
    return ('failed' if m['status'] in ('failed', 'interrupted') else 'done'), m


def tactic_order(rows: list[dict], att: Attack) -> list[dict]:
    """Attack-stage order (ATT&CK matrix: Initial Access before Execution ...), then ID."""
    order = {t['short']: i for i, t in enumerate(att.tactics)}
    return sorted(
        rows,
        key=lambda r: (
            min([order.get(x, 99) for x in att.techniques.get(r['id'], {}).get('tactics', [])] or [99]),
            r['id'],
        ),
    )


def _sources(settings: Settings, doc: dict) -> dict[str, tuple[set[str], set[str]]]:
    """Which log sources feed each technique: DeTT&CT's data-source layer made in step 2 (the same layer and the same lookup the
    Results page uses, coverage.layer_sources); {} when that run is gone."""
    p = os.path.join(runs.runs_root(settings), doc.get('techgen_run') or '-', 'output', 'datasources-layer.json')
    return cov.layer_sources(p) if doc.get('techgen_run') and os.path.exists(p) else {}


def logs_used(settings: Settings, doc: dict, att: Attack) -> set[str] | None:
    """The log sources that see the threat's techniques; None = not known."""
    sources = _sources(settings, doc)
    ids = threat_techniques(doc, att, Store(settings, 'threats'))
    return (
        set().union(*(need & have for t in ids for need, have in [sources.get(t, (set(), set()))])) if sources else None
    )


def visibility_rows(settings: Settings, doc: dict, att: Attack) -> tuple[list[dict], list[str]]:
    """Step 2 rows: the threat's techniques with visibility scores and the log sources that see them."""
    fs = Store(settings, 'techniques')
    tname = doc.get('techniques')
    ids = threat_techniques(doc, att, Store(settings, 'threats'))
    if not tname or not fs.exists(tname):
        return [], ids
    rows = tf.technique_rows(tf.load(fs.read(tname)), att, only=ids)
    sources, st = _sources(settings, doc), Store(settings)
    logs = doc.get('datasource') or ''
    groups = machines.of(dsf.load(st.read(logs))) if st.exists(logs) else []
    for r in rows:
        need, have = sources.get(r['id'], (set(), set()))
        r['seen_by'] = sorted(x.replace(cov.DETTECT_SUFFIX, '') for x in have & need)
        r['missing'] = sorted(x.replace(cov.DETTECT_SUFFIX, '') for x in need - have)
        r['has_sources'] = r['id'] in sources
        r['platforms'] = att.techniques.get(r['id'], {}).get('platforms') or []
        r['no_machines'] = bool(groups and r['platforms'] and not machines.about(groups, r['platforms']))
        r['groups_text'] = assessment.groups_text(
            assessment.per_group(r['visibility'], machines.about(groups, r['platforms']))
        )
    return tactic_order(rows, att), ids


def renew_visibility(settings: Settings, aid: str, doc: dict, background: bool = True) -> bool:
    """Calculate the visibility of an assessment again when an older version of Kashif made it (made_before). The scores set by hand
    are kept as after a change of the log sources. True = a run was started."""
    logs = doc.get('datasource') or ''
    if not Store(settings).exists(logs) or not made_before(Store(settings, 'techniques'), doc.get('techniques') or ''):
        return False
    if rulesets.chosen(settings, doc) is None:
        return False  # the user chooses the rule set first
    start_logs_run(settings, aid, doc, logs, background, renewed=True)
    return True


def start_logs_run(
    settings: Settings, aid: str, doc: dict, file: str, background: bool = True, renewed: bool = False
) -> runs.Run:
    """Step 2: pick a log-source set; (re)make its technique file and data-source layer in a run.
    renewed = because an older version made the visibility (step 2 says so)."""
    st, fs = Store(settings), Store(settings, 'techniques')
    head, text = st.current(file)
    doc['datasource'] = file
    if rulesets.on_sample(settings, doc) and not doc.get('rules'):
        doc['rules'] = rulesets.chosen(settings, doc) or ''  # the sample keeps its own set whatever happens to others
    target = rulesets.technique_file(file, rulesets.chosen(settings, doc) or rulesets.default(settings))
    need = needs_generation(fs, target, file, head)
    doc['techniques'] = target
    what = {'new': 'made', '': 'up to date'}.get(need, 'updated')
    run = _saved_with_run(
        settings,
        aid,
        doc,
        'techgen_run',
        f'Log sources: {file} (technique file {what}, run {{}})',
        (
            'techgen',
            f'{target} from {file}',
            {
                'datasource_file': file,
                'technique_file': target,
                'assessment': aid,
                **({'renewed': True} if renewed else {}),
            },
        ),
    )
    work = techgen_work(settings, file, text, head, target, with_layer=True, generate=bool(need))
    return runs.start(run, work, background=background)


def _saved_with_run(
    settings: Settings, aid: str, doc: Assessment, key: str, message: str, what: tuple[str, str, dict]
) -> runs.Run:
    """Save the assessment with a new run in doc[key], then make the run ({} in the message is its ID). A save that fails
    leaves no run behind."""
    with data_lock(settings):
        doc[key] = runs.Run.next_id(settings, *what[:2])
        save(settings, aid, doc, message.format(doc[key]))
        return runs.Run.create(settings, *what, run_id=doc[key])


def use_rules(settings: Settings, aid: str, doc: dict, name: str, background: bool = True) -> bool:
    """Step 3: use this rule set. Its own scores for these log sources are shown (made when there are none yet); the
    scores of the other set stay in their file. Returns True when a run was started for it."""
    before = rulesets.chosen(settings, doc)
    doc['rules'] = name
    if name != before and doc.get('run'):
        doc['rules_changed'] = True
    file = rulesets.technique_file(doc['datasource'], name)
    if doc.get('techniques') == file and Store(settings, 'techniques').exists(file):
        save(settings, aid, doc, f'Rule set: {name}')
        return False
    start_logs_run(settings, aid, doc, doc['datasource'], background)
    return True


def _ways(settings: Settings, doc: dict) -> tuple[dict, wy.Env]:
    """The choices per way of the assessment's rule set, and the machines its rules reach."""
    name = rulesets.chosen(settings, doc) or rulesets.FIRST
    return rulesets.read_ways(settings, name), rulesets.env(settings, name, doc.get('datasource') or '')


def detection_rows(settings: Settings, doc: dict, att: Attack) -> list[dict]:
    """Step 3 rows: detection scores, prefilled from the assessment's rule set where the score is still empty.
    'parts' = the detection entries as the page shows them; 'offer' = other entries that the rules now give (a score per machine group, or
    one for all again), for a button; None = there is nothing to offer."""
    fs = Store(settings, 'techniques')
    ids = threat_techniques(doc, att, Store(settings, 'threats'))
    rows = tf.technique_rows(tf.load(fs.read(doc['techniques'])), att, only=ids)
    rules = rulesets.rules_for(settings, doc)
    ways, env = _ways(settings, doc)
    rows = tactic_order(rows, att)
    for r in rows:
        r['ways'] = wy.result(settings.core, ways, r['id'], env)
        r['no_ways'] = not r['ways'] and wy.none_listed(settings.core, r['id'])
        r['parts'], r['offer'], left = _score_parts(r, rules, env.here(r['id']))
        r['other_rules'] = left
    return rows


def _score_parts(row: dict, rules: list[dict], here: list[str]) -> tuple[list[dict], list[dict] | None, list[str]]:
    """(parts, offer, rules that no part counts) of a step 3 row. A score that somebody set stays; only an empty one is filled in."""
    tid, saved = row['id'], row['detection']
    say = lambda to: myrules.prefill(rules, [tid], {tid: to}, {tid: here}).get(tid) or {
        'score': -1,
        'rules': [],
        'other': [],
    }
    empty = all(d['score'] == -1 and not d['location'] for d in saved)
    parts = []
    for d in saved:
        p = say(d['applicable_to'])
        fill = empty and bool(p['rules'])
        parts.append(
            {
                'to': d['applicable_to'],
                'group': '',
                'note': d['note'],
                'comment': d['comment'],
                'prefilled': fill,
                'score': p['score'] if fill else d['score'],
                'location': p['rules'] if fill else d['location'],
                'rules': p if p['rules'] else None,
                'differs': bool(p['rules']) and not empty and (p['score'] != d['score'] or p['rules'] != d['location']),
            }
        )
    names = lambda xs: {frozenset(str(a).casefold() for a in x['to']) for x in xs}
    new = [
        {**parts[0], 'to': [g['group']], 'group': g['group'], 'score': g['score'], 'location': g['rules']}
        | {'rules': g, 'prefilled': True, 'differs': False}
        for g in myrules.by_group(rules, tid, here)
    ]
    if new and names(new) != names(parts):
        return (new, None, []) if empty else (parts, new, [])
    if new or len(parts) == 1:
        return parts, None, [] if new else say(parts[0]['to'])['other']
    # scores per machine group from before, and now a group without a rule: DeTT&CT would leave a -1 of it out of the average
    p, missed = say(['all']), [x for x in parts if not x['rules']]
    if missed and any(x['location'] for x in missed):
        one = {**parts[0], 'to': ['all'], 'group': 'all', 'score': p['score'], 'location': p['rules'], 'rules': p}
        return parts, [one | {'prefilled': True, 'differs': False}], []
    return parts, None, []


def start_assessment(settings: Settings, aid: str, doc: Assessment, background: bool = True) -> runs.Run:
    """Step 4: start the assessment run (threat x visibility x detection). ChangedError when another window changed what the
    assessment is made from."""
    st, fs, ts = Store(settings), Store(settings, 'techniques'), Store(settings, 'threats')
    th = doc['threat']
    ds_name, tech_name = doc['datasource'], doc['techniques']
    with data_lock(settings):  # every input as it is at one moment
        check_inputs(settings, aid, doc)
        scen = None
        if th['kind'] == 'attack':
            threat = {'kind': 'attack', 'groups': th.get('groups', []), 'campaigns': th.get('campaigns', [])}
        else:
            n = th['scenario']
            scen_rev, scen_text = ts.current(n)
            scen = (n, scen_text, scen_rev)
            threat = {'kind': 'scenario', 'name': n}
        rule_set, rs = rulesets.chosen(settings, doc), Store(settings, 'rules')
        ways = ways_fingerprint(settings, doc)
        ds_rev, ds_text = st.current(ds_name)
        tech_rev, tech_text = fs.current(tech_name)
        rules = None
        if rule_set and rs.exists(rule_set):
            rules_rev, rules_text = rs.current(rule_set)
            rules = (rule_set, rules_text, rules_rev)
        doc.pop('rules_changed', None)
        run = _saved_with_run(
            settings,
            aid,
            doc,
            'run',
            'Results: run {}',
            (
                'assessment',
                f'{doc.get("title") or aid} {tech_name}',
                {
                    'threat': threat,
                    'datasource_file': ds_name,
                    'technique_file': tech_name,
                    'rule_set': rule_set or '',
                    'assessment': aid,
                    **({'ways_version': ways} if ways else {}),
                },
            ),
        )
    work = assessment.run_work(settings, threat, ds_name, ds_text, ds_rev, tech_name, tech_text, tech_rev, scen, rules)
    return runs.start(run, work, background=background)


def save_detection(
    settings: Settings, aid: str, doc: Assessment, base: str, edits: dict[str, dict], background: bool = True
) -> score_saves.Saved:
    """Step 3: save the detection scores typed on a page that showed version `base`, and start the assessment run. Nothing is
    saved and no run is made when Saved has errors or a clash."""
    name = doc['techniques']

    def then() -> None:
        doc['detection_saved'] = True
        doc.pop('rules_deleted', None)
        doc['rules'] = rulesets.chosen(settings, doc) or rulesets.default(settings)
        start_assessment(settings, aid, doc, background)

    return score_saves.save_edits(
        settings,
        name,
        base,
        edits,
        attack(settings.core),
        note_updates=True,
        about=[f'Threat assessment {aid}'],
        empty=assessment.NOTHING_TO_ASSESS,
        first=lambda: check_inputs(settings, aid, doc),
        then=then,
    )


def ways_not_reviewed(settings: Settings, rule_set: str, res: dict) -> list[dict]:
    """The techniques of a result whose ways nobody has reviewed in this rule set, as it is now: the point is done as soon as the
    user reviewed them. Techniques that MITRE lists no way for are not among them."""
    ways, core = rulesets.read_ways(settings, rule_set), settings.core
    return [
        t
        for t in res['techniques']
        if wy.catalogue(core) and not wy.none_listed(core, t['id']) and not wy.reviewed(wy.rows(core, ways, t['id']))
    ]


def ways_fingerprint(settings: Settings, doc: dict) -> str:
    """Of the ways the assessment's rule set covers, for the techniques of its threat ('' = none reviewed)."""
    ways, env = _ways(settings, doc)
    if not ways:
        return ''
    ids = threat_techniques(doc, attack(settings.core), Store(settings, 'threats'))
    made = wy.fingerprint(settings.core, ways, ids, env)
    name = rulesets.chosen(settings, doc) or rulesets.FIRST
    waiting = rulesets.open_rules(settings, name)  # the report names them
    todo = [f'{t} {r}' for t in sorted(set(ids)) if t in ways for r in sorted(waiting.get(t, ()))]
    return made + (f'+{hashlib.sha256(chr(10).join(todo).encode()).hexdigest()[:8]}' if made and todo else '')


def stale(settings: Settings, doc: dict, meta: dict) -> bool:
    """True when the log sources, rule set, ways or detection scores changed after the last results were made."""
    if doc.get('rules_changed') or ways_fingerprint(settings, doc) != (meta.get('params') or {}).get(
        'ways_version', ''
    ):
        return True
    vers = {i['source']: i.get('version') for i in meta.get('inputs', [])}
    st, fs = Store(settings), Store(settings, 'techniques')
    ds, tn = doc.get('datasource'), doc.get('techniques')
    return (ds and st.exists(ds) and vers.get(f'datasources/{ds}.yaml') not in (None, st.head(ds))) or (
        tn and fs.exists(tn) and vers.get(f'techniques/{tn}.yaml') not in (None, fs.head(tn))
    )
