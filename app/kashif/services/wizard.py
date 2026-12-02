"""The guided threat assessment ("Am I ready for a specific threat?").

One small versioned file per assessment in <data>/assessments/<id>.yaml keeps the user's choices:
  threat      {'kind': 'scenario', 'scenario': name}                      a saved threat scenario, or
              {'kind': 'attack', 'groups': [...], 'campaigns': [...], 'scenario': name}
              ATT&CK picks run with the official IDs (`g -g G0082 -c C0022`, as before) and are also saved as a
              scenario for reuse;
  datasource  the log-source (data-source) file;
  techniques  the technique file = same name as the data-source file. Kashif makes it with `ds -y` when it does
              not exist or the data-source file changed since it was made (DeTT&CT's own command; detection scores
              of the old file are kept, see carry_detection);
  run         the last assessment run (the DeTT&CT command chain of assessment.run_work).
Nothing here computes scores: visibility comes from DeTT&CT, detection from the user (prefilled from My rules).
"""

import datetime as dt
import io
import os
import re
from collections.abc import Callable
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq

from ..config import Settings
from ..engine import runs
from ..engine.attack import Attack
from ..storage.store import DISPLAY_TZ, Store
from . import assessment, myrules, samples
from . import coverage as cov
from . import techfiles as tf
from . import threats as thr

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
    return load(st.read(aid))


def save(settings: Settings, aid: str, doc: dict, message: str) -> None:
    """Save the assessment document as a new version."""
    astore(settings).save_version(aid, dump(doc), message)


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
    Scenario: from the group file (enabled groups). ATT&CK picks: the 'uses' relationships in ATT&CK 16.1 –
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
    return th.get('scenario') or '?'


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
                'campaign': f'MITRE ATT&CK 16.1 {i}',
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


def needs_generation(tstore: Store, ds_name: str, ds_head: str | None) -> str:
    """'new', 'changed' or '' (technique file up to date with this data-source version)."""
    if not tstore.exists(ds_name):
        return 'new'
    g = generated_from(tstore, ds_name)
    if g and g[0] == ds_name and g[1] == ds_head:
        return ''
    return 'changed'


def carry_detection(new_text: str, old_text: str, att: Attack) -> tuple[str, list[str], list[tuple]]:
    """Keep the user's detection scores when the technique file is made again from changed log sources.
    Detection objects are copied as they are (DeTT&CT format, logbook included). Visibility always comes from
    the new `ds -y` output; manual visibility overrides of the old file are returned so the user sees them.
    Returns (text, kept detection IDs, dropped overrides [(id, score, reason)])."""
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
    kept, dropped = [], []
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
            if v.get('score_logbook') and c.get('auto_generated') is not True:
                dropped.append((tid, c.get('score'), c.get('comment') or ''))
    buf = io.StringIO()
    y.dump(new, buf)
    return buf.getvalue(), kept, dropped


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
    stix = os.path.join(settings.core, 'attack', 'stix-16.1')

    def work(run: runs.Run) -> dict:
        from ..engine.attack import attack

        plan = ['Health check of the data-source file']
        if generate:
            plan.append('Technique file with auto visibility')
        if with_layer:
            plan.append('Data-source layer (which log sources feed which technique)')
        run.update(plan=plan)
        fd = run.add_input(f'{ds_name}.yaml', ds_text, f'datasources/{ds_name}.yaml', ds_rev)
        rc, out = run.dettect('Health check of the data-source file', ['ds', '-fd', fd, '--health'])
        if rc != 0 or '[!]' in out:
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
        fs = Store(settings, 'techniques')
        msg = f'Generated from {ds_name} ({ds_rev}) by run {run.id}'
        summary['techniques'] = len(tf.load(ttext).get('techniques') or [])
        if fs.exists(target):
            old = fs.read(target)
            text, kept, dropped = carry_detection(ttext, old, attack(settings.core))
            run.add_input(f'technique-{target}-before.yaml', old, f'techniques/{target}.yaml', fs.head(target))
            new_rev = fs.save_version(
                target,
                text,
                msg
                + f'\n\nDetection scores kept: {", ".join(kept) or "none"}.'
                + (
                    '\nManual visibility overrides reset (log sources changed): '
                    + '; '.join(f'{t} {s} ({r})' for t, s, r in dropped)
                    if dropped
                    else ''
                ),
            )
            run.kashif_step(
                'Update technique file',
                f'output/{made[0]} -> techniques/{target}.yaml '
                f'(version {new_rev or "same"}); detection scores of the previous version kept for '
                f'{len(kept)} techniques; {len(dropped)} manual visibility overrides reset',
            )
            summary.update(kept=kept, dropped=[list(d) for d in dropped])
        else:
            new_rev = fs.create(target, ttext, msg)
            run.kashif_step('Save technique file', f'output/{made[0]} -> techniques/{target}.yaml (version {new_rev})')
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
    return ('failed' if m['status'] == 'failed' else 'done'), m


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


def visibility_rows(settings: Settings, doc: dict, att: Attack) -> tuple[list[dict], list[str]]:
    """Step 2 rows: the threat's techniques with visibility scores and the log sources that see them."""
    fs = Store(settings, 'techniques')
    tname = doc.get('techniques')
    ids = threat_techniques(doc, att, Store(settings, 'threats'))
    if not tname or not fs.exists(tname):
        return [], ids
    rows = tf.technique_rows(tf.load(fs.read(tname)), att, only=ids)
    # which log sources feed each technique: DeTT&CT's data-source layer made in this step (the same layer and the
    # same lookup the Results page uses, coverage.layer_sources)
    sources = {}
    p = os.path.join(runs.runs_root(settings), doc.get('techgen_run') or '-', 'output', 'datasources-layer.json')
    if doc.get('techgen_run') and os.path.exists(p):
        sources = cov.layer_sources(p)
    for r in rows:
        need, have = sources.get(r['id'], (set(), set()))
        r['seen_by'] = sorted(x.replace(cov.DETTECT_SUFFIX, '') for x in have & need)
        r['missing'] = sorted(x.replace(cov.DETTECT_SUFFIX, '') for x in need - have)
        r['has_sources'] = r['id'] in sources
    return tactic_order(rows, att), ids


def start_logs_run(settings: Settings, aid: str, doc: dict, file: str, background: bool = True) -> runs.Run:
    """Step 2: pick a log-source set; (re)make its technique file and data-source layer in a run."""
    st, fs = Store(settings), Store(settings, 'techniques')
    head = st.head(file)
    need = needs_generation(fs, file, head)
    doc['datasource'] = file
    doc['techniques'] = file
    run = runs.Run.create(
        settings, 'techgen', f'{file} from {file}', {'datasource_file': file, 'technique_file': file, 'assessment': aid}
    )
    doc['techgen_run'] = run.id
    save(
        settings,
        aid,
        doc,
        f'Log sources: {file} (technique file {"made" if need == "new" else ("updated" if need else "up to date")}, run {run.id})',
    )
    runs.start(
        run,
        techgen_work(settings, file, st.read(file), head, file, with_layer=True, generate=bool(need)),
        background=background,
    )
    return run


def uses_sample_rules(settings: Settings, doc: dict) -> bool:
    """The sample assessment, and any assessment on the sample log sources, uses the sample rules; every other
    assessment uses only the user's own rules (sample rules never prefill the user's real environment)."""
    sample_ds = samples.datasource_name(settings)
    return bool(doc.get('sample')) or bool(sample_ds and doc.get('datasource') == sample_ds)


def rules_for(settings: Settings, doc: dict, user_rules: list[dict]) -> list[dict]:
    """The rules that may prefill this assessment's detection scores (see uses_sample_rules)."""
    keys = samples.rule_keys(settings)
    want = uses_sample_rules(settings, doc)
    return [r for r in user_rules if myrules.is_sample(r, keys) == want]


def detection_rows(settings: Settings, doc: dict, att: Attack, user_rules: list[dict]) -> list[dict]:
    """Step 3 rows: detection scores, prefilled from the rules list where the score is still empty."""
    fs = Store(settings, 'techniques')
    ids = threat_techniques(doc, att, Store(settings, 'threats'))
    rows = tf.technique_rows(tf.load(fs.read(doc['techniques'])), att, only=ids)
    rules = rules_for(settings, doc, user_rules)
    pre = myrules.prefill(rules, ids, {r['id']: r['detection'][0]['applicable_to'] for r in rows})
    rows = tactic_order(rows, att)
    for r in rows:
        d = r['detection'][0]
        p = pre.get(r['id'])
        r['other_rules'] = (p or {}).get('other') or []
        p = p if p and p['rules'] else None
        r['rules'] = p
        empty = d['score'] == -1 and not d['location']
        r['prefilled'] = bool(p) and empty
        r['form_score'] = p['score'] if r['prefilled'] else d['score']
        r['form_location'] = p['rules'] if r['prefilled'] else d['location']
        r['differs'] = bool(p) and not empty and (p['score'] != d['score'] or p['rules'] != d['location'])
    return rows


def start_assessment(settings: Settings, aid: str, doc: dict, background: bool = True) -> runs.Run:
    """Step 4: start the assessment run (threat x visibility x detection)."""
    st, fs, ts = Store(settings), Store(settings, 'techniques'), Store(settings, 'threats')
    th = doc['threat']
    ds_name, tech_name = doc['datasource'], doc['techniques']
    scen = None
    if th['kind'] == 'attack':
        threat = {'kind': 'attack', 'groups': th.get('groups', []), 'campaigns': th.get('campaigns', [])}
    else:
        n = th['scenario']
        scen = (n, ts.read(n), ts.head(n))
        threat = {'kind': 'scenario', 'name': n}
    run = runs.Run.create(
        settings,
        'assessment',
        f'{doc.get("title") or aid} {tech_name}',
        {'threat': threat, 'datasource_file': ds_name, 'technique_file': tech_name, 'assessment': aid},
    )
    doc['run'] = run.id
    save(settings, aid, doc, f'Results: run {run.id}')
    runs.start(
        run,
        assessment.run_work(
            settings,
            threat,
            ds_name,
            st.read(ds_name),
            st.head(ds_name),
            tech_name,
            fs.read(tech_name),
            fs.head(tech_name),
            scen,
        ),
        background=background,
    )
    return run


def stale(settings: Settings, doc: dict, meta: dict) -> bool:
    """True when the log sources or detection scores changed after the last results were made."""
    vers = {i['source']: i.get('version') for i in meta.get('inputs', [])}
    st, fs = Store(settings), Store(settings, 'techniques')
    ds, tn = doc.get('datasource'), doc.get('techniques')
    return (ds and st.exists(ds) and vers.get(f'datasources/{ds}.yaml') not in (None, st.head(ds))) or (
        tn and fs.exists(tn) and vers.get(f'techniques/{tn}.yaml') not in (None, fs.head(tn))
    )
