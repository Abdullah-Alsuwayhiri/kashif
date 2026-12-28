"""Technique-administration files (DeTT&CT format 1.2): visibility + detection per technique.

Rules taken from DeTT&CT 2.2.0:
  - each technique needs 'detection' and 'visibility' lists (health.py _check_health_techniques)
  - score_logbook entries need date, score, comment; visibility 0..4, detection -1..5 (health.py)
  - the current score is the one of the newest DAY, the first in the file when a day has several (coverage.latest);
    new scores are inserted at position 0 (data_source_mapping.update... uses insert(0, ...))
  - `ds -y` writes visibility entries with auto_generated: true and a naive timestamp; detection objects
    start as applicable_to [all], location [''], score -1 with empty date
Kashif never deletes logbook entries: an override or a new detection score is a new entry on top. Files that leave
Kashif hold one entry per day (roundtrip.py).
"""

import copy
import datetime as dt
import io
import os
from collections.abc import Callable, Iterable, Mapping
from typing import TYPE_CHECKING, Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import YAMLError

from ..engine import dettect
from . import yamltext
from .coverage import latest, no_techniques
from .numbers import dettect_score

if TYPE_CHECKING:
    from ..config import Settings
    from ..engine.attack import Attack
    from ..engine.dettect import HealthResult
    from ..engine.runs import Run
from ..storage.store import Store


def load(text: str) -> Any:
    """Parse YAML text (safe loader)."""
    return yamltext.load(text)


def _rt() -> YAML:
    y = YAML()
    y.width = 4096
    y.preserve_quotes = True
    y.representer.ignore_aliases = lambda *a: True
    return y


EMPTY = 'The file has no attack techniques in it, so there is nothing to work with.'
KINDS_OF_SCORE = ('detection', 'visibility')


def now_naive_utc() -> dt.datetime:
    """Same kind of timestamp DeTT&CT's `ds -y` writes (naive, server clock = UTC), to second precision."""
    return dt.datetime.now(dt.UTC).replace(tzinfo=None, microsecond=0)


def validate(text: str, att: 'Attack') -> tuple[dict | None, list[str], list[str]]:
    """Check technique-file text; returns (document, errors, warnings)."""
    if not text or not text.strip():
        return None, ['The file is empty.'], []
    try:
        doc = load(text)
    except YAMLError as e:
        return None, [yamltext.said(e)], []
    if not isinstance(doc, dict) or doc.get('file_type') != 'technique-administration':
        ft = doc.get('file_type') if isinstance(doc, dict) else None
        return (
            None,
            [f"This is not a technique file (file_type is '{ft}'). Use a DeTT&CT technique-administration file."],
            [],
        )
    errors, warnings = [], []
    if doc.get('version') != 1.2:
        errors.append(f"Technique file version is {doc.get('version')!r}; DeTT&CT 2.2.0 uses 1.2.")
    if doc.get('domain', 'enterprise-attack') != 'enterprise-attack':
        errors.append("Only domain 'enterprise-attack' is supported.")
    techs = doc.get('techniques')
    if not isinstance(techs, list):
        errors.append('The file has no techniques list.')
        return doc, errors, warnings
    for t in techs:
        tid = str((t or {}).get('technique_id'))
        if tid not in att.techniques:
            warnings.append(f'{tid} is not an active technique in ATT&CK 18.1; DeTT&CT will not show it.')
    return doc, errors, warnings


# ------------------------------------------------------------------ reading scores
def auto_score(obj: dict) -> int | None:
    """Latest auto-generated visibility score (DeTT&CT ds -y), or None."""
    autos = [o for o in obj.get('score_logbook') or [] if o.get('auto_generated') is True]
    o = latest(autos)
    return o.get('score') if o else None


def current(obj: dict) -> dict:
    """The current (newest) score entry of a visibility or detection object, or {}."""
    o = latest(obj.get('score_logbook'))
    return o or {}


def is_manual(obj: dict) -> bool:
    """True when the current visibility score was set by a person. The empty entry of a technique that no log
    source can see (score 0, no date, no comment; the format needs one) is nobody's judgement."""
    c = current(obj)
    if not c or c.get('auto_generated') is True:
        return False
    return bool(c.get('score') or c.get('date') or c.get('comment'))


def saved_scores(text: str) -> int:
    """Number of techniques with a saved detection score or a visibility score set by hand."""

    def set_by_user(t: dict) -> bool:
        det = any(
            current(d).get('score', -1) != -1 or d.get('location') not in (None, [], ['']) for d in t['detection']
        )
        return det or any(is_manual(v) for v in t['visibility'])

    lists = lambda t: {k: t[k] if isinstance(t.get(k), list) else [t[k]] if t.get(k) else [] for k in KINDS_OF_SCORE}
    return sum(1 for t in load(text).get('techniques') or [] if set_by_user(lists(t)))


def technique_rows(doc: dict, att: 'Attack', only: Iterable[str] | None = None) -> list[dict]:
    """Rows for the editor/report. only = list of technique IDs (keeps that order, adds missing ones)."""
    by_id = {t['technique_id']: t for t in doc.get('techniques') or []}
    ids = list(only) if only is not None else sorted(by_id)
    rows = []
    for tid in ids:
        t = by_id.get(tid)
        info = att.techniques.get(tid, {})
        row = {
            'id': tid,
            'name': (t or {}).get('technique_name') or att.name(tid),
            'tactics': [att.tactic_name(x) for x in info.get('tactics', [])],
            'in_file': t is not None,
            'visibility': [],
            'detection': [],
        }
        for o in (t or {}).get('visibility') or []:
            c = current(o)
            row['visibility'].append(
                {
                    'applicable_to': list(o.get('applicable_to') or []),
                    'auto': auto_score(o),
                    'score': c.get('score', 0),
                    'manual': is_manual(o),
                    'reason': c.get('comment') or '' if c.get('auto_generated') is not True else '',
                    'date': c.get('date'),
                    'comment': o.get('comment') or '',
                }
            )
        for o in (t or {}).get('detection') or []:
            c = current(o)
            row['detection'].append(
                {
                    'applicable_to': list(o.get('applicable_to') or []),
                    'score': c.get('score', -1),
                    'note': c.get('comment') or '',
                    'date': c.get('date'),
                    'location': [str(x) for x in (o.get('location') or []) if str(x).strip()],
                    'comment': (o.get('comment') or '').strip(),
                }
            )
        if not row['visibility']:
            row['visibility'].append(
                {
                    'applicable_to': ['all'],
                    'auto': None,
                    'score': 0,
                    'manual': False,
                    'reason': '',
                    'date': None,
                    'comment': '',
                    'missing': True,
                }
            )
        if not row['detection']:
            row['detection'].append(
                {
                    'applicable_to': ['all'],
                    'score': -1,
                    'note': '',
                    'date': None,
                    'location': [],
                    'comment': '',
                    'missing': True,
                }
            )
        autos = [v['auto'] for v in row['visibility'] if v['auto'] is not None]
        row['vis'] = dettect_score(v['score'] for v in row['visibility'])
        row['auto'] = dettect_score(autos) if autos else None
        row['det'] = dettect_score((d['score'] for d in row['detection']), -1)
        rows.append(row)
    return rows


# ------------------------------------------------------------------ editing
def edits_from_form(form: Mapping[str, Any]) -> tuple[dict[str, dict], list[str]]:
    """{technique id: {'v': {j: (score, reason)}, 'd': {j: (score, note, locations, comment)}}} + errors.
    A page that changes for which machine groups a technique has scores also gives 'groups': {j: name of the group, or "all"}."""
    import re

    edits, errors = {}, []
    for key in form:
        m = re.match(r'^t-(\d+)-id$', key)
        if not m:
            continue
        i = m.group(1)
        tid = form.get(key)
        e = edits.setdefault(tid, {'v': {}, 'd': {}})
        for k2 in form:
            mv = re.match(rf'^t-{i}-v-(\d+)-score$', k2)
            if mv:
                j = int(mv.group(1))
                raw = (form.get(k2) or '').strip()
                if raw not in ('0', '1', '2', '3', '4'):
                    errors.append(f'{tid}: visibility must be 0-4 (got {raw!r}).')
                    continue
                e['v'][j] = (int(raw), (form.get(f't-{i}-v-{j}-reason') or '').strip())
            md = re.match(rf'^t-{i}-d-(\d+)-score$', k2)
            if md:
                j = int(md.group(1))
                raw = (form.get(k2) or '').strip()
                if raw not in ('-1', '0', '1', '2', '3', '4', '5'):
                    errors.append(f'{tid}: detection must be -1 to 5 (got {raw!r}).')
                    continue
                locs = [
                    x.strip()
                    for x in (form.get(f't-{i}-d-{j}-location') or '').replace('\r\n', '\n').split('\n')
                    if x.strip()
                ]
                e['d'][j] = (
                    int(raw),
                    (form.get(f't-{i}-d-{j}-note') or '').strip(),
                    locs,
                    (form.get(f't-{i}-d-{j}-comment') or '').replace('\r\n', '\n').strip(),
                )
                if group := ' '.join(str(form.get(f't-{i}-d-{j}-group') or '').split())[:200]:
                    e.setdefault('groups', {})[j] = group
    return edits, errors


def apply(
    text: str, edits: dict[str, dict], att: 'Attack', when: dt.datetime | None = None, note_updates: bool = False
) -> tuple[str, list[str], list[str]]:
    """Apply edits; returns (new_text, changes, errors). Only changed values are written.
    note_updates (guided wizard, one "Note" field shown with its current value): a changed note with an unchanged
    score is a new logbook entry with the same score, so the old note stays in the history."""
    when = when or now_naive_utc()
    y = _rt()
    doc = y.load(text)
    techs = doc.get('techniques')
    if techs is None:
        techs = doc['techniques'] = CommentedSeq()
    by_id = {str(t['technique_id']): t for t in techs}
    changes, errors = [], []
    for tid, e in edits.items():
        t = by_id.get(tid)
        if t is None:
            # only add a technique when something real is set for it
            wants = any(s > 0 for s, _ in e['v'].values()) or any(
                s != -1 or locs or com for s, _, locs, com in e['d'].values()
            )
            if not wants:
                continue
            if tid not in att.techniques:
                errors.append(f'{tid} is not an active technique in ATT&CK 18.1.')
                continue
            t = CommentedMap()
            t['technique_id'] = tid
            t['technique_name'] = att.techniques[tid]['name']
            t['detection'] = CommentedSeq(
                [
                    CommentedMap(
                        [
                            ('applicable_to', ['all']),
                            ('location', ['']),
                            ('comment', ''),
                            ('score_logbook', [CommentedMap([('date', None), ('score', -1), ('comment', '')])]),
                        ]
                    )
                ]
            )
            t['visibility'] = CommentedSeq(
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
            techs.append(t)
            by_id[tid] = t
            changes.append(f'{tid}: added to the file')
        for j, (score, reason) in e['v'].items():
            objs = t.get('visibility') or []
            if j >= len(objs):
                continue
            o = objs[j]
            cur = current(o).get('score', 0)
            if score != cur:
                if not reason:
                    errors.append(
                        f'{tid}: give a reason for changing visibility from {cur} to {score} '
                        f'(automatic score {auto_score(o) if auto_score(o) is not None else "none"}).'
                    )
                    continue
                o.setdefault('score_logbook', CommentedSeq()).insert(
                    0, CommentedMap([('date', when), ('score', score), ('comment', reason), ('auto_generated', False)])
                )
                changes.append(f'{tid}: visibility {cur} -> {score} (manual: {reason})')
        if (groups := e.get('groups')) and set(groups) == set(e['d']) == set(range(len(groups))):
            names = [groups[j] for j in sorted(groups)]
            if _regroup(t, names):
                changes.append(
                    f'{tid}: detection score {"for all machines" if len(names) == 1 else "per machine group"} ({", ".join(names)})'
                )
        for j, (score, note, locs, comment) in e['d'].items():
            objs = t.get('detection') or []
            if j >= len(objs):
                continue
            o = objs[j]
            cur = current(o).get('score', -1)
            if score != cur:
                o.setdefault('score_logbook', CommentedSeq()).insert(
                    0, CommentedMap([('date', when), ('score', score), ('comment', note)])
                )
                changes.append(f'{tid}: detection {cur} -> {score}' + (f' ({note})' if note else ''))
            elif note_updates and note and note != (current(o).get('comment') or ''):
                o.setdefault('score_logbook', CommentedSeq()).insert(
                    0, CommentedMap([('date', when), ('score', score), ('comment', note)])
                )
                changes.append(f'{tid}: detection note changed ({note})')
            old_locs = [str(x) for x in (o.get('location') or []) if str(x).strip()]
            if locs != old_locs:
                o['location'] = list(locs) or ['']
                changes.append(f'{tid}: detection basis (location) changed')
            if comment != (o.get('comment') or '').strip():
                o['comment'] = comment
                changes.append(f'{tid}: detection comment changed')
    buf = io.StringIO()
    y.dump(doc, buf)
    return buf.getvalue(), changes, errors


def _regroup(t: CommentedMap, names: list[str]) -> bool:
    """Give a technique one detection entry per name (a machine group, or "all"). Every new entry starts with the score history that held
    for its machines, so no score is lost. False = the entries are for these groups already."""
    old = [o for o in t.get('detection') or [] if isinstance(o, dict)]
    on = [{str(a).casefold() for a in o.get('applicable_to') or ['all']} for o in old]
    if on == [{n.casefold()} for n in names]:
        return False
    out = CommentedSeq()
    for n in names:
        mine = [o for o, a in zip(old, on, strict=True) if n.casefold() in a] or [
            o for o, a in zip(old, on, strict=True) if 'all' in a or n.casefold() == 'all'
        ]
        logs = []
        for o in mine:
            for x in o.get('score_logbook') or []:
                x = copy.deepcopy(x)
                if len(mine) > 1 and x.get('date'):  # scores of several groups go into one history: say whose each was
                    x['comment'] = (
                        f'{x.get("comment") or ""} [{", ".join(map(str, o.get("applicable_to") or []))}]'.strip()
                    )
                logs.append(x)
        if len(mine) > 1:
            dated = sorted((x for x in logs if x.get('date')), key=lambda x: str(x['date']), reverse=True)
            logs = dated or logs[:1]
        entry = CommentedMap([('applicable_to', [n]), ('location', ['']), ('comment', '')])
        entry['comment'] = next((o['comment'] for o in mine if o.get('comment')), '')
        entry['score_logbook'] = CommentedSeq(logs or [CommentedMap([('date', None), ('score', -1), ('comment', '')])])
        out.append(entry)
    t['detection'] = out
    return True


def health(settings: 'Settings', text: str) -> 'HealthResult':
    """DeTT&CT health check (`d --health`) of technique file content."""
    if no_techniques(text):
        return dettect.HealthResult(ok=False, messages=[EMPTY], raw='')
    return dettect.health_of_text(settings, text, 'techniques')


def generate_work(
    settings: 'Settings', ds_name: str, ds_text: str, ds_rev: str, target: str, tech_store: 'Store'
) -> Callable[['Run'], dict]:
    """Run work that makes a technique file with automatic visibility from a log-source file
    (`ds -fd <file> --health`, then `ds -fd <file> -y`) and saves it as `target`."""
    stix = os.path.join(settings.core, 'attack', 'stix-18.1')

    def work(run: 'Run') -> dict:
        fd = run.add_input(f'{ds_name}.yaml', ds_text, f'datasources/{ds_name}.yaml', ds_rev)
        rc, out = run.dettect('Health check of the data-source file', ['ds', '-fd', fd, '--health'])
        if dettect.failed(rc, out):
            raise RuntimeError('File check failed: ' + out[-1500:])
        rc, out = run.dettect('Technique file with auto visibility', ['ds', '-fd', fd, '-y', '--local-stix-path', stix])
        made = [f for f in os.listdir(os.path.join(run.dir, 'output')) if f.endswith('.yaml')]
        if rc != 0 or len(made) != 1:
            raise RuntimeError('The analysis did not write the detection-score file: ' + out[-1500:])
        with open(os.path.join(run.dir, 'output', made[0])) as f:
            ttext = f.read()
        new_rev = tech_store.create(target, ttext, f'Generated from {ds_name} ({ds_rev}) by run {run.id}')
        run.kashif_step('Save technique file', f'output/{made[0]} -> techniques/{target}.yaml (version {new_rev})')
        return {'technique_file': target, 'techniques': len(load(ttext).get('techniques') or [])}

    return work
