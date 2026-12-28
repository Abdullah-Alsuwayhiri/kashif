"""Step 1 of an assessment, option "Read a threat report": find the technique IDs, let the user check
them beside the text of the report, then save an ordinary DeTT&CT group file. One file or pasted text is one group;
several files end in one group per report, so techniques named by more reports rank higher."""

import json
import os
from collections.abc import Callable
from typing import Any

from fastapi import Request
from fastapi.responses import RedirectResponse, Response

from ..engine.attack import attack
from ..services import cti
from ..services import threats as thr
from ..services import wizard as wz
from .common import S, slug_name, tstore
from .forms import MAX_REPORT, read, size

Page = Callable[..., Response]

MAX_FILES = 12
NO_IDS = (
    'No ATT&CK technique IDs (like T1566.001) were found. Many reports describe the attack without IDs: '
    'use "Build from techniques" and tick what the report describes.'
)


def handle(request: Request, form: Any, page: Page) -> Response:
    """page = the step-1 renderer (assess._threat_option)."""
    if form.get('stage') == 'save':
        return _save_many(request, form, page)
    if form.get('stage') == 'checked':
        return _save_one(request, form, page)
    att = attack(S().core)
    known = cti.known_ids(att)
    ups = [u for u in form.getlist('file') if hasattr(u, 'read') and getattr(u, 'filename', '')]
    pasted = (form.get('text') or '').strip()
    if len(ups) > MAX_FILES:
        return page(request, 'report', 422, errors=[f'Choose at most {MAX_FILES} files at a time.'], pasted=pasted)
    sources: list[tuple[str, bytes]] = []
    for u in ups:
        raw = read(u, MAX_REPORT)
        if raw is None:
            why = f'{u.filename} is larger than {size(MAX_REPORT)}, the limit for one report. Paste the part with the techniques.'
            return page(request, 'report', 422, errors=[why], pasted=pasted)
        sources.append((u.filename, raw))
    if pasted:
        sources.append(('pasted text', pasted.encode()))
    if not sources:
        return page(request, 'report', 422, errors=['Choose a file or paste the text of the report.'])
    reports, errors = [], []
    for fname, raw in sources:
        try:
            res = cti.extract(raw, known)
        except cti.Unreadable as e:
            errors.append(f'{fname}: {e}')
            continue
        rev = cti.review(res['found'], att)
        reports.append(
            {
                'source': fname,
                'name': (os.path.splitext(fname)[0] if fname != 'pasted text' else '')[:80],
                'kind': res['kind'],
                'notes': res['notes'],
                'groups': cti.groups_named(res['text'], att),
                'check': res['check'],
                'not_used': cti.rows(rev, att)['not_used'],
                **rev,
            }
        )
    if errors and not reports:
        return page(request, 'report', 422, errors=errors, pasted=pasted)
    usable = [r for r in reports if r['use'] or r['replaced']]
    if not usable:
        mobile = sum(1 for r in reports for t in r['outside'] if att.outside(t[0]))
        msg = (
            'The techniques in this report are ATT&CK for Mobile or ICS techniques. A threat assessment covers '
            'Enterprise techniques, so there is nothing to assess here.'
            if mobile
            else NO_IDS
        )
        named = {g['id']: g for r in reports for g in r['groups']}
        return page(request, 'report', 422, errors=[*errors, msg], pasted=pasted, named=list(named.values()))
    if len(usable) == 1 and len(reports) == 1:
        r = usable[0]
        shown = {k: r[k] for k in ('source', 'kind', 'notes', 'groups')} | cti.rows(r, att, r['check'])
        return _check(
            request, page, shown, cti.selected(shown), (form.get('name') or r['name']).strip()[:80], warnings=errors
        )
    merged = cti.merge(
        [
            {
                'name': r['name'],
                'ids': {t: w for t, _, w in r['use']} | {n: w for _, n, _, w in r['replaced']},
                'check': r['check'] | {n: r['check'][o] for o, n, _, _ in r['replaced'] if o in r['check']},
            }
            for r in usable
        ]
    )
    for m in merged:
        m['name'] = att.techniques[m['id']]['name']
    return page(
        request,
        'report',
        many={'reports': usable, 'rows': merged, 'skipped': [r for r in reports if r not in usable]},
        group_name=(form.get('name') or '').strip()[:80],
        warnings=errors,
    )


def _check(
    request: Request, page: Page, shown: dict, ticked: list[str], name: str, status_code: int = 200, **kw: object
) -> Response:
    """The page "Check the techniques found in your report"."""
    return page(
        request, 'report', status_code, review=shown, carry=json.dumps(shown), selected=ticked, group_name=name, **kw
    )


def _save_one(request: Request, form: Any, page: Page) -> Response:
    """Save the checked techniques of one report as a threat with one group. The review travels in the form (`review`), because
    nothing is saved before; it is only shown again when something is missing."""
    att = attack(S().core)
    ticked = [t for t in dict.fromkeys(form.getlist('technique')) if t in att.techniques]
    title = (form.get('name') or '').strip()[:80]
    errors = [] if ticked else ['Tick at least one technique.']
    if not title:
        errors.append('Give the threat a short name (it is shown in the results and the report).')
    if '}' in title:
        errors.append(thr.brace('The name'))
    if errors:
        shown = _shown(form.get('review') or '')
        if not shown:
            return page(request, 'report', 422, errors=[*errors, 'Upload the report again to continue.'])
        return _check(request, page, shown, ticked, title, 422, errors=errors)
    ts = tstore()
    scen = wz.create_unique(
        ts,
        slug_name(title) or 'threat',
        thr.build(title, '', ticked),
        f'Threat assessment: {len(ticked)} techniques read from a report',
    )
    aid = wz.create(S(), title, {'kind': 'scenario', 'scenario': scen})
    return RedirectResponse(f'/assess/{aid}/logs', status_code=303)


def _shown(text: str) -> dict | None:
    """The review that came back with the form, if it still has the form _check() gave it (it is only shown, never saved)."""
    try:
        d = json.loads(text)
        s = lambda row, *keys: {k: str(row[k]) for k in keys}
        return {
            **s(d, 'source', 'kind'),
            'notes': [str(n) for n in d['notes']],
            'groups': [s(g, 'id', 'name', 'times') for g in d['groups']],
            'use': [s(r, 'id', 'name', 'where', 'check') | {'old': [str(o) for o in r['old']]} for r in d['use']],
            'not_used': [s(r, 'id', 'why', 'where') for r in d['not_used']],
        }
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def _save_many(request: Request, form: Any, page: Page) -> Response:
    """Save the checked techniques of several reports as one threat: one group per report."""
    att = attack(S().core)
    ticked = {t for t in form.getlist('technique') if t in att.techniques}
    title = (form.get('name') or '').strip()
    groups = []
    for i in range(MAX_FILES + 1):
        rname = (form.get(f'r-{i}-name') or '').strip()
        ids = [t for t in (form.get(f'r-{i}-ids') or '').split() if t in ticked]
        if rname and ids:
            groups.append((rname[:80], ids))
    errors = []
    if not groups:
        errors.append('Tick at least one technique.')
    if not title:
        errors.append('Give the threat a short name (it is shown in the results and the report).')
    if len({g[0].lower() for g in groups}) != len(groups):
        errors.append('Two reports have the same name; rename one of the files and upload again.')
    if not errors:
        text = thr.build_groups(groups)
        _, errors, _ = thr.validate(text, att)
    if errors:
        return page(request, 'report', 422, errors=[*errors, 'Upload the reports again to continue.'])
    ts = tstore()
    n = len({t for _, ids in groups for t in ids})
    scen = wz.create_unique(
        ts, slug_name(title) or 'threat', text, f'Threat assessment: {n} techniques read from {len(groups)} reports'
    )
    aid = wz.create(S(), title, {'kind': 'scenario', 'scenario': scen})
    return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
