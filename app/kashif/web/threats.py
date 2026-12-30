"""Threat-scenario pages: list, builder, import, view, download."""

import os
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine.attack import attack
from ..services import datasources as dsf
from ..services import threatmap
from ..services import threats as thr
from ..services import wizard as wz
from ..storage.store import TakenError
from .common import S, attack_actors, check_ds_name, render, slug_name, tstore
from .forms import MAX_UPLOAD, PageForm, PageRoute

router = APIRouter(route_class=PageRoute)


@router.get('/threats', response_class=HTMLResponse)
def threats_page(request: Request) -> Response:
    """List of saved threat scenarios."""
    ts = tstore()
    rows = []
    for n in ts.list():
        sm = thr.summary(thr.load(ts.read(n)))
        h = ts.history(n)
        rows.append(
            {
                'name': n,
                'title': thr.title(thr.load(ts.read(n)), n),
                'groups': sm['groups'],
                'n': len(sm['techniques']),
                'sources': [str(c) for c in sm['campaigns']],
                'changed': h[0]['date'] if h else '',
            }
        )
    return render(request, 'threats.html', rows=rows)


def _builder(request: Request, status_code: int = 200, **kw: object) -> Response:
    att = attack(S().core)
    techs = sorted(att.techniques.values(), key=lambda t: t['id'])
    ctx = {
        'name': '',
        'group_name': '',
        'campaign': '',
        'selected': [],
        'base': '',
        'errors': [],
        'warnings': [],
        'editing': False,
    }
    ctx.update(kw)
    return render(
        request,
        'threat_builder.html',
        status_code=status_code,
        techniques=techs,
        tactic_names={t['short']: t['name'] for t in att.tactics},
        actors=attack_actors(),
        **ctx,
    )


@router.get('/threats/new', response_class=HTMLResponse)
def threat_new(
    request: Request,
    groups: str = '',
    source: Annotated[str, Query(alias='from')] = '',
    goal: Annotated[str, Query(alias='for')] = '',
) -> Response:
    """A new threat: techniques (the builder, also with the techniques of `groups` ticked), ATT&CK, a report or a file. for=assessment: the
    same choices as the first step of an assessment."""
    if not groups and source != 'techniques':
        source = source if source in ('attack', 'file') else ''
        return render(
            request,
            'threat_new.html',
            source=source,
            actors=attack_actors() if source == 'attack' else [],
            to_assess=goal == 'assessment' and not source,
        )
    att = attack(S().core)
    seed = [g for g in groups.split(',') if g in att.groups or g in att.campaigns]
    sel = sorted({t for g in seed for t in (att.groups.get(g) or att.campaigns.get(g))['techniques']})
    names = [(att.groups.get(g) or att.campaigns.get(g))['name'] for g in seed]
    return _builder(
        request,
        selected=sel,
        group_name=' + '.join(names),
        campaign=('ATT&CK 18.1: ' + ', '.join(seed)) if seed else '',
    )


@router.post('/threats/save', response_class=HTMLResponse)
def threat_save(request: Request, form: PageForm) -> Response:
    """Save a scenario from the builder (new, or a new version)."""
    att = attack(S().core)
    name = slug_name(form.get('name'))
    group_name = (form.get('group_name') or '').strip()
    campaign = (form.get('campaign') or '').strip()
    selected = thr.typed(form)
    editing_ = form.get('editing') == '1'
    errors = []
    if name and dsf.check_file_name(name):
        errors.append(dsf.check_file_name(name).replace('File name', 'Name'))
    errors += [thr.brace(label) for label, v in (('The name', group_name), ('The source', campaign)) if '}' in v]
    if not group_name:
        errors.append('Name is missing')
    if not selected:
        errors.append('No technique chosen')
    text = thr.build(group_name, campaign, selected)
    errors += thr.unknown(selected, att) or thr.validate(text, att)[1]
    ts = tstore()
    if not errors:
        if editing_:
            with ts.lock():
                if form.get('base') == ts.head(name):
                    rev = ts.save_version(
                        name,
                        text,
                        f'Custom threat: {group_name} ({len(selected)} technique{"" if len(selected) == 1 else "s"})',
                    )
                    return RedirectResponse(f'/threats/{name}?saved={rev or "same"}', status_code=303)
            errors.append('Not saved: the threat was changed in another window. Open it again.')
        elif not name:  # the name of the file is made from the name of the threat
            made = wz.create_unique(
                ts,
                slug_name(group_name) or 'threat',
                text,
                f'Custom threat: {group_name} ({len(selected)} technique{"" if len(selected) == 1 else "s"})',
            )
            return RedirectResponse(f'/threats/{made}?saved=new', status_code=303)
        else:
            try:
                ts.create(
                    name,
                    text,
                    f'Custom threat: {group_name} ({len(selected)} technique{"" if len(selected) == 1 else "s"})',
                )
                return RedirectResponse(f'/threats/{name}?saved=new', status_code=303)
            except TakenError:
                errors.append(f'The name “{name}” is taken')
    return _builder(
        request,
        422,
        name=name,
        group_name=group_name,
        campaign=campaign,
        selected=selected,
        errors=errors,
        editing=editing_,
        base=form.get('base') or '',
    )


@router.post('/threats/import', response_class=HTMLResponse)
def threat_import(request: Request, file: UploadFile, name: str = Form('')) -> Response:
    """Import a DeTT&CT group file as a threat scenario."""
    raw = file.file.read(MAX_UPLOAD + 1)
    att = attack(S().core)
    name = slug_name(name or os.path.splitext(file.filename or '')[0])
    errors, warnings = [], []
    try:
        text = raw.decode('utf-8-sig')
    except UnicodeDecodeError:
        text, errors = '', ['The file is not a text (UTF-8) file.']
    if len(raw) > MAX_UPLOAD:
        errors = ['The file is larger than 5 MB.']
    if not errors:
        _, errors, warnings = thr.validate(text, att)
    if not errors and dsf.check_file_name(name):
        errors.append(dsf.check_file_name(name).replace('File name', 'Name'))
    if not errors:
        try:
            tstore().create(name, text, f'Import group file {file.filename}')
        except TakenError:
            errors.append(f'The name “{name}” is taken')
    if errors:
        return render(request, 'threat_new.html', status_code=422, source='file', errors=errors, warnings=warnings)
    return RedirectResponse(f'/threats/{name}?saved=new', status_code=303)


@router.get('/threats/{name}', response_class=HTMLResponse)
def threat_view(request: Request, name: str, saved: str = '', edit: int = 0) -> Response:
    """One threat scenario (or its builder when edit=1)."""
    check_ds_name(name)
    ts = tstore()
    if not ts.exists(name):
        raise HTTPException(404, 'Unknown threat')
    text = ts.read(name)
    doc = thr.load(text)
    att = attack(S().core)
    if edit:
        g = doc['groups'][0]
        return _builder(
            request,
            name=name,
            group_name=g.get('group_name', ''),
            campaign=g.get('campaign') or '',
            selected=thr.technique_ids(g),
            base=ts.head(name),
            editing=True,
        )
    groups = []
    for g in doc.get('groups') or []:
        groups.append(
            {
                'name': g.get('group_name'),
                'campaign': g.get('campaign'),
                'enabled': g.get('enabled', True),
                'techniques': [(t, att.name(t)) for t in thr.technique_ids(g)],
            }
        )
    return render(
        request,
        'threat_view.html',
        name=name,
        title=thr.title(doc, name),
        groups=groups,
        history=ts.history(name),
        saved=saved,
        field=threatmap.use(S().core, text)[0],
        lines=threatmap.use(S().core, text)[1],
        single=len(doc.get('groups') or []) == 1,
    )


@router.get('/threats/{name}/download')
def threat_download(name: str, rev: str = '') -> Response:
    """Download a threat scenario file (any version)."""
    check_ds_name(name)
    ts = tstore()
    if not ts.exists(name):
        raise HTTPException(404, 'Unknown threat')
    return Response(
        ts.read(name, rev or None),
        media_type='application/x-yaml',
        headers={'Content-Disposition': f'attachment; filename="{name}.yaml"'},
    )
