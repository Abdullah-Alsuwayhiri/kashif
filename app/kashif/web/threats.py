"""Threat-scenario pages: list, builder, import, view, download."""

import os

from fastapi import APIRouter, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine.attack import attack
from ..services import datasources as dsf
from ..services import threats as thr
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
            {'name': n, 'groups': sm['groups'], 'n': len(sm['techniques']), 'changed': h[0]['date'] if h else ''}
        )
    return render(request, 'threats.html', rows=rows, actors=attack_actors())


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
def threat_new(request: Request, groups: str = '') -> Response:
    """Scenario builder for a new threat (optionally seeded from ATT&CK groups)."""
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
    selected = list(dict.fromkeys(t.strip() for t in form.getlist('technique') if t.strip()))
    editing_ = form.get('editing') == '1'
    errors = []
    if dsf.check_file_name(name):
        errors.append(dsf.check_file_name(name).replace('File name', 'Scenario name'))
    errors += [thr.brace(label) for label, v in (('The name', group_name), ('The campaign', campaign)) if '}' in v]
    if not group_name:
        errors.append('Give the scenario a group name (what the threat is called in the matrices).')
    if not selected:
        errors.append('Pick at least one technique.')
    text = thr.build(group_name, campaign, selected)
    _, verr, _ = thr.validate(text, att)
    errors += verr
    ts = tstore()
    if not errors:
        if editing_:
            with ts.lock():
                if form.get('base') == ts.head(name):
                    rev = ts.save_version(name, text, f'Scenario builder: {group_name} ({len(selected)} techniques)')
                    return RedirectResponse(f'/threats/{name}?saved={rev or "same"}', status_code=303)
            errors.append('The scenario changed since you opened this page. Nothing was saved; reload and try again.')
        else:
            try:
                ts.create(name, text, f'Scenario builder: {group_name} ({len(selected)} techniques)')
                return RedirectResponse(f'/threats/{name}?saved=new', status_code=303)
            except TakenError:
                errors.append(f"A scenario named '{name}' already exists. Choose another name.")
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
        errors.append(dsf.check_file_name(name).replace('File name', 'Scenario name'))
    if not errors:
        try:
            tstore().create(name, text, f'Import group file {file.filename}')
        except TakenError:
            errors.append(f"A scenario named '{name}' already exists. Choose another name.")
    if errors:
        return render(
            request, 'threats.html', status_code=422, rows=[], actors=attack_actors(), errors=errors, warnings=warnings
        )
    return RedirectResponse(f'/threats/{name}?saved=new', status_code=303)


@router.get('/threats/{name}', response_class=HTMLResponse)
def threat_view(request: Request, name: str, saved: str = '', edit: int = 0) -> Response:
    """One threat scenario (or its builder when edit=1)."""
    check_ds_name(name)
    ts = tstore()
    if not ts.exists(name):
        raise HTTPException(404, 'Unknown scenario')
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
        groups=groups,
        history=ts.history(name),
        saved=saved,
        single=len(doc.get('groups') or []) == 1,
    )


@router.get('/threats/{name}/download')
def threat_download(name: str, rev: str = '') -> Response:
    """Download a threat scenario file (any version)."""
    check_ds_name(name)
    ts = tstore()
    if not ts.exists(name):
        raise HTTPException(404, 'Unknown scenario')
    return Response(
        ts.read(name, rev or None),
        media_type='application/x-yaml',
        headers={'Content-Disposition': f'attachment; filename="{name}.yaml"'},
    )
