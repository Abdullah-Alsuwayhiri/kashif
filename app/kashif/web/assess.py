"""Threat assessment pages: the guided wizard (threat, log sources, detection, results), manual runs, sample data."""

import os
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine import runs as runsmod
from ..engine.attack import attack
from ..engine.core import score_scale
from ..services import assessment as asm
from ..services import datasources as dsf
from ..services import overview
from ..services import report as rpt
from ..services import samples as smp
from ..services import techfiles as tf
from ..services import threats as thr
from ..services import wizard as wz
from ..storage import items as itm
from . import common
from .common import (
    MAX_UPLOAD,
    SAMPLES_DIR,
    S,
    attack_actors,
    get_run,
    my_rules,
    navigator_url,
    render,
    rstore,
    save_rules,
    slug_name,
    store,
    tfstore,
    tstore,
)

router = APIRouter()


# ---------------------------------------------------------------- manual assessment (Expert tools)
def assess_page(request: Request, threat: str = '') -> Response:
    """The manual assessment page (Expert tools)."""
    return render(
        request,
        'assess.html',
        threats=tstore().list(),
        ds_files=store().list(),
        tech_files=tfstore().list(),
        actors=attack_actors(),
        chosen_threat=threat,
        runs=runsmod.list_runs(S(), 'assessment'),
        errors=[],
    )


@router.post('/assess', response_class=HTMLResponse)
async def assess_start(request: Request) -> Response:
    """Start a manual assessment run from the Expert-tools form."""
    form = await request.form()
    att = attack(S().core)
    mode = form.get('mode') or 'scenario'
    errors = []
    ds_name, tech_name = form.get('ds') or '', form.get('tech') or ''
    st, fs, ts = store(), tfstore(), tstore()
    if not ds_name or dsf.check_file_name(ds_name) or not st.exists(ds_name):
        errors.append('Pick a data-source file.')
    if not tech_name or dsf.check_file_name(tech_name) or not fs.exists(tech_name):
        errors.append('Pick a technique file (step 4: generate it from a data-source file).')
    scen = None
    if mode == 'scenario':
        name = form.get('scenario') or ''
        if not name or dsf.check_file_name(name) or not ts.exists(name):
            errors.append('Pick a saved threat scenario.')
        else:
            scen = (name, ts.read(name), ts.head(name))
            threat = {'kind': 'scenario', 'name': name}
            title = name
    elif mode == 'attack':
        ids = form.getlist('actor')
        groups = [i for i in ids if i in att.groups]
        camps = [i for i in ids if i in att.campaigns]
        if not groups and not camps:
            errors.append('Tick at least one ATT&CK group or campaign.')
        threat = {'kind': 'attack', 'groups': groups, 'campaigns': camps}
        title = '+'.join(groups + camps)[:40]
    else:
        threat, title = {'kind': 'all'}, 'all-groups'
    if errors:
        return render(
            request,
            'assess.html',
            status_code=422,
            threats=ts.list(),
            ds_files=st.list(),
            tech_files=fs.list(),
            actors=attack_actors(),
            chosen_threat='',
            runs=[],
            errors=errors,
        )
    run = runsmod.Run.create(
        S(),
        'assessment',
        f'{title} {tech_name}',
        {'threat': threat, 'datasource_file': ds_name, 'technique_file': tech_name},
    )
    runsmod.start(
        run,
        asm.run_work(
            S(),
            threat,
            ds_name,
            st.read(ds_name),
            st.head(ds_name),
            tech_name,
            fs.read(tech_name),
            fs.head(tech_name),
            scen,
        ),
        background=common.BACKGROUND_RUNS,
    )
    return RedirectResponse(f'/runs/{run.id}', status_code=303)


# ---------------------------------------------------------------- Guided threat assessment (wizard)
THREAT_HOW = {
    'attack': (
        'Pick from ATT&CK',
        'Search the known attacker groups and campaigns in MITRE ATT&CK and tick the ones you care about.',
    ),
    'saved': ('Use a saved threat', 'Reuse a threat you or a colleague saved before.'),
    'upload': (
        'Upload a file',
        'You already have the threat as a file, for example exported from Kashif or from an earlier report.',
    ),
    'build': ('Build from techniques', 'Pick the attack techniques yourself, for example from a threat-intel report.'),
}


def _wz(aid: str) -> dict:
    doc = wz.get(S(), aid)
    if doc is None:
        raise HTTPException(404, 'Unknown assessment')
    return doc


def _wz_ctx(aid: str, doc: dict, now: str) -> dict:
    return {
        'aid': aid,
        'doc': doc,
        'steps': wz.STEPS,
        'now': now,
        'done': wz.step_state(doc),
        'wbase': f'/assess/{aid}',
        'threat_label': wz.threat_label(doc, attack(S().core)),
    }


@router.get('/assess', response_class=HTMLResponse)
def assess_start_page(request: Request) -> Response:
    """Step 1 of the guided assessment: choose how to describe the threat."""
    return render(
        request,
        'wz_threat.html',
        how=None,
        choices=THREAT_HOW,
        open_items=[dict(a, state=overview.assessment_state(S(), a['doc'])) for a in wz.listing(S())[:6]],
        steps=wz.STEPS,
        now='threat',
        done={},
        wbase='',
        errors=[],
    )


@router.get('/assess/manual', response_class=HTMLResponse)
def assess_manual_page(request: Request, threat: str = '') -> Response:
    """The manual assessment page (Expert tools)."""
    return assess_page(request, threat)


def _threat_option(request: Request, how: str, status_code: int = 200, **kw: object) -> Response:
    if how not in THREAT_HOW:
        raise HTTPException(404, 'Unknown option')
    att = attack(S().core)
    ctx = {
        'how': how,
        'choices': THREAT_HOW,
        'steps': wz.STEPS,
        'now': 'threat',
        'done': {},
        'wbase': '',
        'errors': [],
        'warnings': [],
        'selected': [],
        'picked': [],
        'name': '',
        'group_name': '',
        'open_items': [],
    }
    if how == 'attack':
        ctx['actors'] = attack_actors()
    elif how == 'saved':
        ts = tstore()
        rows = []
        for n in ts.list():
            sm = thr.summary(thr.load(ts.read(n)))
            h = ts.history(n)
            rows.append(
                {'name': n, 'groups': sm['groups'], 'n': len(sm['techniques']), 'changed': h[0]['date'] if h else ''}
            )
        ctx['scenarios'] = rows
    elif how == 'build':
        ctx['techniques'] = sorted(att.techniques.values(), key=lambda t: t['id'])
        ctx['tactic_names'] = {t['short']: t['name'] for t in att.tactics}
    ctx.update(kw)
    return render(request, 'wz_threat.html', status_code=status_code, **ctx)


@router.get('/assess/new/{how}', response_class=HTMLResponse)
def assess_new_option(request: Request, how: str) -> Response:
    """Step 1 form for one way of describing the threat."""
    return _threat_option(request, how)


@router.get('/assess/example-threat.yaml')
def assess_example_threat() -> Response:
    """Download the example threat file."""
    with open(os.path.join(SAMPLES_DIR, 'sample-groups-email.yaml')) as f:
        return Response(
            f.read(),
            media_type='application/x-yaml',
            headers={'Content-Disposition': 'attachment; filename="example-threat.yaml"'},
        )


@router.post('/assess/new/{how}', response_class=HTMLResponse)
async def assess_new_submit(request: Request, how: str) -> Response:
    """Save the threat from step 1 and create a new guided assessment."""
    if how not in THREAT_HOW:
        raise HTTPException(404, 'Unknown option')
    form = await request.form()
    att = attack(S().core)
    ts = tstore()
    errors, warnings = [], []
    if how == 'attack':
        ids = [i for i in form.getlist('actor') if i in att.groups or i in att.campaigns]
        if not ids:
            return _threat_option(request, how, 422, errors=['Tick at least one group or campaign in the list.'])
        groups = [i for i in ids if i in att.groups]
        camps = [i for i in ids if i in att.campaigns]
        names = [(att.groups.get(i) or att.campaigns.get(i))['name'] for i in ids]
        title = ', '.join(names)
        scen = wz.unique_name(ts, slug_name('attack-' + '-'.join(ids)) or 'attack')
        ts.create(scen, wz.attack_scenario_text(att, ids), f'Threat assessment: ATT&CK 16.1 {", ".join(ids)}')
        threat = {'kind': 'attack', 'groups': groups, 'campaigns': camps, 'scenario': scen}
    elif how == 'saved':
        scen = form.get('scenario') or ''
        if not scen or dsf.check_file_name(scen) or not ts.exists(scen):
            return _threat_option(request, how, 422, errors=['Pick one of the saved threats.'])
        title = wz.threat_title(thr.summary(thr.load(ts.read(scen)))['groups'], scen)
        threat = {'kind': 'scenario', 'scenario': scen}
    elif how == 'upload':
        up = form.get('file')
        raw = await up.read(MAX_UPLOAD + 1) if up is not None and hasattr(up, 'read') else b''
        if not raw:
            return _threat_option(request, how, 422, errors=['Choose a file to upload.'])
        if len(raw) > MAX_UPLOAD:
            return _threat_option(request, how, 422, errors=['The file is larger than 5 MB.'])
        try:
            text = raw.decode('utf-8-sig')
        except UnicodeDecodeError:
            return _threat_option(request, how, 422, errors=['The file is not a text file.'])
        _, errors, warnings = thr.validate(text, att)
        if errors:
            return _threat_option(request, how, 422, errors=errors, warnings=warnings)
        scen = wz.unique_name(ts, slug_name(form.get('name') or os.path.splitext(up.filename or '')[0]) or 'threat')
        ts.create(scen, text, f'Threat assessment: upload {up.filename}')
        title = wz.threat_title(thr.summary(thr.load(text))['groups'], scen)
        threat = {'kind': 'scenario', 'scenario': scen}
    else:
        selected = list(dict.fromkeys(t.strip() for t in form.getlist('technique') if t.strip()))
        group_name = (form.get('group_name') or '').strip()
        if not selected:
            errors.append('Tick at least one technique in the list.')
        if not group_name:
            errors.append('Give the threat a short name (it is shown in the results and the report).')
        if not errors:
            text = thr.build(group_name, '', selected)
            _, errors, _ = thr.validate(text, att)
        if errors:
            return _threat_option(request, how, 422, errors=errors, selected=selected, group_name=group_name)
        scen = wz.unique_name(ts, slug_name(group_name) or 'threat')
        ts.create(scen, text, f'Threat assessment: built from {len(selected)} techniques')
        title = group_name
        threat = {'kind': 'scenario', 'scenario': scen}
    aid = wz.create(S(), title, threat)
    return RedirectResponse(f'/assess/{aid}/logs', status_code=303)


@router.get('/assess/{aid}', response_class=HTMLResponse)
def assess_open(aid: str) -> Response:
    """Open an assessment at the step it has reached."""
    doc = _wz(aid)
    step = 'results' if doc.get('run') else ('detection' if doc.get('datasource') else 'logs')
    return RedirectResponse(f'/assess/{aid}/{step}', status_code=303)


@router.post('/assess/{aid}/discard', response_class=HTMLResponse)
def assess_discard(aid: str) -> Response:
    """Delete a DRAFT assessment (never run). Its saved threat stays under Use a saved threat."""
    doc = _wz(aid)
    if overview.assessment_state(S(), doc) != 'draft':
        raise HTTPException(409, 'Only drafts can be discarded')
    e = itm.delete(S(), 'assessments', aid, doc.get('title') or aid)  # to the Trash, restorable
    return RedirectResponse(
        '/?discarded=' + quote(doc.get('title') or aid) + '&trashed=' + quote(e['id']), status_code=303
    )


@router.get('/assess/{aid}/threat', response_class=HTMLResponse)
def assess_threat_view(request: Request, aid: str) -> Response:
    """The techniques of the assessment's threat."""
    doc = _wz(aid)
    att = attack(S().core)
    ids = wz.threat_techniques(doc, att, tstore())
    rows = [
        {
            'id': t,
            'name': att.name(t),
            'tactics': ', '.join(att.tactic_name(x) for x in att.techniques.get(t, {}).get('tactics', [])),
        }
        for t in ids
    ]
    return render(request, 'wz_threat_view.html', rows=rows, **_wz_ctx(aid, doc, 'threat'))


@router.get('/assess/{aid}/logs', response_class=HTMLResponse)
def assess_logs(request: Request, aid: str, change: int = 0) -> Response:
    """Step 2: pick the log sources and show what they can see."""
    doc = _wz(aid)
    att = attack(S().core)
    state, gen = wz.techgen_state(S(), doc)
    ctx = _wz_ctx(aid, doc, 'logs')
    if not doc.get('datasource') or change:
        return render(
            request, 'wz_logs.html', mode='pick', files=dsf.file_rows(store(), history=False), errors=[], **ctx
        )
    if state == 'running':
        return render(
            request, 'wz_logs.html', mode='wait', gen=gen, prog=runsmod.progress(runsmod.Run(S(), gen['id'])), **ctx
        )
    if state == 'failed':
        return render(
            request, 'wz_logs.html', mode='failed', gen=gen, files=dsf.file_rows(store(), history=False), **ctx
        )
    layer = os.path.join(runsmod.runs_root(S()), doc.get('techgen_run') or '-', 'output', 'datasources-layer.json')
    if not os.path.exists(layer) and store().exists(doc['datasource']):
        # an older assessment without the data-source layer in its run: make the layer now, then show the table
        wz.start_logs_run(S(), aid, doc, doc['datasource'], common.BACKGROUND_RUNS)
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    rows, ids = wz.visibility_rows(S(), doc, att)
    vis_scale = {s['value']: s for s in score_scale(S().core, 'visibility')}
    summary = (gen or {}).get('summary') or {}
    return render(
        request,
        'wz_logs.html',
        mode='show',
        rows=rows,
        vis_scale=vis_scale,
        gen=gen,
        dropped=summary.get('dropped') or [],
        seen=sum(1 for r in rows if r['vis_max'] > 0),
        **ctx,
    )


@router.post('/assess/{aid}/logs', response_class=HTMLResponse)
def assess_logs_pick(request: Request, aid: str, file: str = Form('')) -> Response:
    """Step 2: use the chosen log-source set and start the visibility run."""
    doc = _wz(aid)
    st = store()
    if not file or dsf.check_file_name(file) or not st.exists(file):
        return render(
            request,
            'wz_logs.html',
            status_code=422,
            mode='pick',
            files=dsf.file_rows(store(), history=False),
            errors=['Pick one of your log-source sets.'],
            **_wz_ctx(aid, doc, 'logs'),
        )
    if not next((f for f in dsf.file_rows(store(), history=False) if f['name'] == file), {}).get('filled'):
        return render(
            request,
            'wz_logs.html',
            status_code=422,
            mode='pick',
            files=dsf.file_rows(store(), history=False),
            errors=[f"'{file}' has no quality scores yet, so every result would be empty. Press “Fill it in” first."],
            **_wz_ctx(aid, doc, 'logs'),
        )
    wz.start_logs_run(S(), aid, doc, file, common.BACKGROUND_RUNS)
    return RedirectResponse(f'/assess/{aid}/logs', status_code=303)


@router.get('/assess/{aid}/detection', response_class=HTMLResponse)
def assess_detection(
    request: Request, aid: str, errors: list[str] | None = None, status_code: int = 200, posted: Any = None
) -> Response:
    """Step 3: detection scores per technique."""
    doc = _wz(aid)
    if not doc.get('techniques') or not tfstore().exists(doc['techniques']) or wz.techgen_state(S(), doc)[0] != 'done':
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    att = attack(S().core)
    rows = wz.detection_rows(S(), doc, att, my_rules())
    return render(
        request,
        'wz_detection.html',
        status_code=status_code,
        rows=rows,
        errors=errors or [],
        vis_scale=score_scale(S().core, 'visibility'),
        det_scale=score_scale(S().core, 'detection'),
        base=tfstore().head(doc['techniques']),
        rules_n=len(wz.rules_for(S(), doc, my_rules())),
        posted=posted or {},
        **_wz_ctx(aid, doc, 'detection'),
    )


@router.post('/assess/{aid}/detection', response_class=HTMLResponse)
async def assess_detection_save(request: Request, aid: str) -> Response:
    """Step 3: save the detection scores and start the assessment run."""
    doc = _wz(aid)
    form = await request.form()
    fs = tfstore()
    name = doc.get('techniques')
    if not name or not fs.exists(name):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    if form.get('base') != fs.head(name):
        return assess_detection(
            request,
            aid,
            status_code=409,
            errors=[
                'The detection scores were changed in another window since you opened this page. Nothing was saved; '
                'this page now shows the latest scores – do your change again.'
            ],
        )
    edits, errors = tf.edits_from_form(form)
    new_text, changes, errs2 = tf.apply(fs.read(name), edits, attack(S().core), note_updates=True)
    errors += errs2
    if not errors and changes:
        h = tf.health(S(), new_text)
        if not h.ok:
            errors = ['File check: ' + m for m in h.messages]
    if errors:
        return assess_detection(request, aid, status_code=422, errors=errors, posted=dict(form))
    if changes:
        msg = f'Edit scores: {changes[0]}' + (f' (+{len(changes) - 1} more)' if len(changes) > 1 else '')
        fs.save_version(
            name, new_text, msg[:150] + f'\n\nThreat assessment {aid}\n' + '\n'.join('- ' + c for c in changes)
        )
    doc['detection_saved'] = True
    wz.start_assessment(S(), aid, doc, common.BACKGROUND_RUNS)
    return RedirectResponse(f'/assess/{aid}/results', status_code=303)


@router.get('/assess/{aid}/results', response_class=HTMLResponse)
def assess_results(request: Request, aid: str) -> Response:
    """Step 4: results of the assessment run (or its progress)."""
    doc = _wz(aid)
    ctx = _wz_ctx(aid, doc, 'results')
    if not doc.get('run'):
        return RedirectResponse(f'/assess/{aid}/detection', status_code=303)
    try:
        run = runsmod.Run(S(), doc['run'])
    except FileNotFoundError:
        doc['run'] = ''
        return RedirectResponse(f'/assess/{aid}/detection', status_code=303)
    meta = run.meta()
    if meta['status'] in ('created', 'running'):
        return render(
            request,
            'wz_results.html',
            mode='wait',
            run=run,
            meta=meta,
            commands=run.commands(),
            prog=runsmod.progress(run),
            **ctx,
        )
    if meta['status'] == 'failed':
        return render(
            request,
            'wz_results.html',
            mode='failed',
            run=run,
            meta=meta,
            commands=run.commands(),
            files=run.files(),
            **ctx,
        )
    res = asm.load_result(run.dir, S().core)
    nav = {k: navigator_url(request, run, f'output/navigator/{k}.json') for k in asm.LAYERS}
    reports = [n for n in rstore().list() if rpt.load(rstore().read(n)).get('run') == run.id]
    return render(
        request,
        'wz_results.html',
        mode='show',
        run=run,
        meta=meta,
        res=res,
        nav=nav,
        svgs=asm.matrices(res, S().core),
        nxt=asm.next_steps(res),
        stale=wz.stale(S(), doc, meta),
        reports=reports,
        det_scale={s['value']: s for s in score_scale(S().core, 'detection')},
        vis_scale={s['value']: s for s in score_scale(S().core, 'visibility')},
        commands=run.commands(),
        files=run.files(),
        **ctx,
    )


@router.post('/assess/{aid}/results', response_class=HTMLResponse)
def assess_rerun(aid: str) -> Response:
    """Run the assessment again with the current inputs."""
    doc = _wz(aid)
    if not doc.get('datasource') or not doc.get('techniques'):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    wz.start_assessment(S(), aid, doc, common.BACKGROUND_RUNS)
    return RedirectResponse(f'/assess/{aid}/results', status_code=303)


@router.post('/assess/{aid}/report', response_class=HTMLResponse)
def assess_report(aid: str) -> Response:
    """Open the report of the assessment run, creating it first if there is none."""
    doc = _wz(aid)
    run = get_run(doc.get('run') or '')
    if run.meta()['status'] != 'done':
        return RedirectResponse(f'/assess/{aid}/results', status_code=303)
    rs = rstore()
    for n in rs.list():
        if rpt.load(rs.read(n)).get('run') == run.id:
            return RedirectResponse(f'/reports/{n}', status_code=303)
    title = f'Detection coverage assessment: {doc.get("title") or aid}'
    name = wz.unique_name(rs, slug_name('report-' + (doc.get('title') or aid), 40) or 'report')
    rdoc = rpt.new_report(run.id, asm.load_result(run.dir, S().core), title, '', rpt.today_riyadh())
    rs.create(name, rpt.dump(rdoc), f'New report from run {run.id} (threat assessment {aid})')
    return RedirectResponse(f'/reports/{name}', status_code=303)


# Sample data: loading it starts a guided assessment at step 2
@router.post('/sample/load', response_class=HTMLResponse)
def sample_load(request: Request) -> Response:
    """Load the sample data and start its guided assessment at step 2."""
    try:
        _, aid = smp.load(S(), SAMPLES_DIR, (my_rules, save_rules))
    except (OSError, ValueError) as e:
        return render(
            request,
            'home.html',
            status_code=500,
            problems=[f'The sample data could not be loaded: {e}'],
            state={},
            recent=[],
            sample=None,
            first_run=False,
        )
    # step 2 straight away: the sample log sources are picked for the user
    return assess_logs_pick(request, aid, smp.datasource_name(S()) or smp.DS)


@router.post('/sample/remove', response_class=HTMLResponse)
def sample_remove() -> Response:
    """Remove everything the sample data added."""
    gone = smp.remove(S(), (my_rules, save_rules))
    return RedirectResponse('/?removed=' + quote(', '.join(gone) or 'nothing'), status_code=303)
