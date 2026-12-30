"""Threat assessment pages: the guided wizard (threat, log sources, detection, results), manual runs, sample data."""

import os
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.datastructures import FormData

from ..engine import runs as runsmod
from ..engine.attack import attack
from ..engine.core import score_scale
from ..services import assessment as asm
from ..services import coverage as cov
from ..services import datasources as dsf
from ..services import machines, overview, review, rule_sources, rulesets, states, threatmap
from ..services import report as rpt
from ..services import samples as smp
from ..services import techfiles as tf
from ..services import threats as thr
from ..services import ways as wy
from ..services import wizard as wz
from ..services.score_saves import Saved, typed, version
from ..storage import items as itm
from ..storage.store import ChangedError
from . import common, cti_import, run_again
from .common import (
    SAMPLES_DIR,
    S,
    attack_actors,
    get_run,
    my_rules,
    navigator_url,
    one_change,
    render,
    rstore,
    slug_name,
    store,
    tfstore,
    tstore,
)
from .forms import PageForm, PageRoute, read
from .home import home

router = APIRouter(route_class=PageRoute)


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
def assess_start(request: Request, form: PageForm) -> Response:
    """Start a manual assessment run from the Expert-tools form."""
    att = attack(S().core)
    mode = form.get('mode') or 'scenario'
    errors = []
    ds_name, tech_name = form.get('ds') or '', form.get('tech') or ''
    st, fs, ts = store(), tfstore(), tstore()
    if not ds_name or dsf.check_file_name(ds_name) or not st.exists(ds_name):
        errors.append('Pick a data-source file.')
    if not itm.exists(S(), 'techniques', tech_name):
        errors.append('Pick a technique file (step 4: generate it from a data-source file).')
    elif cov.no_techniques(fs.read(tech_name)):
        errors.append(tf.EMPTY + ' Pick another technique file.')
    if mode == 'scenario':
        name = form.get('scenario') or ''
        if not name or dsf.check_file_name(name) or not ts.exists(name):
            errors.append('Pick a saved threat scenario.')
        else:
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
    run = run_again.assessment(threat, ds_name, tech_name, title)
    return RedirectResponse(f'/runs/{run.id}', status_code=303)


# ---------------------------------------------------------------- Guided threat assessment (wizard)
THREAT_HOW = {
    'saved': 'Saved threat',
    'build': 'Custom threat',
    'attack': 'ATT&CK group or campaign',
    'report': 'Threat report',
    'upload': 'DeTT&CT file',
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
        saved_threats=len(tstore().list()),
        steps=wz.STEPS,
        now='threat',
        done={},
        wbase='',
        errors=[],
    )


@router.get('/assessments', response_class=HTMLResponse)
def my_assessments_page(request: Request) -> Response:
    """My assessments: every one with links to its results and its report."""
    return render(request, 'assessments.html', rows=overview.my_assessments(S()))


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
        'campaign': '',
        'only': how == 'report' and request.query_params.get('only') == 'threat',  # save the threat, no assessment
        'review': None,
        'pasted': '',
        'many': None,
        'named': [],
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
                {
                    'name': n,
                    'title': thr.title(thr.load(ts.read(n)), n),
                    'groups': sm['groups'],
                    'n': len(sm['techniques']),
                    'changed': h[0]['date'] if h else '',
                }
            )
        ctx['scenarios'] = rows
    elif how == 'build' or kw.get('review'):
        ctx['techniques'] = sorted(att.techniques.values(), key=lambda t: t['id'])
        ctx['tactic_names'] = {t['short']: t['name'] for t in att.tactics}
    ctx.update(kw)
    return render(request, 'wz_threat.html', status_code=status_code, **ctx)


@router.get('/assess/new/{how}', response_class=HTMLResponse)
def assess_new_option(request: Request, how: str) -> Response:
    """Step 1 form for one way of describing the threat (?actor=G0069 pre-ticks an ATT&CK group)."""
    return _threat_option(request, how, picked=request.query_params.getlist('actor'))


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
def assess_new_submit(request: Request, form: PageForm, how: str) -> Response:
    """Save the threat from step 1 and create a new guided assessment."""
    if how not in THREAT_HOW:
        raise HTTPException(404, 'Unknown option')
    att = attack(S().core)
    ts = tstore()
    errors, warnings = [], []
    if how == 'report':
        return cti_import.handle(request, form, _threat_option)
    if how == 'attack':
        ids = [i for i in form.getlist('actor') if i in att.groups or i in att.campaigns]
        if not ids:
            return _threat_option(request, how, 422, errors=['No group or campaign chosen'])
        groups = [i for i in ids if i in att.groups]
        camps = [i for i in ids if i in att.campaigns]
        names = [(att.groups.get(i) or att.campaigns.get(i))['name'] for i in ids]
        title = ', '.join(names)
        scen = wz.create_unique(
            ts,
            slug_name('attack-' + '-'.join(ids)) or 'attack',
            wz.attack_scenario_text(att, ids),
            f'Threat assessment: ATT&CK 18.1 {", ".join(ids)}',
        )
        threat = {'kind': 'attack', 'groups': groups, 'campaigns': camps, 'scenario': scen}
    elif how == 'saved':
        scen = form.get('scenario') or ''
        if not scen or dsf.check_file_name(scen) or not ts.exists(scen):
            return _threat_option(request, how, 422, errors=['No threat chosen'])
        title = wz.threat_title(thr.summary(thr.load(ts.read(scen)))['groups'], scen)
        threat = {'kind': 'scenario', 'scenario': scen}
    elif how == 'upload':
        up = form.get('file')
        raw = read(up)
        if raw == b'':
            return _threat_option(request, how, 422, errors=['No file chosen'])
        if raw is None:
            return _threat_option(request, how, 422, errors=['The file is larger than 5 MB'])
        try:
            text = raw.decode('utf-8-sig')
        except UnicodeDecodeError:
            return _threat_option(request, how, 422, errors=['The file is not a text file.'])
        _, errors, warnings = thr.validate(text, att)
        if errors:
            return _threat_option(request, how, 422, errors=errors, warnings=warnings)
        scen = wz.create_unique(
            ts,
            slug_name(form.get('name') or os.path.splitext(up.filename or '')[0]) or 'threat',
            text,
            f'Threat assessment: upload {up.filename}',
        )
        title = wz.threat_title(thr.summary(thr.load(text))['groups'], scen)
        threat = {'kind': 'scenario', 'scenario': scen}
    else:
        selected = thr.typed(form)
        group_name, campaign = (form.get('group_name') or '').strip(), (form.get('campaign') or '').strip()
        if not selected:
            errors.append('No technique chosen')
        if not group_name:
            errors.append('Name is missing')
        if not errors:
            text = thr.build(group_name, campaign, selected)
            errors = thr.unknown(selected, att) or thr.validate(text, att)[1]
        if errors:
            return _threat_option(
                request, how, 422, errors=errors, selected=selected, group_name=group_name, campaign=campaign
            )
        scen = wz.create_unique(
            ts,
            slug_name(group_name) or 'threat',
            text,
            f'Threat assessment: built from {len(selected)} technique{"" if len(selected) == 1 else "s"}',
        )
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
        raise HTTPException(409, 'Only a draft can be discarded')
    e = itm.delete(S(), 'assessments', aid, doc.get('title') or aid)  # to the Trash, restorable
    return RedirectResponse(
        '/assessments?discarded=' + quote(doc.get('title') or aid) + '&trashed=' + quote(e['id']), status_code=303
    )


@router.get('/assess/{aid}/threat', response_class=HTMLResponse)
def assess_threat_view(request: Request, aid: str) -> Response:
    """The techniques of the assessment's threat."""
    doc = _wz(aid)
    text = _threat_text(doc)
    field, lines = threatmap.use(S().core, text) if text else ([], [])
    of = len({n for x in lines for n in x['groups']})
    return render(request, 'wz_threat_view.html', field=field, lines=lines, of=of, **_wz_ctx(aid, doc, 'threat'))


@router.get('/assess/{aid}/logs', response_class=HTMLResponse)
def assess_logs(request: Request, aid: str, change: int = 0, then: str = '') -> Response:
    """Step 2: pick the log sources and show what they can see (then=detection: wait here, go on to step 3)."""
    doc = _wz(aid)
    att = attack(S().core)
    state, gen = wz.techgen_state(S(), doc)
    ctx = _wz_ctx(aid, doc, 'logs')
    if not doc.get('datasource') or change:
        had = doc.get('datasource') or ''
        gone = had if had and not store().exists(had) else ''
        files = dsf.file_rows(store(), history=False)
        return render(request, 'wz_logs.html', mode='pick', files=files, errors=[], logs_gone=gone, **ctx)
    if state == 'running':
        return render(
            request, 'wz_logs.html', mode='wait', gen=gen, prog=runsmod.progress(runsmod.Run(S(), gen['id'])), **ctx
        )
    if state == 'failed':
        return render(
            request, 'wz_logs.html', mode='failed', gen=gen, files=dsf.file_rows(store(), history=False), **ctx
        )
    if then == 'detection':
        return RedirectResponse(f'/assess/{aid}/detection', status_code=303)
    if doc.get('techniques') and not tfstore().exists(doc['techniques']):  # its scores were deleted
        if not store().exists(doc['datasource']):
            return RedirectResponse(f'/assess/{aid}/logs?change=1', status_code=303)
        if rulesets.deleted(S(), doc) and rulesets.chosen(S(), doc) is None:
            return RedirectResponse(f'/assess/{aid}/rules', status_code=303)
        return render(request, 'wz_logs.html', mode='uncalculated', **ctx)
    rows, ids = wz.visibility_rows(S(), doc, att)
    view = threatmap.of_assessment(S(), doc)
    cells = threatmap.cells(S().core, view)
    by_id = {c.id: c for c in cells}
    for r in rows:
        groups = by_id[r['id']].row.visibility if r['id'] in by_id else []
        r['best'] = by_id[r['id']].best if r['id'] in by_id else None
        r['no_log'], r['of'] = [g for g, v in groups if v is None], len(groups)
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
        logs_used=wz.logs_used(S(), doc, att),
        field=threatmap.field(S().core, cells),
        counts=states.count(c.state for c in cells),
        has_layer=bool(threatmap.step_file(S(), doc)),
        **_older(doc),
        left_out=machines.not_registered([r for r in rows if r['no_machines']], len(rows)),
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
            errors=['No log sources chosen'],
            **_wz_ctx(aid, doc, 'logs'),
        )
    if not next((f for f in dsf.file_rows(store(), history=False) if f['name'] == file), {}).get('filled'):
        return render(
            request,
            'wz_logs.html',
            status_code=422,
            mode='pick',
            files=dsf.file_rows(store(), history=False),
            errors=[f'“{file}” is empty. Add logs first.'],
            **_wz_ctx(aid, doc, 'logs'),
        )
    wz.start_logs_run(S(), aid, doc, file, common.BACKGROUND_RUNS)
    return RedirectResponse(f'/assess/{aid}/logs', status_code=303)


def _older(doc: dict) -> dict:
    """by_older = an older version of Kashif made this visibility; can_calculate = it can be made again now. Nothing is started here."""
    old = wz.made_before(tfstore(), doc.get('techniques') or '')
    return {
        'by_older': old,
        'can_calculate': store().exists(doc.get('datasource') or '') and rulesets.chosen(S(), doc) is not None,
    }


@router.post('/assess/{aid}/calculate', response_class=HTMLResponse)
def assess_calculate(aid: str, then: str = Form('')) -> Response:
    """The button of steps 2 and 3 when their numbers are missing or were made by an older version. Opening a step never starts a run."""
    doc = _wz(aid)
    logs = doc.get('datasource') or ''
    if not store().exists(logs):
        return RedirectResponse(f'/assess/{aid}/logs?change=1', status_code=303)
    if wz.techgen_state(S(), doc)[0] == 'running':
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    chosen, gone = rulesets.chosen(S(), doc), rulesets.deleted(S(), doc)
    if chosen is None and (gone or then == 'detection'):
        return RedirectResponse(f'/assess/{aid}/rules', status_code=303)
    if then == 'detection':
        started = wz.use_rules(S(), aid, doc, chosen, common.BACKGROUND_RUNS)
        if gone:  # said once, on the page that opens next
            doc['rules_deleted'] = gone
            wz.save(S(), aid, doc, f'Rule set {gone} was deleted')
        return RedirectResponse(
            f'/assess/{aid}/' + ('logs?then=detection' if started else 'detection'), status_code=303
        )
    if not wz.renew_visibility(S(), aid, doc, common.BACKGROUND_RUNS):
        wz.start_logs_run(S(), aid, doc, logs, common.BACKGROUND_RUNS)
    return RedirectResponse(f'/assess/{aid}/logs', status_code=303)


@router.get('/assess/{aid}/detection', response_class=HTMLResponse)
def assess_detection_page(request: Request, aid: str, answered: str = '', was: str = '', now: str = '') -> Response:
    """Step 3. answered = the user comes back from the last question about the ways; was, now = the versions of the rule set before and
    after the last answer, to take it back."""
    return assess_detection(request, aid, answered=bool(answered), undo=(was, now))


def rule_sets_for(doc: dict) -> dict:
    """What the picker of rule sets shows (_rules_picker.html)."""
    sets, chosen = rulesets.listing(S()), rulesets.chosen(S(), doc)
    for x in sets:  # which sets already have scores for these log sources (scores are made per set)
        file = rulesets.technique_file(doc['datasource'], x['name'])
        env = rulesets.env(S(), x['name'], doc['datasource'])
        x['ways'] = wy.summary(S().core, rulesets.read_ways(S(), x['name']), env)
        x['saved'] = tf.saved_scores(tfstore().read(file)) if tfstore().exists(file) else 0
    gone = rulesets.deleted(S(), doc)
    suggested = ('', '') if chosen or gone else _suggested(doc, sets)
    return {
        'sets': sets,
        'chosen': chosen,
        'suggested': suggested,
        'rules_deleted': gone or doc.get('rules_deleted') or '',
    }


def _suggested(doc: dict, sets: list[dict]) -> tuple[str, str]:
    """(set, why) to preselect: the one used last with these log sources, else the only one that has rules ('' = neither).
    Only a suggestion: nothing is chosen before the user presses the button."""
    names = {x['name'] for x in sets if not x['sample']}
    for a in wz.listing(S()):  # most recently changed first
        if a['doc'].get('datasource') == doc['datasource'] and a['doc'].get('rules') in names:
            return a['doc']['rules'], 'used last with these log sources'
    filled = [x['name'] for x in sets if x['rules'] and not x['sample']]
    return (filled[0], 'the only one with rules') if len(filled) == 1 else ('', '')


def _threat_text(doc: dict) -> str:
    """The threat file of the assessment ('' = its saved copy is gone)."""
    th, ts = doc.get('threat') or {}, tstore()
    if th.get('kind') == 'attack':  # the saved copy may have been changed or deleted since; ATT&CK's own lists count
        return wz.attack_scenario_text(attack(S().core), th.get('groups', []) + th.get('campaigns', []))
    return ts.read(th['scenario']) if ts.exists(th.get('scenario') or '') else ''


def _say_more(rows: list[dict], doc: dict, rule_set: str, questions: dict) -> None:
    """What step 3 says about each technique beside its scores: how many groups of the threat use it, what its logs show per machine group,
    how many published rules name it, and its sign in the list."""
    core, text = S().core, _threat_text(doc)
    used = {x['id']: x['n'] for x in threatmap.use(core, text)[1]} if text else {}
    of = len({n for x in threatmap.use(core, text)[1] for n in x['groups']}) if text else 0
    view = threatmap.of_assessment(S(), doc, my_rules(rule_set))
    cells = {c.id: c for c in threatmap.cells(core, view, my_rules(rule_set), saved=True)}
    each = {t['id']: [(g['group'], g['visibility']['score']) for g in t['groups']] for t in view['techniques']}
    published = rule_sources.published(S())
    waiting = {*questions['quick'], *questions['choice']}
    for r in rows:
        tid, c = r['id'], cells.get(r['id'])
        r['n'], r['of'] = used.get(tid, 0), of
        r['number'], r['state'] = (c.number, c.state) if c else (0, states.State(states.DARK, states.NO_RULE))
        # it can only happen on machines that nobody registered: it is in no count, so it is not "in the dark" either
        r['left_out'] = '' if c else ', '.join(attack(core).techniques.get(tid, {}).get('platforms') or [])
        groups = each.get(tid) or []
        r['vis_groups'] = groups if len({s for _, s in groups}) > 1 else []
        r['published'], r['named'] = published.get(tid, 0), c.row.named_by if c else []
        r['scored'] = any(p['score'] >= 0 for p in r['parts'])
        r['ways_n'] = len(wy.rows(core, {}, tid))
        for n, v in enumerate(r['visibility']):
            v['n'], v['by_hand'] = n, v['manual'] and v['score'] != v['auto']
        r['from_rules'] = all(p['prefilled'] or (p['rules'] and not p['differs']) for p in r['parts'])
        has = r['ways'] or r['no_ways']
        r['sign'] = (
            'open'
            if tid in waiting
            else 'owner'
            if tid in questions['owner']
            else 'done'
            if r['from_rules'] and has
            else 'none'
        )
        names = {s['value']: s['name'] for s in score_scale(core, 'detection')}
        one = len(r['parts']) == 1
        r['score_text'] = ', '.join(
            f'{p["score"]} {names[p["score"]]}'
            if one
            else f'{", ".join(p["to"])} {p["score"] if p["score"] >= 0 else "none"}'
            for p in r['parts']
            if p['score'] >= 0 or not one
        )


def assess_detection(
    request: Request,
    aid: str,
    errors: list[str] | None = None,
    status_code: int = 200,
    posted: Any = None,
    answered: bool = False,
    undo: tuple[str, str] = ('', ''),
) -> Response:
    """Step 3: detection scores per technique."""
    doc = _wz(aid)
    # (what was typed is shown again even while the log sources are being read: it would be lost)
    if not doc.get('techniques') or (posted is None and wz.techgen_state(S(), doc)[0] != 'done'):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    chosen = rulesets.chosen(S(), doc)
    if chosen is None:  # several rule sets, or the one it used was deleted: the user says which one
        return RedirectResponse(f'/assess/{aid}/rules', status_code=303)
    logs, name = doc['datasource'], doc['techniques']
    # the scores are those of another set (step 2 was done before a set was chosen, or the set was deleted)
    other = name.split('.')[0] == logs and name != rulesets.technique_file(logs, chosen)
    if other or not tfstore().exists(name):
        if not store().exists(logs):
            return RedirectResponse(f'/assess/{aid}/logs?change=1', status_code=303)
        return render(
            request,
            'wz_uncalculated.html',
            rule_set=chosen,
            rules_deleted=rulesets.deleted(S(), doc),
            **_wz_ctx(aid, doc, 'detection'),
        )
    att = attack(S().core)
    rows = wz.detection_rows(S(), doc, att)
    for r in rows:  # a refused page shows the machine groups that it had
        typed_groups = [posted[k] for j in range(20) if (k := f'{r["id"]}/d-{j}-group') in posted] if posted else []
        if r['offer'] and typed_groups == [p['group'] for p in r['offer']]:
            r['parts'], r['offer'] = r['offer'], None
    ids = {r['id'] for r in rows}
    open_ = review.of_set(S(), chosen, ids)
    _say_more(rows, doc, chosen, open_)
    todo = len(open_['quick']) + len(open_['choice'])
    ways_env = rulesets.env(S(), chosen, logs)
    return render(
        request,
        'wz_detection.html',
        todo=todo,
        **rule_sets_for(doc),
        sums=review.sums(S().core, rulesets.read_ways(S(), chosen), ways_env, ids),
        answered=answered and not todo,
        undo=undo if undo[0] and undo[1] == common.base_of(chosen) else ('', ''),
        status_code=status_code,
        rows=rows,
        errors=errors or [],
        vis_scale=score_scale(S().core, 'visibility'),
        det_scale=score_scale(S().core, 'detection'),
        base=tfstore().head(doc['techniques']),
        rule_set=chosen,
        rules_n=len(rulesets.rules_for(S(), doc)),
        posted=posted or {},
        logs_used=wz.logs_used(S(), doc, att),
        **_older(doc),
        **_wz_ctx(aid, doc, 'detection'),
    )


@router.post('/assess/{aid}/detection', response_class=HTMLResponse)
def assess_detection_save(request: Request, form: PageForm, aid: str) -> Response:
    """Step 3: save the detection scores and start the assessment run."""
    return _detection_save(request, aid, form)


def _detection_save(request: Request, aid: str, form: FormData) -> Response:
    doc = _wz(aid)
    fs = tfstore()
    name = doc.get('techniques')
    if not name or not fs.exists(name):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    base = form.get('base') or ''
    edits, errors = tf.edits_from_form(form)
    if form.get('file', name) != name:  # the log sources or the rule set were changed: these scores are of another file
        clash = [f'scores now “{name}”, on the page “{form["file"]}”']
    else:
        clash = []
        if (old := _older(doc))['by_older'] and old['can_calculate']:
            errors = ['Not saved: this visibility was calculated by an older version. ' 'Press “Update” first.']
        if not errors:
            try:
                out = wz.save_detection(S(), aid, doc, base, edits, common.BACKGROUND_RUNS)
            except ChangedError:
                out = Saved(clash=['the log sources, the rule set or the threat of this assessment, or its scores'])
            if not out.errors and not out.clash:
                return RedirectResponse(f'/assess/{aid}/results', status_code=303)
            errors, clash = out.errors, out.clash
    if clash:
        errors = [
            'Not saved: changed in another window after this page was opened. The input is still '
            f'below; check it and save again. Changed meanwhile: {"; ".join(clash[:8])}'
            + (f'; and {len(clash) - 8} more.' if len(clash) > 8 else '.')
        ]
    shown = version(fs, name, base) or fs.read(name)
    return assess_detection(request, aid, status_code=409 if clash else 422, errors=errors, posted=typed(form, shown))


@router.get('/assess/{aid}/results', response_class=HTMLResponse)
def assess_results(request: Request, aid: str, group: str = '', show: str = '', compare: str = '') -> Response:
    """Step 4: results of the assessment run (or its progress). group = one machine group with its own scores, show = one of
    threatmap.FILTERS, compare = a strip with every machine group on the cells. They change the map and the table, no other number."""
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
    if meta['status'] in ('failed', 'interrupted'):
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
    rule_set = meta['params'].get('rule_set') or doc.get('rules') or rulesets.FIRST
    return render(
        request,
        'wz_results.html',
        mode='show',
        run=run,
        meta=meta,
        res=res,
        nav=nav,
        one_group=asm.one_group(res),
        nxt=asm.next_steps(res),
        rule_set=rule_set,
        **result_map(run, res, group, show, compare),
        todo=review.of_set(S(), rule_set, {t['id'] for t in res['techniques']}),
        no_review=wz.ways_not_reviewed(S(), rule_set, res),
        stale=wz.stale(S(), doc, meta),
        reports=reports,
        det_scale={s['value']: s for s in score_scale(S().core, 'detection')},
        vis_scale={s['value']: s for s in score_scale(S().core, 'visibility')},
        commands=run.commands(),
        files=run.files(),
        **ctx,
    )


def result_map(run: runsmod.Run, res: dict, group: str = '', show: str = '', compare: str = '') -> dict:
    """The map of a result, its counts, and what to do first. The counts of the headline are always those of all machine groups."""
    core = S().core
    view, rules = threatmap.of_run(core, run, res)
    cells = threatmap.cells(core, view, rules, saved=True)
    groups = [g for g in view['machine_groups'] if any(x['group'] == g for c in cells for x in c.each)]
    group = group if group in groups and len(groups) > 1 else ''
    here = threatmap.on_group(cells, group) if group else cells
    n = {k: sum(states.is_in(c.state, k) for c in here) for k, _ in threatmap.FILTERS}
    show = {'none': 'no_rule', 'watch': 'with_rule', 'unsaved': 'no_score'}.get(show, show)  # an older address
    published = rule_sources.published(S())
    gaps = [c.id for c in cells if states.is_in(c.state, 'no_rule')]
    with_published = {t for t in gaps if published.get(t)}
    if show == 'published' and with_published:  # from "Do next": those a published rule names
        drawn = [c for c in here if c.id in with_published]
    else:
        show = show if n.get(show) else ''
        drawn = [c for c in here if not show or states.is_in(c.state, show)]
    return {
        'cells': cells,
        'counts': states.count(c.state for c in cells),
        'here': here,
        'drawn': {c.id: c for c in drawn},
        'field': threatmap.field(core, drawn),
        'filters': [(k, name, n[k]) for k, name in threatmap.FILTERS if n[k] or k in ('dark', 'no_rule', 'with_rule')],
        'group': group,
        'show': show,
        'compare': bool(compare) and len(groups) > 1 and not group,
        'groups': groups,
        'differ': threatmap.differ(cells),
        'cannot_on': list(dict.fromkeys(g for c in cells for g in c.state.cannot_on)),
        'dark_first': threatmap.first_dark(core, cells),
        'gaps': gaps,
        'published': published,
        'all_cells': {c.id: c for c in cells},
        'gaps_published': [t for t in gaps if t in with_published],
    }


@router.post('/assess/{aid}/results', response_class=HTMLResponse)
def assess_rerun(request: Request, aid: str) -> Response:
    """Run the assessment again with the current inputs."""
    doc = _wz(aid)
    if not doc.get('datasource') or not doc.get('techniques') or not store().exists(doc['datasource']):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    if rulesets.chosen(S(), doc) is None or not tfstore().exists(doc['techniques']):
        return RedirectResponse(f'/assess/{aid}/detection', status_code=303)
    if cov.no_techniques(tfstore().read(doc['techniques'])):
        return assess_detection(request, aid, status_code=422, errors=[asm.NOTHING_TO_ASSESS])
    if wz.renew_visibility(S(), aid, doc, common.BACKGROUND_RUNS):
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    wz.start_assessment(S(), aid, doc, common.BACKGROUND_RUNS)
    return RedirectResponse(f'/assess/{aid}/results', status_code=303)


@router.post('/assess/{aid}/report', response_class=HTMLResponse)
@one_change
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
    title = rpt.title_for(doc.get('title') or aid)
    rdoc = rpt.new_report(run.id, asm.load_result(run.dir, S().core), title, '', rpt.today_riyadh())
    about = f'New report from run {run.id} (threat assessment {aid})'
    name = wz.create_unique(rs, slug_name('report-' + (doc.get('title') or aid), 40) or 'report', rpt.dump(rdoc), about)
    return RedirectResponse(f'/reports/{name}', status_code=303)


# Sample data: loading it starts a guided assessment at step 2
@router.post('/sample/load', response_class=HTMLResponse)
def sample_load(request: Request) -> Response:
    """Load the sample data and start its guided assessment at step 2."""
    try:
        _, aid = smp.load(S(), SAMPLES_DIR)
    except (OSError, ValueError) as e:
        return home(request, 500, [f'The sample data could not be loaded: {e}'])
    # step 2 straight away: the sample log sources are picked for the user
    return assess_logs_pick(request, aid, smp.datasource_name(S()) or smp.DS)


@router.post('/sample/remove', response_class=HTMLResponse)
def sample_remove() -> Response:
    """Move everything the sample data added to the Trash."""
    gone = smp.remove(S())
    return RedirectResponse('/?removed=' + quote(', '.join(gone) or 'nothing'), status_code=303)


@router.post('/sample/undo', response_class=HTMLResponse)
def sample_undo() -> Response:
    """Put the removed sample data back."""
    try:
        smp.undo(S())
    except ValueError as e:
        raise HTTPException(409, f'{e} Nothing was changed.') from None
    return RedirectResponse('/', status_code=303)
