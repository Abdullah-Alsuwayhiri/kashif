"""Starting runs from the files as they are now: the expert pages start theirs here, and "Run again" repeats one."""

from fastapi import APIRouter, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..engine import runs as runsmod
from ..services import assessment as asm
from ..services import coverage as cov
from ..services import rulesets
from ..services import techfiles as tf
from ..services import wizard as wz
from ..storage.repo import data_lock
from . import common
from .common import S, get_run, rulestore, store, tfstore, tstore
from .forms import PageRoute

router = APIRouter(route_class=PageRoute)


def coverage(file: str, head: str, text: str, system: str) -> runsmod.Run:
    """Start a coverage run of one set of log sources (text = its version `head`)."""
    run = runsmod.Run.create(S(), 'coverage', f'{file} {system or "all"}', {'datasource_file': file, 'system': system})
    return runsmod.start(run, cov.run_work(S(), file, text, head, system), background=common.BACKGROUND_RUNS)


def techniques(file: str, target: str) -> runsmod.Run:
    """Start a run that makes the technique file `target` from these log sources."""
    head, text = store().current(file)
    params = {'datasource_file': file, 'technique_file': target}
    run = runsmod.Run.create(S(), 'techgen', f'{target} from {file}', params)
    work = tf.generate_work(S(), file, text, head, target, tfstore())
    return runsmod.start(run, work, background=common.BACKGROUND_RUNS)


def assessment(threat: dict, ds_name: str, tech_name: str, title: str) -> runsmod.Run:
    """Start an assessment run of the expert page."""
    with data_lock(S()):  # every input as it is at one moment
        ds_rev, ds_text = store().current(ds_name)
        tech_rev, tech_text = tfstore().current(tech_name)
        scen = rules = None
        if threat['kind'] == 'scenario':
            rev, text = tstore().current(threat['name'])
            scen = (threat['name'], text, rev)
        logs, rs = rulesets.pair_of(S(), tech_name)  # the ways of this rule set are counted in the run
        if rs and logs == ds_name:
            rev, text = rulestore().current(rs)
            rules = (rs, text, rev)
        params = {'threat': threat, 'datasource_file': ds_name, 'technique_file': tech_name}
        run = runsmod.Run.create(S(), 'assessment', f'{title} {tech_name}', params)
    work = asm.run_work(S(), threat, ds_name, ds_text, ds_rev, tech_name, tech_text, tech_rev, scen, rules)
    return runsmod.start(run, work, background=common.BACKGROUND_RUNS)


@router.post('/runs/{run_id}/again', response_class=HTMLResponse)
def run_again(run_id: str) -> Response:
    """Repeat a run with its files as they are now. The old run stays as it is."""
    meta = get_run(run_id).meta()
    p, kind = meta.get('params') or {}, meta['kind']
    if meta['status'] in runsmod.WORKING:
        raise HTTPException(409, 'This run is still working.')
    aid = p.get('assessment') or ''
    doc = wz.get(S(), aid)
    if doc and kind == 'techgen' and doc.get('techgen_run') == run_id and store().exists(doc.get('datasource') or ''):
        wz.start_logs_run(S(), aid, doc, doc['datasource'], common.BACKGROUND_RUNS)
        return RedirectResponse(f'/assess/{aid}/logs', status_code=303)
    if doc and kind == 'assessment' and doc.get('run') == run_id:
        return RedirectResponse(f'/assess/{aid}/results', status_code=307)  # the same button as on the results page
    logs, tech, threat = p.get('datasource_file') or '', p.get('technique_file') or '', p.get('threat') or {}
    gone = [f'log sources “{logs}”'] if not store().exists(logs) else []
    if kind == 'assessment':
        gone += [f'detection scores “{tech}”'] if not tfstore().exists(tech) else []
        gone += [f'threat “{threat["name"]}”'] if threat.get('name') and not tstore().exists(threat['name']) else []
    if gone:
        raise HTTPException(
            409, f'This run cannot be repeated, because these are not there any more: {", ".join(gone)}.'
        )
    if kind == 'coverage':
        run = coverage(logs, *store().current(logs), p.get('system') or '')
        return RedirectResponse(f'/coverage/result/{run.id}', status_code=303)
    if kind == 'techgen':
        if tfstore().exists(tech):
            raise HTTPException(409, f'The scores “{tech}” exist already, so there is nothing to make again.')
        run = techniques(logs, tech)
    else:
        title = (
            '+'.join(threat.get('groups', []) + threat.get('campaigns', []))[:40] or threat.get('name') or 'all-groups'
        )
        run = assessment(threat, logs, tech, title)
    return RedirectResponse(f'/runs/{run.id}', status_code=303)
