"""Home page overview: state of each assessment and the most recent work."""

from ..config import Settings
from ..engine import runs as runsmod
from ..storage.store import Store
from . import assessment as asm
from . import percent, threatmap
from . import report as rpt
from . import wizard as wz


def assessment_state(settings: Settings, doc: dict) -> str:
    """'draft' (never run), 'running', 'done' or 'failed', from the assessment's runs."""
    for key in ('run', 'techgen_run'):
        rid = doc.get(key)
        if not rid:
            continue
        try:
            st = runsmod.Run(settings, rid).meta().get('status')
        except FileNotFoundError:
            continue
        if st in ('created', 'running'):
            return 'running'
        if key == 'run':
            return 'done' if st == 'done' else 'failed'
    return 'draft'


def numbers(settings: Settings, doc: dict) -> dict:
    """{'visibility', 'detection' (averages in percent), 'said' (the same in words), 'ids'} of the finished run of an assessment, as they were saved with it."""
    res = asm.load_result(runsmod.Run(settings, doc['run']).dir, settings.core)
    t = res['totals']
    return {
        'visibility': t['visibility_pct'],
        'detection': t['detection_pct'],
        'said': percent.result(res),
        'ids': [x['id'] for x in res['techniques']],
    }


def last_threat(settings: Settings, rules: str) -> dict | None:
    """The threat of the newest finished assessment that was made with this rule set: {'id', 'title', 'ids' (its techniques)}."""
    for a in wz.listing(settings):
        if a['doc'].get('rules') == rules and a['doc'].get('run'):
            try:
                return {'id': a['id'], 'title': a['title'], 'ids': set(numbers(settings, a['doc'])['ids'])}
            except (OSError, ValueError, KeyError):  # a damaged result has a page of its own
                continue
    return None


def my_assessments(settings: Settings) -> list[dict]:
    """Every assessment with its state and the report of its run ('' = none), finished ones first, then newest first."""
    rs, reports = Store(settings, 'reports'), {}
    for n in rs.list():
        reports.setdefault(rpt.load(rs.read(n)).get('run'), n)
    out = []
    for a in wz.listing(settings):
        run = a['doc'].get('run')
        state, meta, stale, counts = assessment_state(settings, a['doc']), {}, False, {}
        if state == 'done':
            try:
                meta = runsmod.Run(settings, run).meta()
                stale = wz.stale(settings, a['doc'], meta)
                counts = threatmap.counts_of_run(settings, meta)
            except (
                OSError,
                ValueError,
                KeyError,
            ):  # its run is gone or damaged: the row has no numbers, the list goes on
                meta = {}
        out.append(
            dict(
                a,
                state=state,
                report=reports.get(run, '') if run else '',
                numbers=meta.get('summary') or {},
                counts=counts,
                stale=stale,
            )
        )
    return sorted(out, key=lambda a: a['state'] != 'done')


def recent_work(settings: Settings, limit: int = 8) -> list[dict]:
    """Last assessments, coverage results and reports, newest first, each with a one-click link."""
    items = []
    for a in wz.listing(settings)[:limit]:
        d = a['doc']
        items.append(
            {
                'kind': 'Threat assessment',
                'title': d.get('title') or a['id'],
                'url': f'/assess/{a["id"]}',
                'when': a['changed'],
                'utc': a['utc'],
                'sample': d.get('sample'),
                'state': assessment_state(settings, d),
                'id': a['id'],
            }
        )
    for m in runsmod.list_runs(settings, 'coverage')[:limit]:
        st_ = {'created': 'running', 'running': 'running', 'done': 'done', 'failed': 'failed'}.get(
            m.get('status'), m.get('status')
        )
        items.append(
            {
                'kind': 'Log coverage',
                'title': m['params'].get('datasource_file', ''),
                'url': f'/coverage/result/{m["id"]}',
                'when': m.get('created_local', ''),
                'utc': m.get('created', ''),
                'state': st_,
            }
        )
    rs = Store(settings, 'reports')
    for n in rs.list():
        h = rs.history(n)
        try:
            title = rpt.load(rs.read(n)).get('title') or n
        except Exception:
            title = n
        items.append(
            {
                'kind': 'Report',
                'title': title,
                'url': f'/reports/{n}',
                'when': h[0]['date'] if h else '',
                'utc': h[0]['utc'] if h else '',
                'state': 'report',
            }
        )
    items.sort(key=lambda x: x['utc'] or '', reverse=True)
    return items[:limit]
