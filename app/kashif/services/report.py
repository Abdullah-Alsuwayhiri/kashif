"""Report: layout, generated text and export (numbers from the assessment run, never typed).

Text has three layers:
  a. generated sentences – deterministic, from the run data only (counts, gaps, weakest tactics,
     data sources that would add most, techniques visible but not detected); no AI;
  b. every text section is editable before export (stored in reports/<name>.yaml, versioned);
  c. later: optional local-AI drafting through plugins.DRAFTERS (none installed); drafts are marked "AI draft".
House rule of the report layout: no tool names in the body. Generated text never names a tool; user text is checked
and a warning is shown (never changed).
"""

import datetime as dt
import io
import os
import re
from collections.abc import Iterable, Mapping
from html import escape

from ruamel.yaml import YAML

from ..config import Settings
from ..engine.runs import Run
from . import datasources as dsf

TOOL_NAMES = ['DeTT&CT', 'Navigator', 'QRadar', 'Splunk', 'Sigma']
SECTIONS = [  # key, title, kind
    ('purpose', 'Purpose', 'text'),
    ('threat_intro', 'Threat groups – introduction', 'text'),
    ('visibility_lead', 'Visibility – lead', 'text'),
    ('visibility_note', 'Visibility – note', 'text'),
    ('quality_note', 'Data quality – note', 'text'),
    ('detection_lead', 'Detection – lead', 'text'),
    ('scoring_note', 'Detection – scoring note', 'text'),
    ('gaps_intro', 'Gaps and recommendations – introduction', 'text'),
]


def clean_ds(name: str) -> str:
    """A data-source name without the DeTT&CT suffix."""
    return name.replace(' (DeTT&CT)', '').replace(' [DeTT&CT data source]', '')


def _list(items: Iterable[str], n: int = 3) -> str:
    items = list(items)
    if not items:
        return ''
    if len(items) <= n:
        return ', '.join(items[:-1]) + (' and ' if len(items) > 1 else '') + items[-1]
    return ', '.join(items[:n]) + f' and {len(items) - n} more'


def _pl(n: int, w: str) -> str:
    return f'{n} {w}{"" if n == 1 else "s"}'


def generated(res: dict) -> dict[str, str]:
    """Deterministic sentences from the assessment result (same input -> same text)."""
    t = res['totals']
    techs = res['techniques']
    n = t['techniques']
    groups = [g['name'] for g in res['groups']]
    no_vis = [x['id'] for x in techs if x['visibility'] == 0]
    vis_no_det = [x['id'] for x in techs if x['visibility'] > 0 and x['detection'] <= 0]
    weakest = sorted(res['per_tactic'], key=lambda p: (p['det'], p['vis'], p['tactic']))
    adds = [(clean_ds(m), c) for m, c in res['missing_sources']]
    out = {}
    out['purpose'] = (
        f'This report shows how well our log data and detection rules cover the '
        f'{_pl(n, "technique")} used by {_list(groups)}.'
    )
    out['threat_intro'] = (
        f'The threat profile combines {_pl(len(groups), "group")}. '
        f'A darker cell means the technique is used by more of them'
        + (f' (up to {t["max_groups"]}).' if t['max_groups'] > 1 else '.')
    )
    outside = res.get('outside') or []
    if outside:
        doms = '/'.join(dict.fromkeys(o['domain'] for o in outside))
        out['threat_intro'] += (
            f' {_pl(len(outside), "technique")} of the threat '
            f'{"is" if len(outside) == 1 else "are"} outside Enterprise ATT&CK ({doms}: '
            f'{_list([o["id"] for o in outside])}); '
            f'{"it is" if len(outside) == 1 else "they are"} listed separately and not counted '
            'in the matrices or averages.'
        )
    s = f'Average visibility is {t["visibility_pct"]}% of the maximum score. ' + (
        f'{_pl(len(no_vis), "technique")} of {n} {"has" if len(no_vis) == 1 else "have"} no visibility '
        f'({_list(no_vis)}). '
        if no_vis
        else f'All {n} techniques have some visibility. '
    )
    if t['overrides']:
        s += (
            f'{_pl(t["overrides"], "score")} {"was" if t["overrides"] == 1 else "were"} set by hand instead of the '
            'automatic value; the reasons are in the table. '
        )
    if adds:
        s += (
            'The log sources that would add the most visibility are '
            + _list([f'{m} ({_pl(c, "technique")})' for m, c in adds])
            + '.'
        )
    out['visibility_lead'] = s.strip()
    out['visibility_note'] = (
        'Visibility is scored 0–4 from the log sources that are collected for each technique; '
        'a score set by hand shows the automatic value next to it.'
    )
    out['quality_note'] = 'Data quality is scored 0–5 per dimension; 0 means not known or not documented, not bad.'
    s = (
        f'Average detection is {t["detection_pct"]}% of the maximum score. '
        f'{_pl(t["no_detection"], "technique")} of {n} {"has" if t["no_detection"] == 1 else "have"} no detection. '
    )
    if vis_no_det:
        s += (
            f'{_pl(len(vis_no_det), "technique")} {"is" if len(vis_no_det) == 1 else "are"} visible but not detected '
            f'({_list(vis_no_det)}): the data is there, a rule is missing. '
        )
    if weakest:
        w = [p for p in weakest if p['det'] == weakest[0]['det']]
        s += (
            'The weakest tactic'
            + ('s are ' if len(w) > 1 else ' is ')
            + _list([p['tactic'] for p in w])
            + f' ({w[0]["det"]}% detection).'
        )
    out['detection_lead'] = s.strip()
    out['scoring_note'] = (
        'Detection is scored -1 to 5: -1 none, 0 logged for forensics only, 1 basic signature, '
        '2 fair (correlation rule), 3 good, 4 very good, 5 excellent. Scores come from reviewing '
        'each rule against the technique, not from rule names.'
    )
    out['gaps_intro'] = (
        f'{_pl(len(no_vis), "technique")} {"lacks" if len(no_vis) == 1 else "lack"} data and '
        f'{_pl(len(vis_no_det), "technique")} {"has" if len(vis_no_det) == 1 else "have"} data '
        'but no detection. The table lists what to do first.'
    )
    return out


def suggested_gaps(res: dict) -> list[dict]:
    """Default rows for the gaps table (deterministic; edited by the analyst)."""
    rows = []
    no_vis = [x for x in res['techniques'] if x['visibility'] == 0]
    by_missing = {}
    for x in no_vis:
        key = tuple(clean_ds(m) for m in x['missing'])
        by_missing.setdefault(key, []).append(x['id'])
    for missing, ids in by_missing.items():
        rows.append(
            {
                'gap': 'No data to see these techniques.',
                'recommendation': ('Collect: ' + ', '.join(missing) + '.') if missing else 'Find a log source.',
                'techniques': ', '.join(ids),
            }
        )
    vnd = [x['id'] for x in res['techniques'] if x['visibility'] > 0 and x['detection'] <= 0]
    if vnd:
        rows.append(
            {
                'gap': 'Data is collected but no detection rule exists.',
                'recommendation': 'Build and test detection use cases for these techniques.',
                'techniques': ', '.join(vnd),
            }
        )
    return rows


def new_report(run_id: str, res: dict, title: str, author: str, date: str) -> dict:
    """A new report document for an assessment run, with generated texts and suggested gaps."""
    g = generated(res)
    return {
        'report_version': 1,
        'run': run_id,
        'title': title,
        'author': author,
        'date': date,
        'texts': {k: {'text': g[k], 'source': 'generated'} for k, _, _ in SECTIONS},
        'groups': [{'name': x['name'], 'who': '', 'why': '', 'source': x['source']} for x in res['groups']],
        'gap_text': {x['id']: '' for x in res['techniques']},
        'gaps': suggested_gaps(res),
    }


def current(doc: dict, res: dict) -> dict:
    """The report as shown: text still marked 'generated' follows the run data; techniques outside Enterprise
    ATT&CK are left out of the gaps table (they are listed apart)."""
    gen = generated(res)
    texts = {
        k: ({'text': gen[k], 'source': 'generated'} if v.get('source') == 'generated' and k in gen else v)
        for k, v in doc['texts'].items()
    }
    out_ids = {o['id'] for o in res.get('outside') or []}
    gaps = []
    for r in doc.get('gaps') or []:
        ids = [t.strip() for t in str(r.get('techniques') or '').split(',') if t.strip()]
        keep = [t for t in ids if t not in out_ids]
        if ids and not keep:
            continue
        gaps.append({**r, 'techniques': ', '.join(keep)} if len(keep) != len(ids) else r)
    return {**doc, 'texts': texts, 'gaps': gaps}


def dump(doc: dict) -> str:
    """The report document as YAML text."""
    y = YAML()
    y.default_flow_style = False
    y.width = 4096
    y.representer.ignore_aliases = lambda *a: True
    buf = io.StringIO()
    y.dump(doc, buf)
    return buf.getvalue()


def load(text: str) -> dict:
    """A report document from YAML text."""
    return YAML(typ='safe').load(text)


def tool_name_warnings(doc: dict, res: dict) -> list[str]:
    """Tool names found in the report text (sorted)."""
    hits = set()
    texts = [v['text'] for v in doc['texts'].values()] + [
        g.get('who', '') + ' ' + g.get('why', '') for g in doc['groups']
    ]
    texts += [r['gap'] + ' ' + r['recommendation'] for r in doc['gaps']] + list(doc.get('gap_text', {}).values())
    texts += [' '.join(x['basis']) + ' ' + x['det_comment'] for x in res['techniques']]
    for t in texts:
        for name in TOOL_NAMES:
            if name.lower() in (t or '').lower():
                hits.add(name)
    return sorted(hits)


def quality_rows(res: dict, ds_text: str) -> list[dict]:
    """Data quality (5 dimensions) of the data sources the threat's techniques can use (available ones)."""
    used = sorted({clean_ds(a) for x in res['techniques'] for a in x['available']})
    rows = []
    doc = dsf.load(ds_text)
    for ds in doc.get('data_sources') or []:
        name = clean_ds(str(ds.get('data_source_name')))
        if name not in used:
            continue
        details = ds.get('data_source') or []
        for d in details if isinstance(details, list) else [details]:
            dq = d.get('data_quality') or {}
            rows.append(
                {
                    'name': name,
                    'systems': ', '.join(map(str, d.get('applicable_to') or [])),
                    'scores': [dq.get(k, 0) for k in dsf.DQ_DIMENSIONS],
                }
            )
    return rows


def quality_svg(rows: list[dict]) -> str:
    """Dot chart: one row per data-source entry, one column per data-quality dimension (0–5)."""
    from .matrix import FONT, GRID, TEXT, TEXT2, cell_colours

    dims = ['Device', 'Fields', 'Timeliness', 'Consistency', 'Retention']
    lw, cw, rh, top = 210, 92, 28, 76  # 690 px wide: fits A4 without scaling, text 13 px
    width = lw + cw * 5 + 20
    height = top + rh * max(len(rows), 1) + 30
    out = [
        f'<svg viewBox="0 0 {width} {height}" width="{width}" role="img" aria-label="Data quality per log source" '
        f'font-size="13" font-family="{FONT}" class="matrix-svg k-v">',
        f'<text class="tx" x="10" y="22" font-size="16" font-weight="600" fill="{TEXT}">Data quality of the log sources used</text>',
        f'<text class="tx2" x="10" y="40" fill="{TEXT2}">Score 0–5 per dimension; darker and larger = better; 0 = not known.</text>',
    ]
    for i, d in enumerate(dims):
        out.append(
            f'<text class="tx2" x="{lw + i * cw + cw / 2}" y="{top - 2}" text-anchor="middle" fill="{TEXT2}">{d}</text>'
        )
    for r_i, r in enumerate(rows):
        y = top + 8 + r_i * rh
        out.append(
            f'<line x1="10" x2="{width - 10}" y1="{y + rh / 2 + 4}" y2="{y + rh / 2 + 4}" stroke="{GRID}" stroke-width="0.5"/>'
            f'<text class="tx" x="10" y="{y + 12}" fill="{TEXT}">{escape(r["name"][:26])}</text>'
        )
        for i, v in enumerate(r['scores']):
            lv = min(max(int(v or 0), 0), 5)
            fill, text = cell_colours('v', lv)
            cx, rad = lw + i * cw + cw / 2, 6 + (v or 0) * 1.4
            out.append(
                f'<circle class="l{lv}" cx="{cx}" cy="{y + 8}" r="{rad}" fill="{fill}" stroke="{GRID}"><title>{escape(r["name"])} '
                f'({escape(r["systems"])}) {dims[i]}: {v}</title></circle>'
                f'<text class="tx2" x="{cx + rad + 4}" y="{y + 12}" fill="{TEXT2}">{v}</text>'
            )
    out.append('</svg>')
    return '\n'.join(out)


def today_riyadh() -> str:
    """Today's date in Riyadh time (ISO format)."""
    from ..storage.store import DISPLAY_TZ

    return dt.datetime.now(DISPLAY_TZ).date().isoformat()


def apply_form(doc: dict, form: Mapping) -> dict:
    """The report editor's fields onto the report document (used by Save and by the live preview)."""
    for k in ('title', 'author', 'date'):
        if form.get(k) is not None:
            doc[k] = form.get(k).strip()
    for k, _, _ in SECTIONS:
        v = form.get(f'text-{k}')
        if v is not None:
            v = v.replace('\r\n', '\n').strip()
            if v != doc['texts'][k]['text']:
                doc['texts'][k] = {'text': v, 'source': 'edited'}
    for i, g in enumerate(doc['groups']):
        g['who'] = (form.get(f'g-{i}-who') or '').strip()
        g['why'] = (form.get(f'g-{i}-why') or '').strip()
    for tid in list(doc['gap_text']):
        if form.get(f'gap-{tid}') is not None:
            doc['gap_text'][tid] = form.get(f'gap-{tid}').strip()
    rows = []
    idx = sorted({int(m.group(1)) for k in form for m in [re.match(r'^r-(\d+)-gap$', k)] if m})
    for i in idx:
        if form.get(f'r-{i}-remove') == 'yes':
            continue
        row = {k: (form.get(f'r-{i}-{k}') or '').strip() for k in ('gap', 'recommendation', 'techniques')}
        if any(row.values()):
            rows.append(row)
    doc['gaps'] = rows
    return doc


def context(settings: Settings, run: Run, doc: dict) -> dict:
    """Everything the report page needs: the run's results, matrices in the print layout, data quality of the
    log sources used, score scales and tool-name warnings."""
    from ..engine.core import score_scale
    from . import assessment as asm

    res = asm.load_result(run.dir, settings.core)
    ds_in = next(i for i in run.meta()['inputs'] if i['source'].startswith('datasources/'))
    with open(os.path.join(run.dir, 'inputs', ds_in['name'])) as f:
        ds_text = f.read()
    q = quality_rows(res, ds_text)
    doc = current(doc, res)
    return {
        'doc': doc,
        'res': res,
        'run': run,
        'svgs': asm.matrices(res, settings.core, 'print'),
        'quality': q,
        'quality_svg': quality_svg(q) if q else '',
        'sections': SECTIONS,
        'vis_scale': score_scale(settings.core, 'visibility'),
        'det_scale': score_scale(settings.core, 'detection'),
        'warnings_tools': tool_name_warnings(doc, res),
    }
