"""Report: layout, generated text and export (numbers from the assessment run, never typed).

Text has three layers:
  a. generated sentences – deterministic, from the run data only (counts, gaps, weakest tactics,
     data sources that would add most, techniques visible but not detected); no AI;
  b. every text section is editable before export (stored in reports/<name>.yaml, versioned);
  c. later: optional local-AI drafting through a plugin of the kind Drafter (none installed); drafts are marked "AI draft".
House rule of the report layout: no tool names in the body. Generated text never names a tool; user text is checked
and a warning is shown (never changed).
"""

import datetime as dt
import io
import os
import re
from collections.abc import Iterable, Mapping

from ruamel.yaml import YAML

from ..config import Settings
from ..engine.runs import Run
from . import assessment as asm
from . import datasources as dsf
from . import ways as wy
from .assessment import one_group
from .machines import listed
from .numbers import show

TOOL_NAMES = ['DeTT&CT', 'Navigator', 'QRadar', 'Splunk', 'Sigma']
TOP_GAPS = 3  # rows of the gaps table in the summary
SECTIONS = [  # key, title, kind
    ('purpose', 'Purpose', 'text'),
    ('summary', 'Summary', 'text'),
    ('threat_intro', 'Threat groups – introduction', 'text'),
    ('visibility_lead', 'Visibility – lead', 'text'),
    ('visibility_note', 'Visibility – note', 'text'),
    ('quality_note', 'Data quality – note', 'text'),
    ('detection_lead', 'Detection – lead', 'text'),
    ('scoring_note', 'Detection – scoring note', 'text'),
    ('gaps_intro', 'Gaps and recommendations – introduction', 'text'),
]


clean_ds = dsf.clean_name


def _list(items: Iterable[str], n: int = 3) -> str:
    items = list(items)
    if not items:
        return ''
    if len(items) <= n:
        return ', '.join(items[:-1]) + (' and ' if len(items) > 1 else '') + items[-1]
    return ', '.join(items[:n]) + f' and {len(items) - n} more'


def _pl(n: int, w: str) -> str:
    return f'{n} {w}{"" if n == 1 else "s"}'


def _left_out(techs: list[dict]) -> str:
    """The ways that are not counted, in words ('' = none, or a run from before there were two reasons)."""
    ws = [x['ways'] for x in techs if 'not_counted' in (x.get('ways') or {})]
    return wy.left_text(wy.left_out(e for w in ws for e in w['list']), 'in this environment')


def with_names(ids: str | Iterable[str], res: dict) -> list[str]:
    """Technique IDs, or the "Techniques" of a gap as they are typed, with their names: "Spearphishing Attachment (T1566.001)".
    What is not an ID of the results stays as it is."""
    names = {x['id']: x['name'] for x in res['techniques']}
    ids = [t.strip() for t in ids.split(',')] if isinstance(ids, str) else ids
    return [f'{names[t]} ({t})' if t in names else t for t in ids if t]


def _some_more(ways: dict) -> str:
    n = ways.get('some')
    return f' ({n} more on some machines only)' if n else ''


def _none_listed(ways: dict) -> str:
    n = ways.get('none')
    return f'; MITRE lists no ways for {n} more' if n else ''


def title_for(threat: str) -> str:
    """The title a new report gets."""
    return f'Detection coverage assessment: {threat}'


def named(res: dict, doc: dict) -> dict:
    """The results with the name the user gave the threat in the report. Only a threat of one group has a name of its own;
    the run itself is not changed."""
    only = one_group(res) if doc.get('threat_name') else None
    if not only:
        return res
    return {**res, 'groups': [{**g, 'name': doc['threat_name']} if g is only else g for g in res['groups']]}


def generated(res: dict) -> dict[str, str]:
    """Deterministic sentences from the assessment result (same input -> same text)."""
    t = res['totals']
    techs = asm.counted(res['techniques'])
    n = t.get('counted', t['techniques'])
    groups = [g['name'] for g in res['groups']]
    no_vis = [x['id'] for x in techs if x['visibility'] == 0]
    vis_no_det = [x['id'] for x in techs if x['visibility'] > 0 and asm.no_rule(x)]
    some = [x for x in techs if x['detection'] <= 0 and x.get('limited')]
    weakest = sorted(res['per_tactic'], key=lambda p: (p['det'], p['vis'], p['tactic']))
    adds = [(clean_ds(m), c) for m, c in res['missing_sources']]
    out = {}
    out['purpose'] = (
        f'This report shows how well our log data and detection rules cover the '
        f'{_pl(t["techniques"], "technique")} used by {_list(groups)}.'
    )
    only = one_group(res)
    out['summary'] = summary(res, suggested_gaps(res))
    out['threat_intro'] = (
        f'The threat profile is one group: {only["name"]}.'
        if only
        else f'The threat profile combines {_pl(len(groups), "group")}. '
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
    silent = res.get('no_logs') or []  # machine groups without any log source: no number says anything about them
    s = (
        f'Average visibility: {show(t["visibility_pct"])} of the maximum score. '
        if t['visibility_pct'] is None
        else (f'Average visibility is {t["visibility_pct"]}% of the maximum score. ')
    )
    s += (
        f'{_pl(len(no_vis), "technique")} of {n} {"has" if len(no_vis) == 1 else "have"} no visibility '
        f'({_list(no_vis)}). '
        if no_vis
        else ''
        if not n
        else f'All {n} techniques have some visibility. '
        if not silent
        else f'All {n} techniques have some visibility on the machine groups that have log sources. '
    )
    s += ''.join(f'{g}: no log sources, not included in this number. ' for g in silent)
    s += f'{left} ' if (left := asm.left_out_text(res)) else ''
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
        f'Average detection is {t["detection_pct"]}% of the maximum score (no detection counts as 0). '
        f'{_pl(t["no_detection"], "technique")} of {n} {"has" if t["no_detection"] == 1 else "have"} no detection. '
        if n
        else f'Average detection: {show(None)}. '
    )
    if some:
        s += (
            f'{_pl(len(some), "technique")} {"has" if len(some) == 1 else "have"} a rule on some machine groups that the score '
            f'for all machines leaves out: {"; ".join(f"{x["name"]} ({x["id"]}): {asm.limited_text(x)}" for x in some[:4])}'
            + (f'; and {len(some) - 4} more. ' if len(some) > 4 else '. ')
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
    if (w := res.get('ways') or {}).get('reviewed'):
        kind = 'counted way' if 'not_counted' in w else 'applicable way'
        s += (
            f' The known ways to carry out a technique were checked for {w["reviewed"]} of '
            f'{_pl(w.get("of", n), "technique")}{_none_listed(w)}: '
            f'{w["covered"]} of {_pl(w["applicable"], kind)} {"has" if w["covered"] == 1 else "have"} a rule{_some_more(w)}, and '
            f'{_pl(w["full"], "technique")} {"has" if w["full"] == 1 else "have"} one for every way. '
            + (f'Ways not counted: {left}. ' if (left := _left_out(techs)) else '')
            + 'This count is a guide, not a measurement.'
        )
    out['detection_lead'] = s.strip()
    out['scoring_note'] = (
        'Detection is scored -1 to 5: -1 none, 0 logged for forensics only, 1 basic signature, '
        '2 fair (correlation rule), 3 good, 4 very good, 5 excellent. Each score was filled in from the highest-scored rule of '
        'the technique, or set by hand'
        + ('; the table says which. ' if res.get('schema') else '. ')
        + 'With several rules the highest score counts, because an average would go down when a rule is added. '
        'The percentages in this report are an average of these scores.'
    )
    parts = []  # a part whose count is zero is left out
    if no_vis:
        parts.append(f'{_pl(len(no_vis), "technique")} {"lacks" if len(no_vis) == 1 else "lack"} data')
    if vis_no_det:
        has = 'has' if len(vis_no_det) == 1 else 'have'
        parts.append(f'{_pl(len(vis_no_det), "technique")} {has} data but no detection')
    if some:
        parts.append(
            f'{_pl(len(some), "technique")} {"has" if len(some) == 1 else "have"} a rule for some machines only'
        )
    out['gaps_intro'] = (
        listed(parts) or ('Every technique has data and a detection' if n else 'No technique of this threat is counted')
    ) + '.'
    if suggested_gaps(res):
        out['gaps_intro'] += ' The table lists what to do first.'
    if partly := [x['id'] for x in techs if wy.is_partly(x)]:
        how = 'not in every known way' + (' or not on every machine' if (res.get('ways') or {}).get('some') else '')
        out['gaps_intro'] += (
            f' {_pl(len(partly), "technique")} {"is" if len(partly) == 1 else "are"} partly covered '
            f'(detected, but {how}): {_list(with_names(partly, res))}.'
        )
    return out


def summary(res: dict, gaps: list[dict]) -> str:
    """The short summary on page 1, one fact per line: the averages, the ways and the first rows of the gaps table."""
    t, w = res['totals'], res.get('ways') or {}
    out = [
        f'Average visibility: {show(t["visibility_pct"])} of the maximum score.',
        *(f'{g}: no log sources, not included in this number.' for g in res.get('no_logs') or []),
        f'Average detection: {show(t["detection_pct"])} of the maximum score.',
    ]
    if w.get('reviewed'):
        n = t['techniques']
        out.append(
            f'Ways covered: {w["covered"]} of {w["applicable"]} known ways have a rule{_some_more(w)} '
            f'({w["reviewed"]} of {_pl(w.get("of", n), "technique")} checked{_none_listed(w)}).'
        )
    if top := gaps[:TOP_GAPS]:
        out.append('Top gaps:' if len(top) > 1 else 'Top gap:')
        for i, r in enumerate(top, 1):
            ids = _list(with_names(str(r.get('techniques') or ''), res), 4)
            out.append(f'{i}. {ids + ": " if ids else ""}{r["gap"]}')
        if more := len(gaps) - len(top):
            out.append(f'and {more} more, see Gaps and recommendations')
    return '\n'.join(out)


def suggested_gaps(res: dict) -> list[dict]:
    """Default rows for the gaps table (deterministic; edited by the analyst)."""
    rows = []
    no_vis = [x for x in asm.counted(res['techniques']) if x['visibility'] == 0]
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
    return rows + _limited_rows(res) + _no_rule_rows(res) + _partly_rows(res)


NO_RULE = 'No rule, although the data is collected'
NOT_CHECKED = ('Its ways are not checked yet: check them first.', 'Their ways are not checked yet: check them first.')
WORDS_BEFORE = {  # reports from before 1.1.0 keep their gap rows in the file, in these words
    NO_RULE: 'Data is collected but no detection rule exists',
    NOT_CHECKED[0]: 'Review its known ways first.',
    NOT_CHECKED[1]: 'Review their known ways first.',
}


def _words_before(row: dict) -> tuple[str, str, str]:
    gap, text = row['gap'], row['recommendation']
    for now, then in WORDS_BEFORE.items():
        gap, text = gap.replace(now, then), text.replace(now, then)
    return gap, text, row['techniques']


def _no_rule_rows(res: dict) -> list[dict]:
    """Seen but not detected: the techniques without open ways together, and one row per technique that names its open ways."""
    return _plain_rows(res) + _named_rows(res)


def _undetected(res: dict) -> list[dict]:
    return [x for x in asm.counted(res['techniques']) if x['visibility'] > 0 and asm.no_rule(x)]


def _limited_rows(res: dict) -> list[dict]:
    """Seen, and there is a rule, but only for some machine groups: one row per set of groups. It is never called "no rule"."""
    rows: dict[str, list[dict]] = {}
    for x in asm.counted(res['techniques']):
        if x['visibility'] > 0 and x['detection'] <= 0 and x.get('limited'):
            rows.setdefault(asm.limited_text(x), []).append(x)
    out = []
    for text, xs in rows.items():
        named = {g.casefold() for g in xs[0]['limited']['groups']}
        others = [g for g in res.get('machine_groups') or [] if g.casefold() not in named]
        if xs[0]['limited'].get('all'):
            do = 'The rules reach every machine group together: open step 3 and save the score per machine group that they give.'
        else:
            do = f'Extend detection to the other machines{f" ({listed(others)})" if others else ""}, or say that the technique does not matter there.'
        out.append(
            {
                'gap': f'Data is collected, and {text}.',
                'recommendation': do,
                'techniques': ', '.join(x['id'] for x in xs),
            }
        )
    return out


def _plain_rows(res: dict) -> list[dict]:
    """Those without open ways. In a run with reviewed ways, the ones whose ways nobody reviewed have a row that says so."""
    plain = [x for x in _undetected(res) if not _open(x)]
    any_way = (res.get('ways') or {}).get('reviewed')
    todo = [x for x in plain if any_way and not x.get('ways') and not x.get('no_ways')]
    rows = []
    for techs, first in ((todo, True), ([x for x in plain if x not in todo], False)):
        if techs:
            one = len(techs) == 1
            text = f'Build and test detection use cases for {"this technique" if one else "these techniques"}.'
            if first:
                text = f'{NOT_CHECKED[0 if one else 1]} {text}'
            rows.append({'gap': f'{NO_RULE}.', 'recommendation': text, 'techniques': ', '.join(x['id'] for x in techs)})
    return rows


def _named_rows(res: dict) -> list[dict]:
    rows = []
    for x in _undetected(res):
        if _open(x):
            gap = (
                NO_RULE if not x['ways']['covered'] else 'Data is collected but the score says that nothing is detected'
            )
            rows.append(_ways_row(f'{gap}: {_of_ways(x)}.', x))
    return rows


def _partly_rows(res: dict) -> list[dict]:
    """Detected, but not in every known way: one row per technique that names its open ways."""
    return [_ways_row(f'Partly covered: {_of_ways(x)}.', x) for x in asm.counted(res['techniques']) if wy.is_partly(x)]


def _open(x: dict) -> list[str]:
    """The counted ways of a technique that no rule detects."""
    return [w['way'] for w in wy.open_ways(x.get('ways'))]


def _of_ways(x: dict) -> str:
    c, n = x['ways']['covered'], x['ways']['applicable']
    return f'{c} of {_pl(n, "way")} {"has" if c == 1 or n == 1 else "have"} a rule{_some_more(x["ways"])}'


def _ways_row(gap: str, x: dict) -> dict:
    ways = _open(x)
    some = [f'{w["way"]} ({wy.only_on(w["at"])})' for w in x['ways']['list'] if w.get('state') == wy.PART]
    text = (
        [f'Build and test detection use cases for the open way{"" if len(ways) == 1 else "s"}: {"; ".join(ways)}.']
        if ways
        else []
    )
    text += [f'Extend the rules to the other machines for: {"; ".join(some)}.'] if some else []
    if rules := x.get('unanswered'):  # never "build a rule" for something the user may have already
        these = f'the rule {rules[0]}' if len(rules) == 1 else f'the rules {listed(rules)}'
        text = [
            f'First answer which of the ways {these} {"catches" if len(rules) == 1 else "catch"}. Then, for what is still open:',
            *text,
        ]
    text = ' '.join(text)
    return {'gap': gap, 'recommendation': text, 'techniques': x['id']}


def _follow_generator(rows: list[dict], res: dict) -> list[dict]:
    """Reports made by earlier versions: a row that is still word for word what was generated then becomes the rows generated now.
    A row the user changed stays, and one the user removed stays away. A run without reviewed ways keeps its rows as they are."""
    same = {_words_before(g): g for g in suggested_gaps(res)}
    rows = [same.get((r.get('gap'), r.get('recommendation'), r.get('techniques')), r) for r in rows]
    if not (res.get('ways') or {}).get('reviewed'):
        return rows
    no_rule = WORDS_BEFORE[NO_RULE]
    vnd = [x['id'] for x in _undetected(res)]
    plain = [x['id'] for x in _undetected(res) if not _open(x)]
    partly = [x['id'] for x in res['techniques'] if wy.is_partly(x)]
    these = 'Build and test detection use cases for these techniques.'
    then = [
        (f'{no_rule}.', these, plain, _plain_rows),  # the rows with open ways were rows of their own already
        (f'{no_rule}.', these, vnd, _no_rule_rows),  # before the rows named the open ways
        (
            'Partly covered: detected, but not in every known way.',
            'Build and test detection use cases for the ways listed as “Not covered” in the detection table.',
            partly,
            _partly_rows,
        ),
    ]
    now = {(gap, text, ', '.join(ids)): make for gap, text, ids, make in then if ids}
    out = []
    for r in rows:
        make = now.get((r.get('gap'), r.get('recommendation'), r.get('techniques')))
        out += make(res) if make else [r]
    return out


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
        for k, v in (
            {'summary': {'source': 'generated'}} | doc['texts']
        ).items()  # reports from before the summary get one
    }
    out_ids = {o['id'] for o in res.get('outside') or []}
    gaps = []
    for r in _follow_generator(doc.get('gaps') or [], res):
        ids = [t.strip() for t in str(r.get('techniques') or '').split(',') if t.strip()]
        keep = [t for t in ids if t not in out_ids]
        if ids and not keep:
            continue
        gaps.append({**r, 'techniques': ', '.join(keep)} if len(keep) != len(ids) else r)
    if texts['summary']['source'] == 'generated':  # it follows the gaps table, also where the user changed that
        texts['summary']['text'] = summary(res, gaps)
    groups = doc['groups']
    if doc.get('threat_name') and one_group(res) and len(groups) == len(res['groups']):
        groups = [{**g, 'name': r['name']} for g, r in zip(groups, res['groups'], strict=True)]
    return {**doc, 'texts': texts, 'gaps': gaps, 'groups': groups}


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
    texts += [x['ways']['text'] for x in res['techniques'] if x.get('ways')]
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
                    'start': dsf.is_start(d.get('comment') or '', dq),
                }
            )
    return rows


def quality_start(rows: list[dict]) -> str:
    """The line above the data-quality table while some of its log sources still have their starting quality ('' = none has)."""
    total = len({r['name'] for r in rows})
    left = [r for r in rows if r['start']]
    n, values = len({r['name'] for r in left}), {r['scores'][0] for r in left}
    if not n:
        return ''
    if total == 1:
        who = 'This log source has not been reviewed'
    elif n == total:
        who = f'None of these {total} log sources has been reviewed'
    else:
        who = f'{n} of these {total} log sources {"has" if n == 1 else "have"} not been reviewed'
    what = (
        f'{values.pop()} is a starting value, not a measurement'
        if len(values) == 1
        else 'their scores are starting values, not measurements'
    )
    return f'{who}: {what}.'


QUALITY_HEAD = ['Device', 'Fields', 'Timeliness', 'Consistency', 'Retention']


def quality_dot(v: int | None) -> str:
    """The dot of one data-quality score (0–5): darker and larger = better."""
    from .matrix import GRID, cell_colours

    lv = min(max(int(v or 0), 0), 5)
    fill, _ = cell_colours('v', lv)
    return (
        f'<svg class="qdot" viewBox="0 0 28 28" width="24" height="24" aria-hidden="true">'
        f'<circle class="l{lv}" cx="14" cy="14" r="{6 + lv * 1.4:g}" fill="{fill}" stroke="{GRID}"/></svg>'
    )


def css_string(text: str) -> str:
    """Any text as a CSS string that is safe inside <style>."""
    safe = lambda c: c if c.isascii() and (c.isalnum() or c in ' .,-:') else f'\\{ord(c):x} '
    return '"' + ''.join(safe(c) for c in ' '.join(text.split())) + '"'


def today_riyadh() -> str:
    """Today's date in Riyadh time (ISO format)."""
    from ..storage.store import DISPLAY_TZ

    return dt.datetime.now(DISPLAY_TZ).date().isoformat()


def apply_form(doc: dict, form: Mapping) -> dict:
    """The report editor's fields onto the report document (used by Save and by the live preview)."""
    for k in ('title', 'author', 'date'):
        if form.get(k) is not None:
            doc[k] = form.get(k).strip()
    new, old = ' '.join((form.get('threat_name') or '').split()), form.get('threat_name_was') or ''
    if new and new != old:  # the texts and the table follow in current(); a title the user wrote stays
        doc['threat_name'] = new
        doc['title'] = title_for(new) if doc['title'] == title_for(old) else doc['title']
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

    res = named(asm.load_result(run.dir, settings.core), doc)
    ds_in = next(i for i in run.meta()['inputs'] if i['source'].startswith('datasources/'))
    with open(os.path.join(run.dir, 'inputs', ds_in['name'])) as f:
        ds_text = f.read()
    q = quality_rows(res, ds_text)
    doc = current(doc, res)
    return {
        'doc': doc,
        'res': res,
        'threat_name': (one_group(res) or {}).get('name', ''),
        'run': run,
        'svgs': asm.matrices(res, settings.core, 'print'),
        'quality': q,
        'quality_start': quality_start(q),
        'logs_state': dsf.review_state(ds_text, {a for x in res['techniques'] for a in x['available']}),
        'quality_head': QUALITY_HEAD,
        'quality_dot': quality_dot,
        'with_names': lambda ids: ', '.join(with_names(str(ids or ''), res)),
        'css_title': css_string(doc['title']),
        'sections': SECTIONS,
        'vis_scale': score_scale(settings.core, 'visibility'),
        'det_scale': score_scale(settings.core, 'detection'),
        'warnings_tools': tool_name_warnings(doc, res),
    }
