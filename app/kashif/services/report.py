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
from types import MappingProxyType

from ruamel.yaml import YAML

from ..config import Settings
from ..engine.runs import Run
from . import assessment as asm
from . import datasources as dsf
from . import percent, rule_sources, states, threatmap, words
from . import ways as wy
from .assessment import one_group
from .machines import listed

TOOL_NAMES = ['DeTT&CT', 'Navigator', 'QRadar', 'Splunk', 'Sigma']
TOP_GAPS = 3  # rows of the gaps table in the summary
NAMED = 10  # techniques named in one row of page 1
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
    return f'; no ways listed for {n} more' if n else ''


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
    no_vis = [x['id'] for x in techs if not _seen(x)]
    vis_no_det = [x['id'] for x in techs if _seen(x) and asm.no_rule(x)]
    no_rule = [x['id'] for x in techs if _seen(x) and asm.no_rule(x) and not x.get('basis')]
    some = [x for x in techs if x['detection'] <= 0 and x.get('limited')]
    weakest = sorted(res['per_tactic'], key=lambda p: (p['det'], p['vis'], p['tactic']))
    said = percent.result(res)
    adds = [(clean_ds(m), c) for m, c in res['missing_sources']]
    out = {}
    out['purpose'] = f'Visibility and rules for the {_pl(t["techniques"], "technique")} of {_list(groups)}.'
    only = one_group(res)
    out['summary'] = summary(res, suggested_gaps(res))
    out['threat_intro'] = f'One group: {only["name"]}.' if only else f'{_pl(len(groups), "group")}.'
    if outside := res.get('outside') or []:
        doms = '/'.join(dict.fromkeys(o['domain'] for o in outside))
        out['threat_intro'] += f' Outside Enterprise ATT&CK, not counted ({doms}): {_list([o["id"] for o in outside])}.'
    s = [f'Average visibility: {said["visibility"]} of the maximum score.']
    if n:
        s.append(f'Not visible: {len(no_vis)} of {_pl(n, "technique")}{f" ({_list(no_vis)})" if no_vis else ""}.')
    # machine groups without any log source: no number says anything about them
    s += [f'No logs: {g} (not in this number).' for g in res.get('no_logs') or []]
    s += [f'{left}.'] if (left := asm.left_out_text(res)) else []
    if t['overrides']:
        s.append(f'Scores by hand: {t["overrides"]}, with the reason in the table.')
    if adds:
        s.append(f'Logs to add: {_list([f"{m} ({_pl(c, 'technique')})" for m, c in adds])}.')
    out['visibility_lead'] = ' '.join(s)
    out['visibility_note'] = (
        'Visibility: 0 to 4, from the logs that are collected, on the best machine group. A score by hand shows the automatic value beside it.'
    )
    out['quality_note'] = 'Quality: 0 to 5 for each part. 0 means not known or not documented, not bad.'
    s = [f'Average score: {said["detection"]} of the maximum (no score counts as 0).']
    if n:
        s.append(f'Without a score of 1 or more: {t["no_detection"]} of {_pl(n, "technique")}.')
    if some:
        more = f'; and {len(some) - 4} more' if len(some) > 4 else ''
        s.append(
            f'Rule on some machines, not in the score for all: {len(some)} '
            f'({"; ".join(f"{x["name"]} ({x["id"]}): {asm.limited_text(x)}" for x in some[:4])}{more}).'
        )
    if vis_no_det:
        s.append(f'Visible, without a score of 1 or more: {len(vis_no_det)} ({_list(vis_no_det)}).')
    if weakest:
        w = [p for p in weakest if p['det'] == weakest[0]['det']]
        s.append(
            f'Lowest score: {_list([p["tactic"] for p in w])} ({percent.result(res, w[0]["tactic"], w[0])["detection"]}).'
        )
    if (w := res.get('ways') or {}).get('reviewed'):
        s.append(
            f'Ways: {w["covered"]} of {w["applicable"]} with a rule{_some_more(w)}; '
            f'reviewed for {w["reviewed"]} of {_pl(w.get("of", n), "technique")}{_none_listed(w)}.'
        )
        s += [f'Ways not counted: {left}.'] if (left := _left_out(techs)) else []
        s.append('Ways are a guide, not a measurement.')
    out['detection_lead'] = ' '.join(s)
    out['scoring_note'] = (
        'Score: none, 0 logged for forensics only, 1 basic signature, '
        '2 fair (correlation rule), 3 good, 4 very good, 5 excellent. From the highest rule of the technique, or by hand'
        + ('; the table says which. ' if res.get('schema') else '. ')
        + 'An average of the rules would go down when a rule is added. The percentages are an average of these scores. '
        'No rule was tested.'
    )
    parts = []  # a part whose count is zero is left out
    if no_vis:
        parts.append(f'{NOW["no_data"].rstrip(".")}: {len(no_vis)}')
    if no_rule:
        parts.append(f'{NO_RULE}: {len(no_rule)}')
    if more := len(vis_no_det) - len(no_rule):
        parts.append(f'{NOW["no_score"]}: {more}')
    if some:
        parts.append(f'Rule on some machines, not in the score for all: {len(some)}')
    out['gaps_intro'] = (
        '. '.join(parts) or ('Every technique is visible and has a score' if n else 'No technique is counted')
    ) + '.'
    if partly := [x['id'] for x in techs if wy.is_partly(x)]:
        out['gaps_intro'] += f' With a rule, ways open: {len(partly)} ({_list(with_names(partly, res))}).'
    return out


def summary(res: dict, gaps: list[dict]) -> str:
    """The short summary on page 1, one fact per line: the averages, the ways and the first rows of the gaps table."""
    t, w, said = res['totals'], res.get('ways') or {}, percent.result(res)
    out = [
        f'Average visibility: {said["visibility"]} of the maximum score.',
        *(f'No logs: {g} (not in this number).' for g in res.get('no_logs') or []),
        f'Average score: {said["detection"]} of the maximum.',
    ]
    if w.get('reviewed'):
        out.append(
            f'Ways: {w["covered"]} of {w["applicable"]} with a rule{_some_more(w)} '
            f'(reviewed for {w["reviewed"]} of {_pl(w.get("of", t["techniques"]), "technique")}{_none_listed(w)}).'
        )
    if top := gaps[:TOP_GAPS]:
        out.append('Top gaps:' if len(top) > 1 else 'Top gap:')
        for i, r in enumerate(top, 1):
            ids = _list(with_names(str(r.get('techniques') or ''), res), 4)
            out.append(f'{i}. {ids + ": " if ids else ""}{r["gap"]}')
        if more := len(gaps) - len(top):
            out.append(f'and {more} more, see Gaps and recommendations')
    return '\n'.join(out)


def suggested_gaps(res: dict, say: Mapping = MappingProxyType({})) -> list[dict]:
    """Default rows for the gaps table (deterministic; edited by the analyst). say = the words, NOW or those of an earlier version."""
    say = say or NOW
    rows = []
    no_vis = [x for x in asm.counted(res['techniques']) if not _seen(x, say)]
    by_missing = {}
    for x in no_vis:
        key = tuple(clean_ds(m) for m in x['missing'])
        by_missing.setdefault(key, []).append(x['id'])
    for missing, ids in by_missing.items():
        rows.append(
            {
                'gap': say['no_data'],
                'recommendation': f'{say["collect"]}{", ".join(missing)}.' if missing else say['find'],
                'techniques': ', '.join(ids),
            }
        )
    return rows + _limited_rows(res, say) + _no_rule_rows(res, say) + _partly_rows(res, say)


def _limited_then(x: dict) -> str:
    """asm.limited_text() as it was before 1.2.0."""
    what = 'a rule exists' if len(x['limited']['rules']) == 1 else 'rules exist'
    return f'{what} for {listed(x["limited"]["groups"])}{"" if x["limited"].get("all") else " only"}'


def _ways_then(x: dict) -> str:
    c, n = x['ways']['covered'], x['ways']['applicable']
    return f'{c} of {_pl(n, "way")} {"has" if c == 1 or n == 1 else "have"} a rule{_some_more(x["ways"])}'


# The words of the gap rows. A report keeps its rows in the file, in the words of the version that made it: THEN = 1.1.0 and before 1.2.0.
# The rows of both are made by the same functions, so an old row that nobody changed is found again and shown in the words of now
NOW = {
    'best': True,  # the states as on the Map: see _seen() and _named()
    'no_data': 'Not visible.',
    'collect': 'Add logs: ',
    'find': 'Find a log.',
    'no_rule': 'Visible, no rule',
    'no_score': 'Visible, rule without a score of 1 or more',
    'limited': lambda x: f'{asm.limited_text(x)[0].upper()}{asm.limited_text(x)[1:]}.',
    'all_groups': 'Save one score for each machine group (step Rules).',
    'extend': lambda others: f'Extend rule: {listed(others)}.' if others else 'Extend rule to all machines.',
    'build': ('Write and test a rule.', 'Write and test rules.'),
    'review': ('Review its ways first.', 'Review their ways first.'),
    'of_ways': lambda x: f'ways {x["ways"]["covered"]} of {x["ways"]["applicable"]}{_some_more(x["ways"])}',
    'partly': 'With a rule, ways open',
    'open_ways': ('Write a rule for: ', 'Write rules for: '),
    'extend_ways': 'Extend rules to the other machines for: ',
    'answer': lambda rules: f'First review the ways of {listed(rules)}. Then:',
}
THEN = {
    'no_data': 'No data to see these techniques.',
    'collect': 'Collect: ',
    'find': 'Find a log source.',
    'no_rule': 'No rule, although the data is collected',
    'no_score': 'Data is collected but the score says that nothing is detected',
    'limited': lambda x: f'Data is collected, and {_limited_then(x)}.',
    'all_groups': 'The rules reach every machine group together: open step 3 and save the score per machine group that they give.',
    'extend': lambda others: (
        f'Extend detection to the other machines{f" ({listed(others)})" if others else ""}, or say that the technique does not matter there.'
    ),
    'build': (
        'Build and test detection use cases for this technique.',
        'Build and test detection use cases for these techniques.',
    ),
    'review': (
        'Its ways are not answered yet: answer them first.',
        'Their ways are not answered yet: answer them first.',
    ),
    'of_ways': _ways_then,
    'partly': 'Partly covered',
    'open_ways': (
        'Build and test detection use cases for the open way: ',
        'Build and test detection use cases for the open ways: ',
    ),
    'extend_ways': 'Extend the rules to the other machines for: ',
    'answer': lambda rules: (
        f'First answer which of the ways the rule{f" {rules[0]} covers" if len(rules) == 1 else f"s {listed(rules)} cover"}. '
        'Then, for what is still open:'
    ),
}
WAS = {**NOW, 'best': False}  # the rows of before 1.2.0 in the words of now
NO_RULE = NOW['no_rule']
WORDS_1_1 = {
    THEN['review'][0]: 'Its ways are not checked yet: check them first.',
    THEN['review'][1]: 'Their ways are not checked yet: check them first.',
    ' covers. Then, for what': ' catches. Then, for what',
    ' cover. Then, for what': ' catch. Then, for what',
}
WORDS_BEFORE = {  # before 1.1.0
    **WORDS_1_1,
    THEN['no_rule']: 'Data is collected but no detection rule exists',
    THEN['review'][0]: 'Review its known ways first.',
    THEN['review'][1]: 'Review their known ways first.',
}


def _words_before(row: dict, words: dict[str, str] = WORDS_BEFORE) -> tuple[str, str, str]:
    gap, text = row['gap'], row['recommendation']
    for now, then in words.items():
        gap, text = gap.replace(now, then), text.replace(now, then)
    return gap, text, row['techniques']


def _no_rule_rows(res: dict, say: Mapping = NOW) -> list[dict]:
    """Seen but not detected: the techniques without open ways together, and one row per technique that names its open ways."""
    return _plain_rows(res, say) + _named_rows(res, say)


def _seen(x: dict, say: Mapping = MappingProxyType({'best': True})) -> bool:
    """Does a log show the technique on at least one machine group? DeTT&CT's score for all groups together can be 0 although one group sees it:
    before 1.2.0 such a technique stood under "not visible", which the Map does not say."""
    best = any(g['score'] for g in x.get('visibility_groups') or [])
    return x['visibility'] > 0 or bool(say.get('best') and best)


def _named(x: dict, say: Mapping) -> bool:
    """Is there a rule, only without a score of 1 or more? Then it is not "no rule"."""
    return bool(say.get('best') and x.get('basis'))


def _undetected(res: dict, say: Mapping = MappingProxyType({'best': True})) -> list[dict]:
    return [x for x in asm.counted(res['techniques']) if _seen(x, say) and asm.no_rule(x)]


def _limited_rows(res: dict, say: Mapping = NOW) -> list[dict]:
    """Seen, and there is a rule, but only for some machine groups: one row per set of groups. It is never called "no rule"."""
    rows: dict[str, list[dict]] = {}
    for x in asm.counted(res['techniques']):
        if _seen(x, say) and x['detection'] <= 0 and x.get('limited'):
            rows.setdefault(say['limited'](x), []).append(x)
    out = []
    for gap, xs in rows.items():
        named = {g.casefold() for g in xs[0]['limited']['groups']}
        others = [g for g in res.get('machine_groups') or [] if g.casefold() not in named]
        do = say['all_groups'] if xs[0]['limited'].get('all') else say['extend'](others)
        out.append({'gap': gap, 'recommendation': do, 'techniques': ', '.join(x['id'] for x in xs)})
    return out


def _plain_rows(res: dict, say: Mapping = NOW) -> list[dict]:
    """Those without open ways. In a run with reviewed ways, the ones whose ways nobody reviewed have a row that says so."""
    plain = [x for x in _undetected(res, say) if not _open(x)]
    scored = [x for x in plain if _named(x, say)]
    plain = [x for x in plain if x not in scored]
    any_way = (res.get('ways') or {}).get('reviewed')
    todo = [x for x in plain if any_way and not x.get('ways') and not x.get('no_ways')]
    rows = []
    for techs, first in ((todo, True), ([x for x in plain if x not in todo], False)):
        if techs:
            many = len(techs) > 1
            text = f'{say["review"][many]} {say["build"][many]}' if first else say['build'][many]
            rows.append(
                {'gap': f'{say["no_rule"]}.', 'recommendation': text, 'techniques': ', '.join(x['id'] for x in techs)}
            )
    if scored:
        ids = ', '.join(x['id'] for x in scored)
        rows.append(
            {'gap': f'{say["no_score"]}.', 'recommendation': 'Review the rule and its score.', 'techniques': ids}
        )
    return rows


def _named_rows(res: dict, say: Mapping = NOW) -> list[dict]:
    rows = []
    for x in _undetected(res, say):
        if _open(x):
            gap = say['no_score' if x['ways']['covered'] or _named(x, say) else 'no_rule']
            rows.append(_ways_row(f'{gap}: {say["of_ways"](x)}.', x, say))
    return rows


def _partly_rows(res: dict, say: Mapping = NOW) -> list[dict]:
    """Detected, but not in every known way: one row per technique that names its open ways."""
    return [
        _ways_row(f'{say["partly"]}: {say["of_ways"](x)}.', x, say)
        for x in asm.counted(res['techniques'])
        if wy.is_partly(x)
    ]


def _open(x: dict) -> list[str]:
    """The counted ways of a technique that no rule detects."""
    return [w['way'] for w in wy.open_ways(x.get('ways'))]


def _ways_row(gap: str, x: dict, say: Mapping) -> dict:
    ways = _open(x)
    some = [f'{w["way"]} ({wy.only_on(w["at"])})' for w in x['ways']['list'] if w.get('state') == wy.PART]
    text = [f'{say["open_ways"][len(ways) > 1]}{"; ".join(ways)}.'] if ways else []
    text += [f'{say["extend_ways"]}{"; ".join(some)}.'] if some else []
    if rules := x.get('unanswered'):  # never "build a rule" for something the user may have already
        text = [say['answer'](rules), *text]
    return {'gap': gap, 'recommendation': ' '.join(text), 'techniques': x['id']}


def _follow_generator(rows: list[dict], res: dict) -> list[dict]:
    """Reports made by earlier versions: a row that is still word for word what was generated then becomes the rows generated now.
    A row the user changed stays, and one the user removed stays away. A run without reviewed ways keeps its rows as they are."""
    was, now = suggested_gaps(res, WAS), suggested_gaps(res)
    pairs = list(zip(suggested_gaps(res, THEN), was, strict=True))
    same = {_words_before(old, words): now for words in (WORDS_BEFORE, WORDS_1_1, {}) for old, now in pairs}
    rows = [same.get((r.get('gap'), r.get('recommendation'), r.get('techniques')), r) for r in rows]
    if rows == was:  # nobody changed a row
        return now
    if not (res.get('ways') or {}).get('reviewed'):
        return rows
    no_rule = WORDS_BEFORE[THEN['no_rule']]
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
    make_now = {(gap, text, ', '.join(ids)): make for gap, text, ids, make in then if ids}
    out = []
    for r in rows:
        make = make_now.get((r.get('gap'), r.get('recommendation'), r.get('techniques')))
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


def _needs_a_log(row: dict) -> bool:
    """Is this row about a log that nobody collects? Then somebody has to decide it first."""
    return row.get('gap') in (NOW['no_data'], THEN['no_data']) or str(row.get('recommendation') or '').startswith(
        (NOW['collect'], THEN['collect'])
    )


def _short(text: str, n: int = 190) -> str:
    text = ' '.join(str(text or '').split())
    return text if len(text) <= n else text[: text.rfind(' ', 0, n)].rstrip(' ,;:') + ' …'


def first_page(settings: Settings, run: Run, res: dict, doc: dict) -> dict:
    """Page 1 of a report and the map of page 2, from the run only: the formula, the counts (services/states.py), what the team can do
    without a decision, and a suggestion for the decision. Nothing here is stored; the report keeps only the decision a person wrote."""
    view, rules = threatmap.of_run(settings.core, run, res)
    published = rule_sources.published(settings)
    cells = threatmap.cells(settings.core, view, rules, saved=True)
    n = states.count(c.state for c in cells)
    meta = run.meta()
    logs = next((i['source'] for i in meta['inputs'] if i['source'].startswith('datasources/')), '')
    rows = [r for r in doc['gaps'] if not _needs_a_log(r)]
    team = _team(rows, res, {c.id: c for c in cells}, published)
    return {
        'formula': {
            'threat': _list([g['name'] for g in res['groups']], 2),
            'logs': logs.removeprefix('datasources/').removesuffix('.yaml'),
            'rules': (meta.get('params') or {}).get('rule_set') or '',
        },
        'made_with': {'dettect': meta.get('dettect') or '2.2.0', 'attack': meta.get('attack') or '18.1'},
        'counts': n,
        'field': threatmap.field(settings.core, cells),
        'team': team[:TOP_GAPS],
        'team_more': max(len(team) - TOP_GAPS, 0),
        'best': {
            c.id: c.best for c in cells
        },  # the visibility on the machine group that sees the technique best, as on the map
        'each': {c.id: c.row.visibility for c in threatmap.differ(cells)},
        'need_a_log': len(doc['gaps']) - len(rows),
        'suggestion': suggested_decision(threatmap.first_dark(settings.core, cells)),
    }


def _team(rows: list[dict], res: dict, cells: Mapping[str, threatmap.Cell], published: Mapping[str, int]) -> list[dict]:
    """The rows of "Next steps" on page 1, each with its techniques: at most NAMED of them, those that most ATT&CK groups use first. The rows
    "Visible, no rule" that Kashif made are one row here; with the number of published rules for each technique."""
    key = lambda r: tuple(str(r.get(k) or '') for k in ('gap', 'recommendation', 'techniques'))
    made = {key(r) for r in _no_rule_rows(res) if r['gap'].startswith(NO_RULE)}
    out: list[dict] = []
    together: list[dict] = []
    for r in rows:
        row = {'rows': [r], 'ideas': str(r.get('gap') or '').startswith(NO_RULE)}
        if key(r) not in made:
            out.append(row)
        elif together:
            together[0]['rows'].append(r)
        else:
            together.append(row)
            out.append(row)
    for x in out:
        ids = [t.strip() for r in x['rows'] for t in str(r.get('techniques') or '').split(',') if t.strip()]
        ids.sort(key=lambda t: -(cells[t].row.used_by if t in cells else 0))
        one = x['rows'][0]
        x['what'] = _short(one.get('recommendation') or '') if len(x['rows']) == 1 else 'Write and test rules.'
        x['why'] = _short(one.get('gap') or '') if len(x['rows']) == 1 else f'{NO_RULE}: {len(ids)}.'
        x['names'] = [
            f'{name}, {words.many(published.get(t, 0), "published rule")}' if x['ideas'] and t in cells else name
            for t, name in zip(ids[:NAMED], with_names(ids[:NAMED], res), strict=True)
        ]
        x['left'] = len(ids) - len(x['names'])
    return out


def suggested_decision(dark: dict | None) -> str:
    """The first line says what to approve, the second why ('' = no technique is in the dark for want of a log that has a name)."""
    if not dark or not dark['log']:
        return ''
    return (
        f'Approve collecting the log {clean_ds(dark["log"])}.\n'
        f'{_pl(dark["n"], "technique")} of {dark["tactic"]}, not visible today, can become visible.'
    )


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
    texts = [doc.get('decision') or '', *(v['text'] for v in doc['texts'].values())] + [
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
    what = f'{values.pop()} is a starting value' if len(values) == 1 else 'their scores are starting values'
    return f'Logs not reviewed: {n} of {total}. {what[0].upper()}{what[1:]}, not a measurement.'


QUALITY_HEAD = ['Device', 'Fields', 'Timeliness', 'Consistency', 'Retention']


def quality_dot(v: int | None) -> str:
    """The dot of one data-quality score (0–5): darker and larger = better."""
    lv = min(max(int(v or 0), 0), 5)
    return (
        f'<svg class="qdot" viewBox="0 0 28 28" width="24" height="24" aria-hidden="true">'
        f'<circle class="l{lv}" cx="14" cy="14" r="{6 + lv * 1.4:g}"/></svg>'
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
    now = dt.datetime.now(dt.UTC).isoformat(timespec='seconds')
    for k, _, _ in SECTIONS:
        v = form.get(f'text-{k}')
        if v is not None:
            v = v.replace('\r\n', '\n').strip()
            if v != doc['texts'][k]['text']:
                doc['texts'][k] = {'text': v, 'source': 'edited'}
                doc.setdefault('written', {})[k] = now
    if (v := form.get('decision')) is not None:
        v = v.replace('\r\n', '\n').strip()
        if v != (doc.get('decision') or ''):
            doc['decision'] = v  # '' = no box on page 1
            doc.setdefault('written', {})['decision'] = now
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
    page_1 = first_page(settings, run, res, doc)
    return {
        'doc': doc,
        'res': res,
        'threat_name': (one_group(res) or {}).get('name', ''),
        'run': run,
        'svgs': asm.matrices(res, settings.core, 'print', page_1['best']),
        **page_1,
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
