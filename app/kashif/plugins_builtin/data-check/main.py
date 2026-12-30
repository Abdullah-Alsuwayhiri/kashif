"""Data check: what does not fit together in one set of log sources and one rule set. One line for each thing, and one place to look at."""

import kashif_plugin as k

COLUMNS = (('item', 'Item', 'text'), ('what', 'Problem', 'text'), ('look', 'Page', 'look'))


class Data:
    """The pair a person chose, as the questions need it."""

    def __init__(self, params, data):
        chosen = params['environment']
        self.logs, self.rule_set = chosen['log_sources'], chosen['rules']
        pairs = data['scores']['pairs']
        if not pairs:
            raise k.No(f'Not calculated: {self.logs}. Calculate it on the map, then try again.')
        self.pair, self.log_set = pairs[0], data['log_sources']['sets'][0]
        self.rules = sorted(
            data['rules']['sets'][0]['rules'], key=lambda r: (r['name'].casefold(), r['tool'].casefold())
        )
        self.ways = {t['id']: t for s in data['ways']['sets'] for t in s['techniques']}
        self.techniques = {t['id']: t['groups'] for t in self.pair['techniques']}
        self.names = {t['id']: t['name'] for t in data['reference.attack']['techniques']}
        self.groups = {g.casefold() for g in self.pair['machine_groups']}

    def name(self, tid):
        return f'{self.names[tid]} ({tid})'

    def on(self, groups):
        """Where, said only when there is more than one machine group."""
        return '' if groups == ['all'] or len(self.groups) < 2 else f' on {", ".join(groups)}'

    def named(self):
        """[(rule, technique)] for each technique a rule names."""
        return [(r, tid) for r in self.rules for tid in sorted(r['techniques'])]

    def where(self, fits):
        """{technique: the machine groups it fits on}, in the order of the technique IDs."""
        found = {tid: [g['group'] for g in groups if fits(g)] for tid, groups in sorted(self.techniques.items())}
        return {tid: groups for tid, groups in found.items() if groups}


def line(item, what, **look):
    return {'item': item, 'what': what, 'look': look}


def cell(rule):
    return {'tool': rule['tool'], 'name': rule['name']}


# ---- the questions: each gives its lines
def no_logs(d):
    """A rule that cannot start: the log is not there."""
    for r, tid in d.named():
        reach = {g.casefold() for g in r['machine_groups']}
        everywhere = 'all' in reach
        if tid not in d.techniques:
            yield line(r['name'], f'{d.name(tid)}: no such machine group', rule=cell(r))
            continue
        dark = [
            g['group']
            for g in d.techniques[tid]
            if (everywhere or g['group'].casefold() in reach) and not g['visibility']['score']
        ]
        if dark:
            yield line(r['name'], f'Rule without logs{d.on(dark)}: {d.name(tid)}', rule=cell(r))
        unknown = [] if everywhere else [g for g in r['machine_groups'] if g.casefold() not in d.groups]
        if unknown and 'all' not in d.groups:
            yield line(r['name'], f'No such machine group: {", ".join(unknown)}', rule=cell(r))


def few_ways(d):
    """A score of 4 or 5, and fewer than half of the known ways. A technique whose ways nobody answered is not here."""
    for r, tid in d.named():
        t = d.ways.get(tid)
        if r['score'] >= 4 and t and 2 * t['covered'] < t['counted']:
            who = '' if sum(tid in x['techniques'] for x in d.rules) == 1 else ' with all rules'
            ways = f'ways {t["covered"]} of {t["counted"]}{who}'
            yield line(r['name'], f'Score {r["score"]}, but {ways}: {d.name(tid)}', rule=cell(r))


def records_only(d):
    for r in {(r['tool'], r['name']): r for r, _ in d.named() if r['score'] == 0}.values():
        yield line(r['name'], 'Score 0: records only', rule=cell(r))


def not_saved(d):
    """Not for a map: there nobody could save a score yet."""
    if d.pair['made']['from'] != 'map':
        for tid, groups in d.where(lambda g: g['from_rules'] and not g['detection']['saved']).items():
            yield line(
                d.name(tid),
                f'Rule{d.on(groups)}, no saved score (counts as 0)',
                scores=tid,
            )


def differs(d):
    """A rule without a score of its own (-1) has nothing that could differ."""
    both = lambda g: g['from_rules'] and g['from_rules']['score'] >= 0 and g['detection']['saved']
    for tid, groups in sorted(d.techniques.items()):
        found = {}
        for g in groups:
            if both(g) and g['from_rules']['score'] != g['detection']['score']:
                found.setdefault((g['from_rules']['score'], g['detection']['score']), []).append(g['group'])
        for (mine, saved), names in found.items():
            yield line(
                d.name(tid),
                f'Score of the rule {mine}, saved score {saved}{d.on(names)}',
                scores=tid,
            )


def fives(d):
    for e in sorted(d.log_set['logs'], key=lambda e: (e['log'], e['group'])):
        if any(q['score'] == 5 and not q['reviewed'] for q in e['quality'].values()):
            yield line(
                f'{e["log"]}{d.on([e["group"]])}',
                'Quality 5, not reviewed',
                log_source={'log': e['log'], 'group': e['group']},
            )


def report(params, data):
    d = Data(params, data)
    lines = [x for question in (no_logs, few_ways, records_only, not_saved, differs, fives) for x in question(d)]
    blocks, made = [], d.pair['made']
    if made['log_sources_changed_since']:
        words = 'Outdated: logs changed'
        blocks.append(k.note(words, 'warning', action='calculate'))
    if made['rules_changed_since']:
        words = 'Outdated: rules changed after the scores were saved'
        blocks.append(k.note(words, 'warning', action='scores'))
    if lines:
        blocks.append(k.table('all', COLUMNS, lines))
    return k.answer(
        'Data check',
        [k.section('all-part', 'Problems', k.figure('To check', len(lines), ''), *blocks)],
        [('data-check', 'all')] if lines else [],
    )


k.run(report)
