"""The logic of the Environment report: what should a team work on first, for one set of log sources and one rule set?

It reads the data document (docs/PLUGIN_DATA.md) and returns an answer (docs/PLUGIN_INTERFACE.md). It counts and sorts. It makes no score:
where a table shows one, the cell only says which technique it is about, and Kashif writes the number."""

import json
import os

WATCH, WEAK, NO_RULE, CANNOT, DARK = 'watch', 'weak', 'no_rule', 'cannot', 'dark'
PART, RECORDS, NO_SCORE = 'part', 'records', 'no_score'
WORST_FIRST = (NO_RULE, CANNOT, DARK, WEAK, WATCH)  # the worst machine group decides what there is to do
# The lists. A name that stands on the Map too means the same as there and has the same number: tests/test_same_answer.py
PLACE = {
    NO_RULE: 'Visible, no rule',
    PART: 'Rule on some machines',
    RECORDS: 'Records only',
    NO_SCORE: 'Rule without score',
    DARK: 'Not visible',
    CANNOT: 'Rules without logs',
    WEAK: 'With a rule, weak logs only',
    WATCH: 'With a rule, all machines',
}
QUESTION = {
    'device_completeness': 'device completeness',
    'data_field_completeness': 'data field completeness',
    'timeliness': 'timeliness',
    'consistency': 'consistency',
    'retention': 'retention',
}
WEAK_SIGHT = 'Weak visibility: check that the logs show the step the rule needs.'
WRITE = 'Write rule'
NOT_KNOWN = 'Missing logs: not known.'
START_ROWS = 10
FIRST_LOGS = 5
ONLY = 'Discovery'  # techniques with this tactic and no other are normal activity: last in "Priorities"
WEAK_LOG = 'weak log'


# ------------------------------------------------------------------ small words
def s(n, one='', many='s'):
    return one if n == 1 else many


def listed(names):
    names = list(names)
    return names[0] if len(names) == 1 else f'{", ".join(names[:-1])} and {names[-1]}' if names else ''


def sentences(parts):
    return ' '.join(f'{x}.' for x in parts)


def rule_names(group):
    names = [f'{tool}: {name}' if tool else name for tool, name in group['from_rules']['rules']]
    return ', '.join(names[:3]) + (f' and {len(names) - 3} more' if len(names) > 3 else '')


# ------------------------------------------------------------------ the logs
class Logs:
    """The collected log sources of the set, for each machine group, and what a person said about their quality."""

    def __init__(self, log_set, limit):
        self.low, self.new = (
            {},
            {},
        )  # {(log, group): [(question, score)]} at or below the limit; {(log, group): nobody reviewed it}
        for e in log_set['logs']:
            if not e['collected']:
                continue
            at = e['log'], e['group']
            low = [
                (QUESTION.get(k, k), q['score'])
                for k, q in e['quality'].items()
                if q['reviewed'] and q['score'] <= limit
            ]
            self.low.setdefault(at, []).extend(low)
            self.new[at] = self.new.get(at, False) or any(not q['reviewed'] for q in e['quality'].values())

    def weak(self, log, group):
        return bool(self.low.get((log, group)))

    def not_reviewed(self, log, group):
        return self.new.get((log, group), False)


# ------------------------------------------------------------------ one technique
class Technique:
    """A technique with its state on each machine group, its place in the report and its tags."""

    def __init__(self, scores, about, published, logs, runs_on, cannot_fire):
        self.id, self.groups = scores['id'], scores['groups']
        self.used_by, self.published = about.get('groups', 0), published
        self.subs = about.get('sub_techniques') or []
        self.only_discovery = list(about.get('tactics') or []) == [ONLY]
        self.state = {g['group']: self._state(g, logs) for g in self.groups}
        self.worst = next(x for x in WORST_FIRST if x in self.state.values())
        self.place = self._place(bool(runs_on))
        self.collected = {(log, g['group']) for g in self.groups for log in g['logs'].get('collected') or []}
        self.weak = any(logs.weak(*at) for at in self.collected)
        self.not_reviewed = any(logs.not_reviewed(*at) for at in self.collected)
        self.cannot_fire = cannot_fire  # [a rule and the machine groups where it cannot fire], as Kashif found it
        self.watched_subs = 0  # set later, when every technique has its place
        here = {g['group'].casefold() for g in self.groups}
        self.elsewhere = [x for x in runs_on if x.casefold() not in here and x.casefold() != 'all']

    @staticmethod
    def _state(g, logs):
        """seen: DeTT&CT's visibility for this machine group is 1 or more. watching: a rule with a score of 1 or more reaches the group."""
        if not g['visibility']['score']:
            return CANNOT if g['from_rules'] else DARK
        if not g['from_rules'] or g['from_rules']['score'] < 1:
            return NO_RULE
        names = (
            g['logs'].get('collected') or []
        )  # "every log is weak" must not be true of an empty list, nor of an unknown one
        return WEAK if names and all(logs.weak(n, g['group']) for n in names) else WATCH

    def _place(self, named):
        """Its list, with the meanings of the Map. named = a rule names the technique, on whatever machines that rule runs."""
        states = set(self.state.values())
        if not states - {DARK, CANNOT}:
            return DARK
        if states <= {WATCH, WEAK}:
            return self.worst
        if states & {WATCH, WEAK}:
            return PART
        if not named:
            return NO_RULE
        scores = [g['from_rules']['score'] for g in self.on(NO_RULE) if g['from_rules']]
        return RECORDS if 0 in scores else NO_SCORE if scores else CANNOT

    @property
    def with_rule(self):
        return self.place in (WATCH, WEAK, PART)

    def on(self, *states):
        return [g for g in self.groups if self.state[g['group']] in states]

    @property
    def visibility(self):
        """The best visibility on a machine group that has logs and no rule."""
        return max((g['visibility']['score'] for g in self.on(NO_RULE)), default=0)

    @property
    def dark_on(self):
        return self.on(CANNOT, DARK)

    def states(self):
        """What is so on each machine group, in words."""
        out = {}  # what is so: on which machine groups
        for g in self.groups:
            state, rule = self.state[g['group']], g['from_rules']
            if state in (WATCH, WEAK):
                says = f'{"rule" if state == WATCH else "rule, weak logs only"} ({rule_names(g)})'
            elif state == NO_RULE:
                says = 'visible, no rule'
                if rule:
                    says = f'visible, {"rule records only" if rule["score"] == 0 else "rule without score"} ({rule_names(g)})'
            else:
                says = f'rule without logs ({rule_names(g)})' if state == CANNOT else 'no logs, no rule'
            out.setdefault(says, []).append('all machines' if g['group'] == 'all' else g['group'])
        said = [f'{", ".join(groups)}: {says}' for says, groups in out.items()]
        return sentences([*said, *(self.facts() if self.worst != NO_RULE else [])])

    def advice(self):
        """What to do, and the explanation that opens in the row. The machine group without a rule that sees the technique best
        decides."""
        open_on = self.on(NO_RULE)
        if not open_on:  # a rule on some machines, and no log on the others
            where = [g['group'] for g in self.dark_on]
            return {'text': 'Add logs', 'more': f'Missing logs on {listed(where)}: {self.needed(self.dark_on)}'}
        mine = max(open_on, key=lambda g: g['visibility']['score'])
        logs, more = mine['logs'], []
        have, missing = logs.get('collected') or [], []
        if mine['visibility']['score'] < 3:
            missing = [x for x in logs.get('needed') or [] if x not in have]
            what = 'Add logs' if missing else 'Check logs'
            more.append(WEAK_SIGHT)
            if self.on(WATCH, WEAK):
                what += f'. Then extend rule: {listed(g["group"] for g in open_on)}'
        elif self.on(WATCH, WEAK):
            what = f'Extend rule: {listed(g["group"] for g in open_on)}'
        elif all(g['from_rules'] and g['from_rules']['score'] < 0 for g in open_on):
            what = 'Set score'
        else:
            what = WRITE
        where = f' on {mine["group"]}' if len(self.groups) > 1 else ''
        if not logs['known']:
            more.append(NOT_KNOWN)
        elif have:
            more.append(f'Logs{where}: {", ".join(have)}.')
        if missing:
            more.append(f'Missing logs: {", ".join(missing)}.')
        return {'text': what, 'more': ' '.join([*more, sentences(self.facts())]).strip()}

    def needed(self, groups):
        if not all(g['logs']['known'] for g in groups):
            return NOT_KNOWN
        need = sorted(
            {x for g in groups for x in g['logs']['needed']} - {x for g in groups for x in g['logs']['collected']}
        )
        return ', '.join(need) if need else 'No log listed.'

    def tags(self):
        """The only mark on a row: one of its logs is weak. That nobody reviewed the logs is the warning on the first page."""
        return [['warning', WEAK_LOG]] if self.weak else []

    def facts(self):
        """What else is so, in words."""
        out = []
        rules = [g['from_rules'] for g in self.on(NO_RULE) if g['from_rules']]
        if any(x['score'] == 0 for x in rules):
            out.append('Rule records only (score 0)')
        if any(x['score'] < 0 for x in rules):
            out.append('Rule without score')
        seen = [g for g in self.groups if g['visibility']['score']]
        if any(g['visibility']['by_hand'] and g['logs']['known'] and not g['logs']['collected'] for g in seen):
            out.append('Visibility by hand, no log')
        if self.watched_subs:
            out.append(f'Sub-techniques with a rule: {self.watched_subs}')
        if self.elsewhere:
            out.append(f'Rule on other machines only: {", ".join(self.elsewhere)}')
        return out

    # the orders
    def order(self):
        return self.watched_subs > 0, -self.used_by, not self.published, self.id

    def start_order(self):
        return self.only_discovery, self.watched_subs > 0, self.visibility < 3, *self.order()


# ------------------------------------------------------------------ the parts of the answer
def text(words):
    return {'type': 'text', 'text': words}


def note(level, words, **more):
    """more: opens = the section the note is about; action = what Kashif puts a button on (docs/PLUGIN_INTERFACE.md)."""
    return {'type': 'note', 'level': level, 'text': words, **more}


def figure(label, value, source):
    return {'type': 'figure', 'label': label, 'value': value, 'source': source}


def table(table_id, columns, rows, show='open', title=''):
    keys = [{'key': k, 'title': title, 'kind': kind} for k, title, kind in columns]
    named = {'title': title} if title else {}
    return {'type': 'table', 'id': table_id, 'columns': keys, 'rows': rows, 'show': show, **named}


def section(section_id, title, *blocks, closed=False):
    return {'id': section_id, 'title': title, 'blocks': list(blocks), 'closed': closed}


def with_marks(rows, columns):
    """The columns without "Log quality" when no row has a mark, and no empty mark in a row."""
    for x in rows:
        if not x.get('tags'):
            x.pop('tags', None)
    return [c for c in columns if c[0] != 'tags' or any('tags' in x for x in rows)]


TECHNIQUE = ('t', 'Technique', 'technique')
USED_BY = ('used', 'Groups', 'attack_groups')
VISIBILITY = ('v', 'Visibility', 'visibility')
PUBLISHED = ('p', 'Published rules', 'sigma_count')
RULE_SCORE = ('r', 'Score of the rule', 'rule_score')
DETECTION = ('d', 'Saved score', 'detection')
WAYS = ('w', 'Ways', 'ways')
STATES = ('st', 'Machine groups', 'text')
TAGS = ('tags', 'Log quality', 'tag')


def row(t, **more):
    """A row about one technique: in the cells with a number stands only which technique it is."""
    return {**dict.fromkeys(('t', 'used', 'v', 'p', 'r', 'd', 'w'), t.id), 'st': t.states(), 'tags': t.tags(), **more}


def rows_of(techniques, columns, more=lambda t: {}):
    keys = [k for k, _, _ in columns]
    return [{k: v for k, v in row(t, **more(t)).items() if k in keys} for t in techniques]


def answer(title, sections, downloads=()):
    return {'interface': '1.0', 'title': title, 'sections': sections, 'proposals': [], 'downloads': list(downloads)}


# ------------------------------------------------------------------ the report
def read(folder, name):
    with open(os.path.join(folder, 'data', f'{name}.json'), encoding='utf-8') as f:
        return json.load(f)


def build(folder):
    """The answer for a folder with request.json and data/."""
    with open(os.path.join(folder, 'request.json'), encoding='utf-8') as f:
        params = json.load(f)['params']
    chosen = params['environment']
    logs, rules = chosen['log_sources'], chosen['rules']
    title = 'Environment report'
    pair = next((p for p in read(folder, 'scores')['pairs'] if (p['log_sources'], p['rules']) == (logs, rules)), None)
    if not pair:
        how = f'Not calculated: {logs}. Calculate it on the map, then create the report again.'
        return answer(title, [section('none', 'Not calculated', text(how))])
    log_set = next(x for x in read(folder, 'log_sources')['sets'] if x['name'] == logs)
    rule_set = next(x for x in read(folder, 'rules')['sets'] if x['name'] == rules)
    about = {t['id']: t for t in read(folder, 'reference.attack')['techniques']}
    published = {t for src in read(folder, 'reference.sigma')['sources'] for r in src['rules'] for t in r['techniques']}
    limit = int(params['weak'])
    quality, runs_on = Logs(log_set, limit), {}
    for r in rule_set['rules']:
        for tid in r['techniques']:
            runs_on.setdefault(tid, []).extend(r['machine_groups'])
    cannot = {}
    for x in pair['cannot_fire']:
        cannot.setdefault(x['technique'], []).append(x)
    every = [
        Technique(
            t, about.get(t['id'], {}), t['id'] in published, quality, runs_on.get(t['id'], []), cannot.get(t['id'], [])
        )
        for t in pair['techniques']
    ]
    for t in every:  # a rule for all machines, or for one of these, is no "rule for other machines only"
        if any(g['from_rules'] for g in t.groups):
            t.elsewhere = []
    watched = {t.id for t in every if t.with_rule}
    for t in every:
        t.watched_subs = len(watched.intersection(t.subs)) if t.worst == NO_RULE else 0
    every.sort(key=Technique.order)
    return Report(title, pair, every, quality, limit).answer()


class Report:
    def __init__(self, title, pair, every, logs, limit):
        self.title, self.pair, self.every, self.logs, self.limit = title, pair, every, logs, limit
        self.lists = {place: [t for t in every if t.place == place] for place in PLACE}

    def answer(self):
        downloads = [
            {'name': name, 'format': 'csv', 'table': table_id}
            for name, table_id in (('all-techniques', 'all'), ('start-here', 'start'), ('logs-to-add', 'add_all'))
        ]
        first = [self.top(), self.start(), self.first_logs()]
        lists = [
            self.no_rule(),
            self.part(),
            self.to_do(RECORDS),
            self.to_do(NO_SCORE),
            self.dark(),
            self.cannot(),
            self.weak_logs(),
            self.new_logs(),
            self.watch(),
            self.weak(),
            self.all_techniques(),
            self.numbers(),
        ]
        lists = [x for x in lists if x]  # an empty list is left out
        lists[0]['new_page'] = True  # what stands before it is the first page
        sections = [x for x in first if x] + lists
        tables = {b['id'] for x in sections for b in x['blocks'] if b['type'] == 'table'}
        return answer(self.title, sections, [d for d in downloads if d['table'] in tables])

    # ---- the first page
    def top(self):
        made, pair = self.pair['made'], self.pair
        n = pair['counts']  # Kashif counts, for this report as for the Map
        blocks = [
            figure('Visible', n['well'], ''),
            figure('Weak visibility', n['little'], ''),
            figure('Not visible', n['dark'], ''),
            figure('With a rule', n.get('with_rule', n['watch']), ''),
            figure('techniques', n['techniques'], ''),
        ]
        more = [(n['some'], 'Some machines only'), (n.get('part', 0), 'Rule on some machines')]
        if any(x for x, _ in more):
            blocks.append(text(' · '.join(f'{words}: {x}' for x, words in more if x)))
        if made['log_sources_changed_since']:
            blocks.append(note('warning', 'Outdated: logs changed', action='calculate'))
        if made['rules_changed_since']:
            blocks.append(note('warning', 'Outdated: rules changed after the scores were saved', action='scores'))
        new, m = (len({log for log, _ in at}) for at in ([x for x, n in self.logs.new.items() if n], self.logs.new))
        if new:
            blocks.append(note('warning', f'Logs not reviewed: {new} of {m}', action='review'))
        if rules := {tuple(x['rule']) for x in pair['cannot_fire']}:
            blocks.append(note('warning', f'Rules without logs: {len(rules)}', opens='cannot'))
        return section('about', 'Overview', *blocks)

    def start(self):
        todo = sorted((t for t in self.every if t.worst == NO_RULE), key=Technique.start_order)
        first, rest = todo[:START_ROWS], todo[START_ROWS:]
        columns = [TECHNIQUE, VISIBILITY, USED_BY, PUBLISHED, ('do', 'Next step', 'text')]
        if not first:
            return section('start', 'Priorities', text('None'))
        blocks = [table('start', columns, rows_of(first, columns, lambda t: {'do': t.advice()['text']}))]
        last = first[-1].used_by
        waiting = [
            t for t in rest if t.visibility < 3 and t.used_by > last and not t.watched_subs and not t.only_discovery
        ]
        waiting.sort(key=Technique.order)
        if waiting:
            blocks.append(text(f'Weak visibility, used by more groups: {", ".join(t.id for t in waiting[:3])}'))
        return section('start', 'Priorities', *blocks)

    def to_add(self):
        """[(log, how many techniques in the dark need it)]: the logs no machine group with the technique collects."""
        count = {}
        for t in self.every:
            if len(t.dark_on) == len(t.groups):
                need = {x for g in t.groups for x in g['logs'].get('needed') or []}
                have = {x for g in t.groups for x in g['logs'].get('collected') or []}
                for log in need - have:
                    count[log] = count.get(log, 0) + 1
        return sorted(count.items(), key=lambda x: (-x[1], x[0]))

    ADD = (('log', 'Log', 'log_source'), ('n', 'Techniques not visible', 'count'))

    def first_logs(self):
        add = self.to_add()
        title = 'Logs to add'
        if not add:
            known = all(g['logs']['known'] for t in self.every for g in t.groups)
            return None if known else section('add', title, text(NOT_KNOWN))
        rows = [{'log': {'log': log}, 'n': n} for log, n in add]
        blocks = [table('add', self.ADD, rows[:FIRST_LOGS])]
        if len(rows) > FIRST_LOGS:
            blocks.append(table('add_all', self.ADD, rows, 'closed', f'All logs: {len(rows)}'))
        return section('add', title, *blocks)

    # ---- the lists
    def numbers(self):
        n = {k: len(v) for k, v in self.lists.items()}
        good = self.lists[WATCH]
        weak, new = sum(t.weak for t in good), sum(t.not_reviewed for t in good)
        some = sum(0 < len(t.dark_on) < len(t.groups) for t in self.every)
        made, best = self.pair['made'], len(self.pair['machine_groups']) > 1
        saved = any(g['detection']['saved'] for t in self.pair['techniques'] for g in t['groups'])
        source = 'an assessment' if made['from'] == 'assessment' else 'the map'
        lines = [
            f'Visibility: from {source}, calculated on {made["at"][:10]}. {"Scores: saved in an assessment" if saved else "Scores: those of the rules"}.',
            f'Visible: visibility 3 or 4{", on the best machine group" if best else ""}. Weak visibility: 1 or 2. Not visible: 0.',
            'With a rule: a rule with a score of 1 or more, and its log. No rule was tested.',
            'Published rules are not counted. Check the log each one needs.',
            'Priorities: visibility 3 or 4 first, then the techniques most ATT&CK groups use. '
            f'Techniques of {ONLY} only come last: they look like normal activity.',
            'Logs to add: most techniques need several logs.',
            f'Weak log: a reviewed quality score of {self.limit} or lower.',
            f'Techniques: {len(self.every)}. Not counted, no such machine group: {self.pair["cannot_happen"]}.',
            'Each technique is counted once in these lists:',
            *(f'{PLACE[x]}: {n[x]}.' for x in PLACE if n[x] and x != CANNOT),
            self.cannot_line(),
            f'{PLACE[WATCH]}: with a weak log: {weak}, with a log not reviewed: {new}.',
            f'Some machines only, in any list: {some}.',
            'Ways are a guide, not a measurement. The list was written with the help of a language model.',
            'Which log shows which technique: the lists of ATT&CK and DeTT&CT.',
        ]
        return section('numbers', 'Method', {'type': 'list', 'items': lines}, closed=True)

    def cannot_line(self):
        """The number of the list and of the Map: every technique with such a rule, also one that stands in another list."""
        every = [t for t in self.every if t.cannot_fire]
        also = sum(t.place != CANNOT for t in every)
        return f'{PLACE[CANNOT]}: {len(every)}.' + (f' Of these, also in a list above: {also}.' if also else '')

    def to_do(self, place, head=''):
        columns = [TECHNIQUE, USED_BY, VISIBILITY, PUBLISHED, ('do', 'Next step', 'text'), TAGS]
        rows = rows_of(self.lists[place], columns, lambda t: {'do': t.advice()})
        return self.place(place, place, head, columns, rows)

    def no_rule(self):
        parents = sum(t.watched_subs > 0 for t in self.lists[NO_RULE])
        return self.to_do(NO_RULE, f'With a rule on a sub-technique, at the end: {parents}' if parents else '')

    def part(self):
        columns = [TECHNIQUE, USED_BY, VISIBILITY, ('on', 'Machine groups', 'text'), ('do', 'Next step', 'text'), TAGS]
        rows = rows_of(self.lists[PART], columns, lambda t: {'do': t.advice(), 'on': t.states()})
        return self.place(PART, PART, '', columns, rows)

    def cannot(self):
        """Every technique with a rule that cannot fire somewhere: the number of the Map, of the page Rules and of a result."""
        columns = [
            TECHNIQUE,
            USED_BY,
            ('which', 'Rule', 'text'),
            ('on', 'No logs on', 'text'),
            ('need', 'Missing logs', 'text'),
            TAGS,
        ]

        def more(t):
            on = list(dict.fromkeys(g for x in t.cannot_fire for g in x['machine_groups']))
            here = [g for g in t.groups if g['group'] in on]
            return {
                'which': ', '.join(dict.fromkeys(': '.join(filter(None, x['rule'])) for x in t.cannot_fire)),
                'on': ', '.join('all machines' if g == 'all' else g for g in on),
                'need': t.needed(here) if here else 'No such machine group',
            }

        rows = rows_of([t for t in self.every if t.cannot_fire], columns, more)
        return self.place(CANNOT, 'cannot', '', columns, rows)

    def watch(self):
        columns = [TECHNIQUE, USED_BY, WAYS, RULE_SCORE, DETECTION, STATES, TAGS]
        return self.place(WATCH, 'watch', '', columns, rows_of(self.lists[WATCH], columns))

    def weak(self):
        columns = [TECHNIQUE, USED_BY, RULE_SCORE, DETECTION, ('weak', 'Weak logs', 'text'), TAGS]

        def more(t):
            on = [(log, g['group']) for g in t.on(WEAK) for log in g['logs']['collected']]
            return {'weak': ' '.join(f'{g}: {log}, {self.low_words(log, g)}.' for log, g in on)}

        return self.place(
            WEAK, 'weak', f'Quality {self.limit} or lower', columns, rows_of(self.lists[WEAK], columns, more)
        )

    def dark(self):
        columns = [TECHNIQUE, USED_BY, STATES, ('need', 'Missing logs', 'text'), TAGS]
        rows = rows_of(self.lists[DARK], columns, lambda t: {'need': t.needed(t.dark_on)})
        return self.place(DARK, 'dark', '', columns, rows)

    def place(self, place, section_id, head, columns, rows):
        if not rows:
            return None
        return section(
            section_id,
            PLACE[place],
            *([text(head)] if head else []),
            table(section_id, with_marks(rows, columns), rows),
            closed=True,
        )

    # ---- the logs
    def low_words(self, log, group):
        return ', '.join(f'{question} {score}' for question, score in self.logs.low[log, group])

    def uses(self, log, group):
        """How many techniques that rules watch on this machine group have this log among their collected ones."""
        return sum(t.state.get(group) in (WATCH, WEAK) and (log, group) in t.collected for t in self.every)

    USES = ('n', 'Techniques with a rule', 'count')

    def by_log(self, found):
        """{log: its machine groups}, the log that rules use most first. found = {(log, group): anything true}"""
        out = {}
        for log, group in sorted(at for at, x in found.items() if x):
            out.setdefault(log, []).append(group)
        most = lambda log: max(self.uses(log, g) for g in out[log])
        return {log: out[log] for log in sorted(out, key=lambda log: (-most(log), log))}

    def log_rows(self, found, more=lambda log, groups: {}):
        """(rows of logs that rules use, rows of the others): one row for one log, with its machine groups."""
        used, unused = [], []
        for log, groups in self.by_log(found).items():
            n = [[g, self.uses(log, g)] for g in groups]
            row = {
                'log': {'log': log},
                'n': n if len(self.pair['machine_groups']) > 1 else n[0][1],
                **more(log, groups),
            }
            (used if any(x for _, x in n) else unused).append(row)
        return used, unused

    def logs_part(self, section_id, title, head, columns, rows):
        used, unused = rows
        if not used and not unused:
            return None
        blocks = [text(head)] if head else []
        if used:
            blocks.append(table(section_id, columns, used))
        if unused:
            k = len(unused)
            words = f'Without a rule: {k}'
            rest = [{key: v for key, v in x.items() if key != self.USES[0]} for x in unused]
            blocks.append(table(f'{section_id}_unused', [c for c in columns if c != self.USES], rest, 'closed', words))
        return section(section_id, title, *blocks, closed=True)

    def weak_logs(self):
        columns = [
            ('log', 'Log', 'log_source'),
            ('low', 'Low scores', 'text'),
            ('q', 'Quality', 'quality'),
            self.USES,
        ]
        many = len(self.pair['machine_groups']) > 1

        def more(log, groups):
            each = {g: self.low_words(log, g) for g in groups}
            same = not many or len(set(each.values())) == 1
            low = [each[groups[0]]] if same else [f'{g}: {x}' for g, x in each.items()]
            return {'low': '. '.join(low), 'q': [{'log': log, 'group': g} for g in groups]}

        head = f'Quality {self.limit} or lower'
        return self.logs_part('fix', 'Weak logs', head, columns, self.log_rows(self.logs.low, more))

    def new_logs(self):
        columns = [('log', 'Log', 'log_source'), self.USES]
        return self.logs_part('new', 'Logs to review', '', columns, self.log_rows(self.logs.new))

    def all_techniques(self):
        columns = [
            TECHNIQUE,
            ('place', 'List', 'text'),
            USED_BY,
            VISIBILITY,
            RULE_SCORE,
            DETECTION,
            PUBLISHED,
            STATES,
            TAGS,
        ]
        rows = rows_of(sorted(self.every, key=lambda t: t.id), columns, lambda t: {'place': PLACE[t.place]})
        return section('all', 'All techniques', table('all', columns, rows, 'download'), closed=True)
