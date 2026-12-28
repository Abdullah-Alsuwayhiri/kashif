"""The use-case checklist as Kashif made it before detection by ways: tests make old checklists with it, which must still upload."""

import io
from collections.abc import Iterable

from kashif.engine.attack import Attack
from kashif.services import myrules, plugins, rule_sources
from kashif.services.plugins import RuleSource
from kashif.services.rule_sources import NOT_STATED

HEAD = [
    'have it',
    'name',
    'system',
    'techniques',
    'score',
    'note',
    'applies_to',
    'kind',
    'for technique',
    'technique name',
    'tactic',
    'platform',
    'what to look for',
    'logs needed',
    'level',
]
WIDTHS = [8, 54, 12, 16, 6, 16, 10, 15, 12, 30, 18, 12, 70, 46, 9]
AN, OWN = 'ATT&CK analytic', 'My own rule'
REF_AN = 'ATT&CK '  # a note starts with this, or with a source's reference word, to tie a marked row to its origin
TYPE = 'type'  # last column, only there when a chosen source has rule types (Splunk: TTP, Anomaly, Hunting)


def kind_of(source: RuleSource) -> str:
    """The "kind" of this source's rows: "Sigma rule"."""
    return f'{source.name} rule'


def default_sources() -> list[RuleSource]:
    """Sigma only: what a checklist lists when nothing was chosen."""
    return [s for s in plugins.rule_sources() if s.id == 'sigma']


def ref_of(rule: dict) -> str:
    """'ATT&CK AN1252' / 'SigmaHQ <uuid>' / 'Splunk <uuid>' when the rule came from a register row, else ''.
    Rules of a source that is not installed any more count as the user's own."""
    words = str(rule.get('note') or '').split()[:2]
    if len(words) == 2 and words[0] == REF_AN.strip():
        return ' '.join(words)
    return rule_sources.ref_of(rule.get('note'))


def _on(platforms: Iterable[str] | None, own: Iterable[str]) -> bool:
    return not platforms or bool(set(platforms) & set(own))


def rows(
    core: str,
    att: Attack,
    technique_ids: Iterable[str],
    platforms: Iterable[str] | None = None,
    rules: Iterable[dict] = (),
    sources: list[RuleSource] | None = None,
) -> list[dict]:
    """Register rows in tactic order, then technique, then analytics, the rules of each source, own rules.
    platforms = the ATT&CK platforms of the user's systems (None = all): analytics and rules for other platforms are left
    out, but never one the user marked, and never a rule that states no platform.
    rules = the user's current rules: their rows come back marked. sources = the rule sources to list (None = Sigma)."""
    sources = default_sources() if sources is None else sources
    want = [t for t in dict.fromkeys(technique_ids) if t in att.techniques]
    plats = list(platforms) if platforms else None
    t_order = {t['short']: i for i, t in enumerate(att.tactics)}
    by_ref = {ref_of(r): r for r in rules if ref_of(r)}
    out: list[dict] = []

    def add(tid: str, kind: str, rank: int, row: dict, ref: str) -> None:
        tech = att.techniques[tid]
        mine = by_ref.get(ref) if ref else row.get('_rule')
        out.append(
            {
                'have it': 'yes' if mine else '',
                'system': (mine or {}).get('system', ''),
                'score': (mine or {}).get('score', 1),
                'note': (mine or {}).get('note') or ref,
                'applies_to': ' '.join((mine or {}).get('applies_to') or ['all']),
                'kind': kind,
                'for technique': tid,
                'technique name': tech['name'],
                'tactic': att.tactic_name(tech['tactics'][0]) if tech.get('tactics') else '',
                'platform': '',
                'what to look for': '',
                'logs needed': '',
                'level': '',
                TYPE: '',
                **{k: v for k, v in row.items() if not k.startswith('_')},
                '_sort': (t_order.get((tech.get('tactics') or [''])[0], 99), tid, rank, row['name']),
            }
        )

    found = [(s, {x['id']: x['exact'] for x in rule_sources.suggestions(core, s, want)}, set()) for s in sources]
    for tid in want:
        for a in att.analytics.get(tid, []):
            if not _on(plats, a['platforms']) and REF_AN + a['id'] not in by_ref:
                continue
            logs = '; '.join(dict.fromkeys(f"{x['name']} {x['channel']}".strip() for x in a['logs']))
            add(
                tid,
                AN,
                0,
                {
                    'name': f"{a['id']} {att.techniques[tid]['name']} ({', '.join(a['platforms'])})",
                    'techniques': tid,
                    'platform': ', '.join(a['platforms']),
                    'what to look for': a['description'],
                    'logs needed': logs,
                },
                REF_AN + a['id'],
            )
        for rank, (source, exact, seen) in enumerate(found, 1):
            for r in exact[tid]:
                ref = f'{source.ref} {r["id"]}'
                hidden = r['platforms'] and not _on(plats, r['platforms']) and ref not in by_ref
                if r['id'] in seen or hidden:
                    continue
                seen.add(r['id'])
                row = {
                    'name': r['title'] + source.mark,
                    'techniques': ' '.join(t for t in r['techniques'] if t in att.techniques),
                    'platform': ', '.join(r['platforms']) or NOT_STATED,
                    'what to look for': r['description'],
                    'logs needed': r['logs'] or '-',
                    'level': r['level'],
                    TYPE: r['type'],
                }
                add(tid, kind_of(source), rank, row, ref)
    listed = {ref_of(r) for r in out if r['have it']}
    for r in rules:
        ref = ref_of(r)
        tid = next((t for t in r.get('techniques') or [] if t in want), None)
        if tid and (not ref or ref not in listed):
            add(tid, OWN, len(found) + 1, {'name': r['name'], 'techniques': ' '.join(r['techniques']), '_rule': r}, '')
    return sorted(out, key=lambda r: r['_sort'])


def xlsx(
    register: list[dict], title: str, techniques: list[tuple[str, str]], sources: list[RuleSource] | None = None
) -> bytes:
    """The register as an Excel workbook. First sheet = the table My rules reads back.
    techniques = [(id, name)] of the scope, for the summary sheet."""
    import xlsxwriter  # shipped with DeTT&CT's requirements

    sources = default_sources() if sources is None else sources
    head, widths = HEAD, WIDTHS
    if any(r.get(TYPE) for r in register):
        head, widths = [*HEAD, TYPE], [*WIDTHS, 12]
    buf = io.BytesIO()
    # rule texts are text: one that starts with "=" or "http" must not become a formula or a link
    wb = xlsxwriter.Workbook(buf, {'in_memory': True, 'strings_to_formulas': False, 'strings_to_urls': False})
    ws = wb.add_worksheet('Register')
    bold = wb.add_format({'bold': True, 'bg_color': '#E8EEF4', 'border': 1, 'text_wrap': True, 'valign': 'top'})
    cell = wb.add_format({'valign': 'top'})
    wrap = wb.add_format({'text_wrap': True, 'valign': 'top'})
    fill = wb.add_format({'bg_color': '#FFF8DC', 'valign': 'top'})
    done = wb.add_format({'bg_color': '#DDF3E4'})
    ws.write_row(0, 0, head, bold)
    wrapped = {HEAD.index('what to look for'), HEAD.index('logs needed'), HEAD.index('name')}
    for i, r in enumerate(register, 1):
        for c, h in enumerate(head):
            ws.write(i, c, r[h], fill if c in (0, 2) else (wrap if c in wrapped else cell))
    n = max(len(register), 1)
    ws.data_validation(1, 0, n, 0, {'validate': 'list', 'source': ['yes', 'no']})
    ws.data_validation(1, 4, n, 4, {'validate': 'integer', 'criteria': 'between', 'minimum': -1, 'maximum': 5})
    ws.conditional_format(1, 0, n, len(head) - 1, {'type': 'formula', 'criteria': '=$A2="yes"', 'format': done})
    for col, width in enumerate(widths):
        ws.set_column(col, col, width)
    ws.freeze_panes(1, 2)
    ws.autofilter(0, 0, n, len(head) - 1)

    ss = wb.add_worksheet('By technique')
    kinds = [(AN, 'ATT&CK analytics'), *((kind_of(s), f'{s.name} rules') for s in sources)]
    ss.write_row(
        0, 0, ['technique', 'name', *(x for _, label in kinds for x in (label, 'you have')), 'own rules'], bold
    )
    k, f = HEAD.index('kind'), HEAD.index('for technique')
    col = lambda c: f'Register!${chr(65 + c)}$2:${chr(65 + c)}${n + 1}'
    count = lambda row, kind, have: (
        f'=COUNTIFS({col(f)},$A{row},{col(k)},"{kind}"' + (f',{col(0)},"yes")' if have else ')')
    )
    for i, (tid, name) in enumerate(techniques, 1):
        ss.write_row(i, 0, [tid, name])
        for c, (kind, _) in enumerate(kinds):
            ss.write_formula(i, 2 + 2 * c, count(i + 1, kind, False))
            ss.write_formula(i, 3 + 2 * c, count(i + 1, kind, True))
        ss.write_formula(i, 2 + 2 * len(kinds), count(i + 1, OWN, True))
    ss.set_column(0, 0, 12)
    ss.set_column(1, 1, 44)
    ss.set_column(2, 2 + 2 * len(kinds), 15)
    ss.freeze_panes(1, 0)

    hs = wb.add_worksheet('How to use')
    hs.set_column(0, 0, 118, wrap)
    lines = [
        f'Use-case register: {title}',
        '',
        'This workbook is yours to keep. Fill it once, then update it when your rules change.',
        '',
        '1. On the "Register" sheet, for everything you can detect, put "yes" in "have it" and write where it runs in '
        '"system" (for example SIEM or EDR). Leave the rest empty. Filter on "tactic", "kind", "platform" or "for technique".',
        '2. "ATT&CK analytic" rows are MITRE\'s own description of what to look for on a platform, with the logs it needs. '
        'Mark one when a rule of yours detects that behaviour, whatever product it is written in.',
        f'3. {" and ".join(chr(34) + kind_of(s) + chr(34) for s in sources) or "Public rule"} rows are public rules tagged '
        'with the technique. Mark the ones you run (or an equal rule of yours).',
        '4. Add rows at the bottom for rules of your own: name, system, techniques (IDs), score.',
        '5. Upload the workbook in Kashif: My environment > Detection rules > Upload. Kashif shows what will be added, '
        'changed and removed before anything is saved. A listed row whose "yes" you take away is removed from your rules.',
        '',
        'Score: a newly marked row gets 1 = Basic, "a basic signature to detect a specific part of the technique\'s '
        'procedures" (DeTT&CT scoring table). One rule does not cover a technique. In step 3 of an assessment you set the '
        'score of each technique yourself; Kashif shows how many of the analytics and rules you have, as evidence.',
        '',
        'The "By technique" sheet counts, per technique, what exists and what you marked. It updates as you type. A '
        'public rule tagged with several techniques is listed once, under the first of them.',
        '',
        f'"{NOT_STATED}" means that the source does not say which systems the rule is for; such a rule is always listed. '
        'Rules for platforms you do not have are left out, except the ones you marked.',
        '',
        'A technique tag is a hint: read a rule before you count it. "applies_to" = the groups of machines the rule runs on '
        '(all, or names from your log sources).',
    ]
    for i, line in enumerate(lines):
        hs.write(i, 0, line, bold if i == 0 else wrap)
    wb.close()
    return buf.getvalue()


def table(source: list[str] | None = None, set_name: str = 'my-rules') -> list[list]:
    """The rows of the workbook "for my platforms", as the old download gave them."""
    from kashif.engine.attack import attack
    from kashif.web import common
    from kashif.web.ways import my_platforms

    core, rules = common.S().core, common.my_rules(set_name)
    att, plats = attack(core), my_platforms()
    ids = [t for t, x in att.techniques.items() if not plats or set(plats) & set(x.get('platforms') or [])]
    ids = sorted(set(ids) | {t for r in rules for t in r.get('techniques') or []})
    sources = [s for s in plugins.rule_sources() if s.id in (source or [])]
    made = rows(core, att, ids, plats, rules, sources)
    return myrules.xlsx_table(xlsx(made, 'test', [(t, att.techniques[t]['name']) for t in ids], sources))
