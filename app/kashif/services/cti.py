"""Threat-intel import: read the ATT&CK technique IDs out of a report or an export, for review before use.

Nothing here decides for the user: the IDs found are shown, with where they were found, and are only saved
after the user has checked them. The saved threat is an ordinary DeTT&CT group-administration file.

Read as data only: PDF reports (text layer), text and HTML, ATT&CK Navigator layers, STIX 2.x bundles
(attack-pattern objects), Attack Flow files (.afb and STIX) and MISP events (ATT&CK galaxy tags).
IDs are checked against ATT&CK 18.1 in CORE: a revoked ID is offered as the ID ATT&CK replaced it with
(ATT&CK's own "revoked-by" link); an ID that is not an Enterprise technique of 18.1 is listed, never guessed.

What a report does not say cannot be read: a report that names no technique IDs gives no techniques. For such
a report Kashif only points at the ATT&CK groups it names, so the user can start from their ATT&CK profile.
"""

import bisect
import html
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterable, Iterator, Mapping
from typing import TYPE_CHECKING, Any

from . import pdf_reader

if TYPE_CHECKING:
    from ..engine.attack import Attack

# "T1566.001", also when a PDF table glues it to the next cell ("PersistenceT1543.003Create ...") or breaks
# the sub-technique off ("T1566 .001", "T1566.\n001")
TID_STRICT = re.compile(r'(?<![A-Za-z0-9])T(\d{4})(?:\.(\d{3}))?(?![0-9])')
TID_LOOSE = re.compile(r'(?<![A-Z0-9])T(\d{4})(?:\s?\.\s?(\d{3})(?![0-9]))?(?![0-9])')
# a link to a sub-technique: attack.mitre.org/techniques/T1566/001; in HTML with its words
LINKED = re.compile(
    r'<a\b[^<>]{0,2000}?/techniques/T(\d{4})/(\d{3})(?![0-9])[^<>]{0,2000}>(.{0,500}?)</a>', re.I | re.S
)
URL_SUB = re.compile(r'(?:https?://)?[\w.-]{0,60}/techniques/T(\d{4})/(\d{3})(?![0-9])/?')
MISPRINT = re.compile(r'(?<![A-Z0-9])T\d{5,6}(?:\.\d{3})?(?![0-9])')  # "T15931.002": one digit too many
BARE = re.compile(r'(?<![A-Za-z0-9.])(1\d{3}\.\d{3})(?![0-9])')  # "1059.003" printed without the T
TAG = re.compile(r'<[^<>]{1,5000}>')
HTML_HEAD = re.compile(r'<h([1-6])\b[^<>]{0,500}>(.{0,300}?)</h\1>', re.I | re.S)
HTML_BLOCK = re.compile(r'</?(?:p|div|li|ul|ol|tr|table|section|article|br)\b[^<>]{0,2000}>', re.I)
MAX_EVIDENCE = 400  # characters of the report shown beside a technique
MIN_WORDS = 12  # fewer letters than this after an ID say nothing (a list of IDs): a later mention may say more
# where a sentence ends: after . ! ? before a capital, a digit or a bullet; at an empty line; before a list item or a heading
SENTENCE = re.compile(
    r'(?<=[.!?])(?<!e\.g\.)(?<!i\.e\.)(?<!vs\.)(?<!No\.)["”’)\]]{0,3}\s+(?=["“‘(\[]{0,3}[A-Z0-9#•])|\n[ \t]*\n|\n(?=[ \t]*(?:[#•●▪*–-]+[ \t]|\d{1,2}[.)][ \t]))'
)
NEGATION = re.compile(
    r"\b(?:not|no|never|none|neither|nor|without|cannot|absent|absence|excluded?|denied|unlikely|rul(?:ed|es|ing) out|rule out)\b|n['’]t\b",
    re.I,
)
# headings under which a report names techniques that the attacker did not necessarily use
ASIDE = re.compile(
    r'(?:appendix|appendices|annex|detections?(?!\s+(?:evasion|avoidance|bypass))|detecting|mitigations?|mitigating|recommendations?|countermeasures|hunting|'
    r'references|glossary|further reading)\b',
    re.I,
)
TO_THE_END = re.compile(r'(?:appendix|appendices|annex)\b', re.I)
# the same words at the start of a line that goes on: "Appendix B - techniques of another group: T1055". With a : or a dash (or, for
# "Annex 1.", a full stop) it is a heading with its text on the same line; without one it is a sentence about it
INLINE = re.compile(ASIDE.pattern + r'(?:(?!T\d{4})[^:.–—\n]){0,60}?(?:[:–—]|\s-\s|(?<=\d)\.\s)', re.I)
ABOUT = re.compile(r'(?:appendix|appendices|annex|mitigations?|detection (?:ideas|rules|opportunities))\b', re.I)
BROKEN_LINE = re.compile(
    r'(?:\b(?:see|in|of|the|and|or|to|from|with|under|our|a)|,)$', re.I
)  # the next line is the same sentence
NUMBERED = re.compile(r'(\d{1,2}(?:\.\d{1,2}){0,3})[.):]?[ \t]+(?=[A-Z])')
MIN_GROUP_NAME = 4  # shorter group names and aliases are too easily ordinary words
MIN_PLAIN_WORD = 5  # a one-word name without digits ("Play") must be at least this long
MIN_TIMES = 2  # a group named once is a passing mention, not what the report is about
MAX_PDF_PAGES = 400
PDF_SECONDS = 60
MAX_TEXT = 10 * 1024 * 1024  # characters of one report; a book of 400 pages has about 1 million
TOO_LONG = f'This report has more than {MAX_TEXT // 1024 // 1024} million characters of text, the limit. Paste the part with the techniques.'
MAX_HITS = 50_000  # mentions of technique IDs in one report


class Unreadable(ValueError):
    """The file cannot be read; the message says what the user can do instead."""


def _walk(o: Any) -> Iterator[dict]:
    if isinstance(o, dict):
        yield o
        for v in o.values():
            yield from _walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from _walk(v)


def _is_tid(v: object) -> bool:
    return bool(TID_STRICT.fullmatch(str(v or '')))


def pdf_text(data: bytes) -> str:
    """Text layer of a PDF report. It is read by services/pdf_reader.py in a process of its own, with a limit on time and memory: a
    PDF of a few hundred KB can be made so that reading it never ends."""
    try:
        p = subprocess.run(
            [sys.executable, '-I', pdf_reader.__file__, str(MAX_PDF_PAGES), str(MAX_TEXT)],
            input=data,
            capture_output=True,
            timeout=PDF_SECONDS,
            env={'PATH': os.environ.get('PATH', ''), 'LANG': 'C.UTF-8'},
        )
        code = p.returncode
    except subprocess.TimeoutExpired:
        code = -1
    if code == pdf_reader.LOCKED:
        raise Unreadable('This PDF is password-protected. Open it, copy the text and paste it into the box.')
    if code == pdf_reader.PAGES:
        raise Unreadable(
            f'This PDF has more than {MAX_PDF_PAGES} pages, the limit. Paste the part with the techniques.'
        )
    if code == pdf_reader.LONG:
        raise Unreadable(TOO_LONG)
    if code == pdf_reader.MEMORY or code < 0:  # below 0: stopped by the time limit, here or by the system
        raise Unreadable(
            f'This PDF needs more than {PDF_SECONDS} seconds or {pdf_reader.MEMORY_MB} MB of memory to read, the limits. Kashif '
            'stopped reading it. Open it, copy the part with the techniques and paste it into the box.'
        )
    if code != 0:
        raise Unreadable(
            'This PDF could not be read (it may be protected or damaged). Open it, copy the text and paste it into the box.'
        )
    text = p.stdout.decode('utf-8', 'replace')
    if len(text.strip()) < 200:
        raise Unreadable(
            'This PDF has no text layer (it looks like scanned pages). Copy the technique table by hand or paste '
            'the text from another copy of the report.'
        )
    return text


def _from_layer(doc: dict, found: dict, notes: list) -> None:
    for t in doc['techniques']:
        tid = str(t.get('techniqueID') or '')
        if not _is_tid(tid):
            continue
        if t.get('enabled') is False:
            notes.append(f'{tid} is switched off in the layer and was left out.')
        elif t.get('score') or t.get('color') or t.get('comment'):
            # a cell without score, colour or comment is a parent that only holds its sub-techniques
            found.setdefault(tid, 'layer cell' + (f", score {t['score']}" if t.get('score') else ''))
    v = (doc.get('versions') or {}).get('attack')
    if v:
        notes.append(f'The layer was made for ATT&CK {v}.')


def _from_objects(doc: dict, found: dict) -> None:
    for o in _walk(doc):
        for r in o.get('external_references') or []:
            if isinstance(r, dict) and r.get('source_name') == 'mitre-attack' and _is_tid(r.get('external_id')):
                found.setdefault(r['external_id'], str(o.get('name') or 'attack-pattern'))
        if _is_tid(o.get('technique_id')):  # Attack Flow (STIX): attack-action
            found.setdefault(o['technique_id'], str(o.get('name') or 'action'))
        props = o.get('properties')
        if isinstance(props, list):  # Attack Flow Builder (.afb): [[key, value], ...]
            p = {x[0]: x[1] for x in props if isinstance(x, list) and len(x) == 2 and isinstance(x[0], str)}
            if _is_tid(p.get('technique_id')):
                found.setdefault(p['technique_id'], str(p.get('name') or 'action'))
        name = str(o.get('name') or '')
        if 'mitre-attack-pattern' in name or 'mitre-enterprise-attack' in name:  # MISP galaxy tag
            for m in TID_STRICT.finditer(name):
                found.setdefault(m.group(0), _cut(name))


def _cut(text: str, size: int = MAX_EVIDENCE) -> str:
    """One line of at most `size` characters, cut at a word."""
    text = ' '.join(html.unescape(text).split())
    if len(text) <= size:
        return text
    return text[: size + 1].rsplit(' ', 1)[0][:size].rstrip(' ,;:(') + ' …'


def _says(text: str) -> bool:
    """Is there more than an ID or a list of IDs?"""
    return sum(c.isalpha() for c in TID_LOOSE.sub(' ', text)) > MIN_WORDS


def _plain(text: str) -> str:
    """The text of a report without HTML; a link to a sub-technique has its ID beside its words, a heading starts with "#"."""

    def link(m: re.Match) -> str:
        tid = f'T{m.group(1)}.{m.group(2)}'
        return m.group(3) if tid in m.group(3) else f'{m.group(3)} ({tid})'

    text = LINKED.sub(link, text)
    text = HTML_HEAD.sub(lambda m: f'\n\n{"#" * int(m.group(1))} {" ".join(m.group(2).split())}\n\n', text)
    text = TAG.sub(' ', HTML_BLOCK.sub('\n', text))
    return html.unescape(URL_SUB.sub(lambda m: f'T{m.group(1)}.{m.group(2)}', text))


ABOUT_ONLY = (0, False, 'this paragraph')


def _headings(plain: str) -> tuple[list[tuple[int, str]], list[int]]:
    """([(position, heading)] where a part starts, in which techniques are named that need a look ('' = that part is over);
    [positions right after every heading, so that a heading is no part of the sentence below it])."""
    out: list[tuple[int, str]] = []
    after_heading = []
    at, before, aside = (
        0,
        '',
        None,
    )  # aside = (level, does it go on to the end) of the part we are in; level 0 = without a number
    lines = plain.split('\n')
    for i, raw in enumerate(lines):
        line, pos = raw.strip(), at
        at += len(raw) + 1
        to_the_end = bool(aside and aside[1])  # a part inside an appendix does not end the appendix
        if not line and aside == ABOUT_ONLY:
            aside = None
            out.append((pos, ''))
        if line and len(line) <= 90:
            marks = len(line) - len(line.lstrip('#'))
            title = line[marks:].strip(' *_')
            number = NUMBERED.match(title)
            name = title[number.end() :] if number else title
            level = marks or (number.group(1).count('.') + 1 if number else 0)
            after = lines[i + 1].strip() if i + 1 < len(lines) else ''
            words = len(name.split())
            shaped = (
                name[:1].isupper()
                and words <= 10
                and not TID_LOOSE.search(name)
                and name[-1] not in '.,;'
                and not re.search(r'\.{3}|\s\d+$', name)  # a line of the table of contents
                and not after[:1].islower()
                and (marks or not before or before[-1] in '.!?:' or (words <= 6 and bool(number)))
            )
            if shaped and (marks or number):
                after_heading.append(at)
            if shaped and ASIDE.match(name):
                aside = (level, to_the_end or (bool(TO_THE_END.match(name)) and not level))
                out.append((pos, _cut(name, 80)))
                after_heading.append(at)
            elif (
                shaped
                and aside
                and not aside[1]
                and (level <= aside[0] if aside[0] and level else (marks or number or not before))
            ):
                aside = None
                out.append((pos, ''))
        if line and not (out and out[-1][0] == pos) and not BROKEN_LINE.search(before):
            said = line.lstrip('#*_•●▪–- \t')
            said = said[m.end() :] if (m := NUMBERED.match(said)) else said
            if m := INLINE.match(said):
                aside = (len(line) - len(line.lstrip('#')), to_the_end or bool(TO_THE_END.match(said)))
                out.append((pos, _cut(m.group().rstrip(' :–—-.'), 80)))
            elif not aside and ABOUT.match(said) and TID_LOOSE.search(said):
                aside = ABOUT_ONLY
                out.append((pos, _cut(said, 80)))
        before = line
    return out, after_heading


def _bounds(plain: str, ends: list[int], start: int, stop: int, hits: list[tuple[int, int]]) -> tuple[int, int]:
    """The sentence around plain[start:stop]. In a table or a list, where many lines have an ID and nothing ends a sentence, only the
    lines that belong to this ID."""
    i = bisect.bisect_right(ends, start)
    s, e = (ends[i - 1] if i else 0), next((ends[k] for k in range(i, len(ends)) if ends[k] >= stop), len(plain))
    j = bisect.bisect_left(hits, (start, 0))
    row = lambda p: plain.rfind('\n', 0, p) + 1
    line_end = lambda p: n if (n := plain.find('\n', p)) >= 0 else len(plain)
    edge = lambda h: not plain[row(h[0]) : h[0]].strip(' •●▪*|-') or not plain[h[1] : line_end(h[1])].strip(' |')
    near = [h for h in hits[max(0, j - 2) : j + 3] if s <= h[0] < e and h[0] != start]
    rows_ = [h for h in near if row(h[0]) != row(start) and edge(h)]
    if rows_ and edge((start, stop)):
        if any(h[0] < start for h in rows_):
            s = max(s, row(start))
        if after := [h for h in rows_ if h[0] > start]:
            e = min(e, row(after[0][0]))
    if (e - s <= 4 * MAX_EVIDENCE and plain.count(';', s, e) > 2) or (
        e - s > 4 * MAX_EVIDENCE and plain.count(';', max(s, start - MAX_EVIDENCE), min(e, stop + MAX_EVIDENCE)) > 2
    ):  # "T1566.001 Phishing; T1204.002 User Execution; ...": its own entry of the list
        s = max(s, plain.rfind(';', s, start) + 1)
        e = k if (k := plain.find(';', stop, e)) >= 0 else e
    return s, e


def _show(plain: str, s: int, e: int, start: int, stop: int) -> str:
    """The sentence in one line; a very long one is cut on both sides of the ID."""
    if e - s <= MAX_EVIDENCE:
        return ' '.join(plain[s:e].split())
    room = MAX_EVIDENCE // 2
    a, b = max(s, start - room), min(e, stop + room)
    left, right = plain[a:start], plain[stop:b]
    left = '… ' + left.partition(' ')[2] if a > s else left
    right = right.rpartition(' ')[0] + ' …' if b < e else right
    return ' '.join(f'{left}{plain[start:stop]}{right}'.split())


def _from_text(text: str, found: dict, notes: list, known: frozenset[str], check: dict[str, str]) -> None:
    """found = {ID: the sentence it is in}; check = {ID: why it is not ticked for the user}."""
    plain = _plain(text)
    hits = []
    for m in TID_LOOSE.finditer(plain):
        parent, sub = f'T{m.group(1)}', m.group(2)
        tid = f'{parent}.{sub}' if sub else parent
        clean = bool(TID_STRICT.fullmatch(m.group(0))) and not (m.start() and plain[m.start() - 1].isalpha())
        if not clean and known and tid not in known:
            # glued or broken text: only believe it when it is a real ID; "T1105. 123 hosts" is T1105
            tid = parent if parent in known else ''
        if tid:
            hits.append((tid, m.start(), m.end() if tid != parent or not sub else m.start() + 5))
    if len(hits) > MAX_HITS:
        raise Unreadable(
            f'This text names technique IDs more than {MAX_HITS} times. Paste the part that describes the attack.'
        )
    parts, below = _headings(plain) if hits else ([], [])
    ends, places = sorted({*below, *(m.end() for m in SENTENCE.finditer(plain))}), [(a, b) for _, a, b in hits]
    starts = [p for p, _ in parts]
    best: dict[str, tuple[int, str, str]] = {}
    for tid, start, stop in hits:
        s, e = _bounds(plain, ends, start, stop, places)
        sentence = _show(plain, s, e, start, stop)
        k = bisect.bisect_right(starts, start)
        heading = parts[k - 1][1] if k else ''
        if no := NEGATION.search(sentence):
            # a sentence that says no wins over every other mention: the user must see it
            rank, why = 0, f'the sentence says “{" ".join(no.group(0).split())}”.'
        elif heading:
            rank, why = 3, f'it stands under the heading “{heading}”.'
        else:
            rank, why = (1 if _says(sentence) else 2), ''
        if tid not in best or rank < best[tid][0]:
            best[tid] = (rank, sentence, why)
    for tid, (_, sentence, why) in best.items():
        found[tid] = sentence
        if why:
            check[tid] = why
    for m in MISPRINT.finditer(plain):
        notes.append(
            f'"{m.group(0)}" is not a technique ID (too many digits): look it up in the report and add it below.'
        )
    for m in BARE.finditer(plain):
        if 'T' + m.group(1) not in found:
            notes.append(f'"{m.group(1)}" may be T{m.group(1)} printed without the T; add it below if it is.')


def extract(data: bytes, known: frozenset[str] = frozenset()) -> dict:
    """{'kind', 'found': {technique ID: the sentence it is in}, 'check': {technique ID: why the user has to look at it first},
    'notes': [...], 'text': plain text or ''}
    known = every technique ID of ATT&CK 18.1 (all domains, revoked too): used only to read IDs that a PDF
    glued to other words or broke in two. Raises Unreadable with a plain message."""
    found, notes, check = {}, [], {}
    if data[:5] == b'%PDF-':
        text = pdf_text(data)
        _from_text(text, found, notes, known, check)
        return {'kind': 'PDF report', 'found': found, 'check': check, 'notes': notes, 'text': text}
    text = data.decode('utf-8-sig', 'replace')
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        doc = None
    if isinstance(doc, dict) and isinstance(doc.get('techniques'), list) and ('domain' in doc or 'versions' in doc):
        _from_layer(doc, found, notes)
        return {'kind': 'ATT&CK Navigator layer', 'found': found, 'check': check, 'notes': notes, 'text': ''}
    if isinstance(doc, dict | list):
        _from_objects(doc if isinstance(doc, dict) else {'objects': doc}, found)
        if found:
            kind = 'MISP event' if isinstance(doc, dict) and 'Event' in doc else 'STIX / Attack Flow file'
            return {'kind': kind, 'found': found, 'check': check, 'notes': notes, 'text': ''}
    if len(text) > MAX_TEXT:
        raise Unreadable(TOO_LONG)
    _from_text(text, found, notes, known, check)
    return {'kind': 'text', 'found': found, 'check': check, 'notes': notes, 'text': TAG.sub(' ', text)}


def known_ids(att: 'Attack') -> frozenset[str]:
    """Every ID Kashif can name: Enterprise 18.1, the revoked ones it has a replacement for, ICS and Mobile."""
    from ..engine.attack import _other_domains

    return frozenset(att.techniques) | frozenset(att.replaced) | frozenset(_other_domains(att.core))


def review(found: dict, att: 'Attack') -> dict:
    """Check the IDs against ATT&CK 18.1.
    {'use': [(id, name, where)], 'replaced': [(old, new, name, where)], 'outside': [(id, note, where)]}"""
    use, replaced, outside = [], [], []
    for tid in sorted(found):
        if tid in att.techniques:
            use.append((tid, att.techniques[tid]['name'], found[tid]))
        elif tid in att.replaced:
            new = att.replaced[tid]
            replaced.append((tid, new, att.techniques[new]['name'], found[tid]))
        else:
            outside.append((tid, att.name(tid), found[tid]))
    return {'use': use, 'replaced': replaced, 'outside': outside}


def mark(text: str, ids: Iterable[str]) -> str:
    """The sentence as HTML with these IDs marked, also one that the PDF broke in two ("T1566 .001")."""
    pattern = '|'.join(re.escape(i).replace('\\.', r'\s?\.\s?') + r'(?!\d|\.\d)' for i in ids)
    out, at = [], 0
    for m in re.finditer(pattern, text) if pattern else ():
        out += [html.escape(text[at : m.start()]), f'<mark>{html.escape(m.group(0))}</mark>']
        at = m.end()
    return ''.join([*out, html.escape(text[at:])])


def rows(rev: dict, att: 'Attack', check: Mapping[str, str] | None = None) -> dict[str, list[dict]]:
    """The review as the page shows it: {'use': [{'id', 'name', 'where', 'old', 'check' (why the user has to look first)}] to tick,
    'not_used': [{'id', 'why', 'where'}]}.
    A revoked ID is a row under the ID that replaced it, with the old one named."""
    use = {t: {'id': t, 'name': name, 'where': where, 'old': []} for t, name, where in rev['use']}
    for old, new, name, where in rev['replaced']:
        use.setdefault(new, {'id': new, 'name': name, 'where': where, 'old': []})['old'].append(old)
    for t, row in use.items():
        row['check'] = ' '.join(x for i in [t, *row['old']] if (x := (check or {}).get(i)))
    left = [{'id': t, 'why': why_not(t, att), 'where': where} for t, _, where in rev['outside']]
    return {'use': [use[t] for t in sorted(use)], 'not_used': left}


def why_not(tid: str, att: 'Attack') -> str:
    """Why a technique the report names is not used."""
    if o := att.outside(tid):
        return f'{o["name"]}: a technique of ATT&CK for {o["domain"]}. An assessment covers Enterprise techniques.'
    if tid in att.retired:
        return f'{att.retired[tid]}: retired in ATT&CK, no replacement.'
    return 'ATT&CK 18.1 does not know this ID: a typing error?'


def selected(rows_: dict) -> list[str]:
    """Technique IDs to pre-tick of rows(): those in ATT&CK 18.1 and the replacements of revoked ones, without a doubtful one."""
    return [r['id'] for r in rows_['use'] if not r.get('check')]


def groups_named(text: str, att: 'Attack') -> list[dict]:
    """ATT&CK groups the text names (name or alias, whole word, same capitals), most often named first.
    Only a pointer for the user ("this report is about ..."): nothing is added from it."""
    out = []
    for g in att.groups.values():
        if g.get('kind', 'group') != 'group' or not g['techniques']:
            continue  # a group without Enterprise techniques in ATT&CK gives nothing to start from
        n = 0
        for name in [g['name'], *g.get('aliases', [])]:
            if len(name) >= (MIN_PLAIN_WORD if name.isalpha() else MIN_GROUP_NAME):
                n += len(re.findall(r'(?<![A-Za-z0-9])' + re.escape(name) + r'(?![A-Za-z0-9])', text))
        if n >= MIN_TIMES:
            out.append({'id': g['id'], 'name': g['name'], 'times': n, 'techniques': len(g['techniques'])})
    return sorted(out, key=lambda g: (-g['times'], g['name']))[:8]


def merge(reports: list[dict]) -> list[dict]:
    """Several reports -> one row per technique: [{'id', 'name', 'in': [report indexes], 'where'}],
    techniques named by most reports first; 'texts' = [(report index, where)]. reports = [{'name', 'ids': {id: where}, 'check': {id: why}}];
    'check' = [(report index, why)] of the reports in which the user has to look first"""
    rows: dict[str, dict] = {}
    for i, r in enumerate(reports):
        for tid, where in r['ids'].items():
            e = rows.setdefault(tid, {'id': tid, 'in': [], 'where': where, 'texts': [], 'check': []})
            e['in'].append(i)
            e['texts'].append((i, where))
            if why := (r.get('check') or {}).get(tid):
                e['check'].append((i, why))
    return sorted(rows.values(), key=lambda e: (-len(e['in']), e['id']))
