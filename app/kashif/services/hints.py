"""Help for two questions about the ways of a technique: "are these two the same?" and "which one does my rule catch?".

Everything here is worked out from texts that are in Kashif already: MITRE's steps, what MITRE says each step looks like in the log, and
the words of the user's rule. It is shown with its reason and is never counted: only the user's own choice is saved.

- compare(): puts the steps of two ways side by side, each next to the one it matches, and names the steps that only one of them
  has. Those are what the question is about: could a rule detect one way and miss the other?
- log_lines(): per way the one log line that tells it apart best from the other ways of its technique.
- fits(): the ways that share a rare word with a rule ("schtasks"), with that word. Most names say too little; then it says nothing.
- public_rules(): a published rule that looks for the same as the user's rule does in a way, with its condition.
"""

import functools
import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from itertools import repeat

import yaml

from ..engine.attack import attack
from . import rule_sources, ways
from .files import LOADER
from .plugins import RuleSource

SAME_STEP = 0.3  # how close two steps must be to be put side by side; below it they have only everyday words in common
RARE = 4.2  # a word in more than about 90 of the 6,000 steps says nothing about one way
SHORT = {'cim', 'com', 'dns', 'gpo', 'hta', 'smb', 'sql', 'ssh', 'rdp', 'vbs', 'wmi'}  # shorter words are left out
# words of rule names, queries and everyday English that name no way, also when MITRE's list uses them rarely
EVERYDAY = """
abnormal abuse abused access account across action activity add added address admin administrator after alert all allow also anomalous any api app
application attack attempt based before binary bypass by called change channel check child class client code command commandline common
condition config connection contain contains count create created creation critical current currentversion custom data date day default
defender delete deleted deletion destination detect detected detection deny device directory disable disabled disabling discovery domain
download drop enable endswith enumeration event excessive exclusion exe exec executable execute executed execution existing exploit
exploitation external extension failed feature field file filter first folder from function group hacktool hidden high host hostname image
import indicator information initiated injection input install installation installed instance integrity interactive internal key known large
launch launcher level line list load loaded local location log login logon low machine malicious malware management manipulation many method
microsoft misuse mode modification modified modify module monitor multiple name native network new normal object one open operation option
original originalfilename other output over parameter parent parentimage path payload permission persistence point policy port possible
potential powershell privilege privileges process product profile program protection protocol provider proxy query raise random rare read recon
reference registry remote remove request response rule run running same save script search security selection server service session set
setting settings several share shell side signature single source spawn spawned start startswith state status stop string success
successful suspicious svchost sysmon system target task technique temp test then through time tool transfer trigger triggered true type
uncommon unknown unusual update upload use used user using utility value version via view warning web website when where windows winlog
with without write writing
"""
_CUT = re.compile(r'(?<=\w{4})(ation|ing|ed|es|s)$')
_Y = re.compile(r'(?<=\w{2})(ied|ies)$')  # copied = copy
_EXACT = re.compile(r'["“\'‘][^"”\'’]*[-./\\][^"”\'’]*["”\'’]|\\\w')
_DASHES = str.maketrans('\u2010\u2011\u2012\u2013\u2212', '-----')
_JOINED = str.maketrans('', '', '\u200b\u2060\ufeff')


def words(text: object) -> list[str]:
    """The words of a text, without their endings."""
    found = re.findall(r'[a-z0-9]{2,}', str(text or '').translate(_JOINED).casefold())
    return [_CUT.sub('', _Y.sub('y', x)) for x in found]


_EVERYDAY = frozenset(words(EVERYDAY))
SMALL = frozenset(
    words(
        'a an the of to in on at by for from or and as is it its with via into any this that these those be are was were if e g i such '
        'using use uses used one more target targeted'
    )
    + ['or', 'as', 'is', 'an', 'to', 'of', 'in', 'on', 'at', 'by', 'it', 'be', 'if']
)


def _steps(way: Mapping) -> list[dict]:
    """Every step of a way: {'step', 'log' (data component), 'seen' (what the event looks like)}. A way MITRE describes twice has the
    steps of its first description here."""
    first, seen = (way.get('steps') or [[]])[0], (way.get('seen') or [[]])[0]
    return [{'step': s, 'log': log, 'seen': text} for s, (log, text) in zip(first, seen, strict=True)]


@functools.lru_cache(maxsize=4)
def _rarity(core: str) -> dict[str, float]:
    """{word: how rare it is among all steps of MITRE's list}"""
    texts = [
        set(words(f'{s["step"]} {s["seen"]}')) for ws in ways.catalogue(core).values() for w in ws for s in _steps(w)
    ]
    known = Counter(x for t in texts for x in t)
    return {x: math.log(len(texts) / n) for x, n in known.items()}


def _close(core: str, a: Mapping, b: Mapping) -> float:
    """How close two steps are, 0 to 1: their words, rare ones count more; a little more when both are in the same log."""
    rare = _rarity(core)

    def vector(s: Mapping) -> dict[str, float]:
        return {
            x: (1 + math.log(n)) * rare.get(x, 0) for x, n in Counter(words(s['step']) * 2 + words(s['seen'])).items()
        }

    va, vb = vector(a), vector(b)
    size = math.sqrt(sum(x * x for x in va.values()) * sum(x * x for x in vb.values())) or 1
    return sum(x * vb.get(k, 0) for k, x in va.items()) / size + (0.1 if a['log'] == b['log'] else 0)


def compare(core: str, a: Mapping, b: Mapping) -> dict:
    """Two ways side by side: {'rows': [(step of a or None, step of b or None)] in the order of a, 'same', 'only_a', 'only_b' (steps),
    'reason': one line, 'ask': what the answer depends on}. a and b are rows of ways.rows()."""
    left, right = _steps(a), _steps(b)
    pairs = sorted(
        ((_close(core, x, y), -i, -j) for i, x in enumerate(left) for j, y in enumerate(right)), reverse=True
    )
    at: dict[int, int] = {}
    for close, i, j in pairs:
        if close >= SAME_STEP and -i not in at and -j not in at.values():
            at[-i] = -j
    rows = [(x, right[at[i]] if i in at else None) for i, x in enumerate(left)]
    only_b = [y for j, y in enumerate(right) if j not in at.values()]
    only_a = [x for x, y in rows if y is None]
    n = len(at)
    if not left or not right:
        reason = 'One of them is your own way. It has no steps to compare.'
    elif not only_a and not only_b:
        reason = 'Every step of one has a similar step in the other.'
    else:
        reason = (
            f'{n} of {max(len(left), len(right))} steps are similar.'
            if n
            else 'No step of one is similar to a step of the other.'
        )
    return {
        'rows': rows + [(None, y) for y in only_b],
        'same': n,
        'acts_a': _acts([(x, y) for x, y in rows if y]),
        'acts_b': _acts([(y, x) for x, y in rows if y]),
        'only_a': only_a,
        'only_b': only_b,
        'reason': reason,
    }


# what a step does to a thing: "delete or modify" and "delete" are not the same
_ACTS = frozenset(
    words(
        'create delete modify change disable enable stop start restart copy download upload inject load install remove clear encrypt'
    )
)


def _acts(pairs: Iterable[tuple[Mapping, Mapping]]) -> list[str]:
    """The things that steps do and the similar steps of the other way do not, as written: [(this step, the other one)]."""
    out: dict[str, str] = {}
    for mine, other in pairs:
        theirs = _ideas(other['step']) | {x[:5] for x in words(other['step'])}  # "creates" is "create"
        for piece in re.findall(r'[^\W_]+', str(mine['step']).split('(')[0]):
            x = words(piece)
            if x and x[0] in _ACTS and not {x[0][:5], *_ideas(piece)} & theirs:
                out.setdefault(x[0], piece.lower())
    return list(out.values())


def marked(text: str, other: str) -> list[tuple[str, bool]]:
    """The text in pieces: [(piece, True when the other text does not have this word)], for two steps that are similar but not the same."""
    theirs, out = set(words(other)), []
    for piece in re.findall(r'[^\W_]+|[\W_]+', str(text).translate(_JOINED)):
        x = words(piece)
        new = bool(x) and x[0] not in theirs and x[0] not in SMALL
        if out and (out[-1][1] == new):
            out[-1] = (out[-1][0] + piece, new)
        else:
            out.append((piece, new))
    return out


def pairs(core: str, tid: str, rows: list[dict], joined: bool = False) -> list[dict]:
    """The pairs of this technique that may be one way described twice, both still counted (joined = also those that count as one
    already): [{'a', 'b' (rows), 'keep' (name of the one with more steps), 'one' (they count as one now), **compare()}]. Which pairs:
    ways.alike()."""
    out, at = [], {ways.norm(w['way']): w for w in rows}
    for k, name in ways.alike(core).get(tid, {}).items():
        a, b = at.get(k), at.get(ways.norm(name))
        if not a or not b or rows.index(a) > rows.index(b):
            continue
        same = next((y for x, y in ((a, b), (b, a)) if ways.norm(x['repeats']) == ways.norm(y['way'])), None)
        if (a['choice'] in ways.REASONS or b['choice'] in ways.REASONS) and not (joined and same):
            continue
        keep = same or (b if len(_steps(b)) > len(_steps(a)) else a)
        out.append({'a': a, 'b': b, 'keep': keep['way'], 'one': bool(same), **compare(core, a, b)})
    return out


# ------------------------------------------------------------------ the steps a rule could catch
# words that mean the same in the name of a rule and in MITRE's steps
SAME = [
    'office winword excel powerpnt powerpoint outlook onenote',
    'shell cmd powershell pwsh bash',
    'script macro wscript cscript vbs vba powershell',
    'mail email smtp message',
    'logon login signin authentication authenticate credential',
    'dump minidump procdump minidumpwritedump comsvcs',
    'share admin$ smb unc',
    'install create add register new',
    'copy write drop transfer save',
    'clear delete remove erase wipe',
    'disable stop terminate kill',
    'remote lateral',
    'encode encodedcommand base64 obfuscate',
]
# what a rule says that it looks for -> the logs that show it (parts of the names of ATT&CK's data components)
DOES = [
    (
        r'\b(starts?|started|spawn\w*|launch\w*|runs?|running|execut\w*|child|parent\w*|process creat\w*|'
        r'command ?line|4688|cmdline)\b',
        'Process Creation',
        'Command Execution',
    ),
    (
        r'\b(read|reads|access\w*|open\w*|handle|dump\w*)\b.*\b(memory|lsass\w*|process)\b|\b(memory|'
        r'lsass\w*)\b.*\b(read|access\w*|open\w*|dump\w*)\b|grantedaccess',
        'Process Access',
        'OS API Execution',
    ),
    (
        r'\b(files?|dll|binary|executable)\b.*\b(created?|dropp?e?d?|writt?e?n?|copied|copy|saved?)\b|\b(created?|'
        r'dropp?e?d?|write|written|copied|copy)\b.*\bfiles?\b|targetfilename',
        'File Creation',
        'File Modification',
    ),
    (r'\b(connect\w*|traffic|beacon\w*|outbound|inbound|dns|http|https|proxy|firewall)\b', 'Network'),
    (r'\b(registry|regkey|hklm|hkcu|reg add|currentversion)\b', 'Registry'),
    (
        r'\bservices?\b.*\b(install\w*|creat\w*|new|added)\b|\b(install\w*|creat\w*|new)\b.*\bservices?\b|\b(7045|'
        r'4697)\b',
        'Service Creation',
    ),
    (
        r'\b(task|job)s?\b.*\b(creat\w*|register\w*|new|added)\b|\b(creat\w*|new)\b.*\btask\b|\b(4698|106)\b',
        'Scheduled Job Creation',
    ),
    (
        r'\b(logons?|logins?|sign-?ins?|authenticat\w*|4624|4625|4771|4776|password spray\w*|brute)\b',
        'Authentication',
        'Logon Session',
    ),
    (r'\b(e-?mails?|phish\w*|attachment)\b', 'Application Log'),
    (r'\b(module|dll|image) ?(load\w*|side)\b|\bload\w* (a |of )?(dll|module)', 'Module Load'),
    (r'\b(script ?block|4104|amsi)\b', 'Script Execution'),
]
_SAID: dict[str, set[str]] = {}
for _i, _line in enumerate(SAME):
    for _x in words(_line):
        _SAID.setdefault(_x, set()).add(f'#{_i}')
_LOOKS = [(re.compile(p, re.I | re.S), logs) for p, *logs in DOES]
LOG = 3  # what the right kind of log is worth
STARTED = 5  # the step starts the very program the rule names (the log MITRE names for it can be another one)
CLEAR = 1.5  # how much closer than the next one a step must be to be called the closest: about one idea more
FITS = 0.7  # and how close, compared with the closest step of all ways: a way the rule does not fit has no closest step
OWN = 2.5  # how rare a word of a way's name must be to make a step that has it the way's own
NAMES_NOTHING = frozenset(
    words('create creation execute execution run access modify change delete use existing new command file')
)
SHARED = 0.34  # how close a step of another way must be to call a step shared


_PROGRAM = re.compile(r'([\w-]+)\.exe', re.I)
_NOT = re.compile(r'\b(?:without|not)\b[^;.]*', re.I)


def _told(step: Mapping) -> str:
    """What a step says that happens, without what it says that does not ("creation event without preceding schtasks process")."""
    return _NOT.sub(' ', f'{step["step"]}; {step["seen"]}')


def _ideas(text: object) -> set[str]:
    """The words of a text, or what they stand for ("winword" and "Office" are one idea), without the words that say nothing."""
    found = set()
    for x in words(re.sub(r'command (prompt|shell)', 'cmd', str(text or ''), flags=re.I)):
        found |= _SAID.get(x) or (set() if x in _EVERYDAY or x in SMALL else {x})
    return found


@functools.lru_cache(maxsize=4)
def _idea_rarity(core: str) -> dict[str, float]:
    texts = [_ideas(_told(s)) for ws in ways.catalogue(core).values() for w in ws for s in _steps(w)]
    known = Counter(x for t in texts for x in t)
    return {x: math.log(len(texts) / n) for x, n in known.items()}


def _logs(text: str) -> set[str]:
    """The logs that show what a rule says it looks for."""
    return {name for look, names in _LOOKS if look.search(text) for name in names}


def _nearness(core: str, tid: str, steps: list[dict], text: str) -> list[float]:
    """How close each step is to what a rule says: the ideas they share, rare ones count more; more when the step is in a log that the
    rule's words point to. The words of the technique's own name ("scheduled task") are in every step's story, so they do not count."""
    rare, telling_ = _idea_rarity(core), telling(text)
    mine = _ideas(text) - _ideas(attack(core).techniques[tid]['name'] if tid in attack(core).techniques else '')
    logs = _logs(text)
    out = []
    for s in steps:
        shared = mine & _ideas(_told(s))
        there = any(name in s['log'] for name in logs)
        started = {x for f in _PROGRAM.findall(s['step']) for x in words(f)} & set(telling_)
        exact = {
            x for x in shared if x in telling_ and not x.startswith('#')
        }  # the name of a tool or a switch says most
        out.append(
            sum(rare.get(x, 0) * (1.5 if x in exact else 1) for x in shared)
            + (LOG if there else 0)
            + (STARTED if started else 0)
        )
    return out


def closest(core: str, tid: str, rows: Iterable[Mapping], texts: Iterable[str]) -> dict[str, int]:
    """{way (norm): the number of the step that rules with these texts look for}. Only the ways where one step stands out, and where it is
    about as close as the closest step of all ways."""
    steps, found = {ways.norm(w['way']): _steps(w) for w in rows}, {}
    for text in texts:
        near = {k: _nearness(core, tid, ss, text) for k, ss in steps.items() if ss}
        best = max((max(n) for n in near.values()), default=0)
        for k, n in near.items():
            top = sorted(n, reverse=True)
            only_the_log = top[0] <= LOG and len(near) > 1  # too little to tell one way from the others
            if len(top) < 2 or top[0] < LOG or only_the_log or top[0] < FITS * best or top[0] - top[1] < CLEAR:
                continue
            found.setdefault(k, set()).add(n.index(top[0]))
    return {k: at.pop() for k, at in found.items() if len(at) == 1}  # rules that point to different steps point to none


_LITERAL = re.compile(r'(?<![\w-])[-/][A-Za-z]{2,}|[\w-]+\.exe|\b[A-Z][a-z]+[A-Z]\w*|\b[a-z]+[A-Z]\w+')
_FOR_EXAMPLE = re.compile(r'\((?:e\.g\.|for example|such as|or )[^)]*\)', re.I)


def _literals(step: Mapping) -> set[str]:
    """The names a step cannot do without: programs, switches, functions. Those given as an example are left out."""
    plain = _FOR_EXAMPLE.sub(' ', str(step['step']).translate(_DASHES))
    return {x.casefold() for x in _LITERAL.findall(plain)} - {'powershell', 'powershell.exe'}


@functools.lru_cache(maxsize=4096)
def shared_steps(core: str, tid: str) -> dict[str, list[tuple[str, ...]]]:
    """{way (norm): per step the other ways that have it too}. Creating a task is a step of the hidden-task ways as well, so catching it
    does not prove that the hidden way is caught. A step that has a word of its way's own name ("hidden", "schtasks") belongs to that
    way, unless every way has the word; a possible repeat (ways.alike) is not another way."""
    listed, twins = ways.catalogue(core).get(tid, []), ways.alike(core).get(tid, {})
    rare = _rarity(core)
    names = {ways.norm(w['way']): set(words(w['way'])) for w in listed}
    common = Counter(x for n in names.values() for x in n)
    steps = {ways.norm(w['way']): _steps(w) for w in listed}
    out = {}
    for w in listed:
        k = ways.norm(w['way'])
        own = {x for x in names[k] if common[x] <= max(2, len(listed) // 2) and rare.get(x, 9) >= OWN}
        own -= SMALL | NAMES_NOTHING | set(words(attack(core).techniques[tid]['name']))
        found: list[tuple[str, ...]] = []
        for s in steps[k]:
            also = [
                o['way']
                for o in listed
                if (n := ways.norm(o['way'])) not in (k, ways.norm(twins.get(k, '')))
                and any(_close(core, s, x) >= SHARED and _literals(s) <= _literals(x) for x in steps[n])
            ]
            found.append(() if own & set(words(s['step'])) else tuple(also))
        out[k] = found
    return out


def steps_for(core: str, tid: str, rows: list[dict], texts: Iterable[str] = ()) -> dict[str, list[dict]]:
    """{way (norm): its steps that a rule could catch}, the closest one to the rule's own words first ('near'); where none stands out they
    are in MITRE's order and none is marked. 'shared' = the other ways that have the step too."""
    also, near = shared_steps(core, tid), closest(core, tid, rows, [t for t in texts if str(t).strip()])
    out = {}
    for w in rows:
        k, steps = ways.norm(w['way']), _steps(w)
        others = also.get(k) or [()] * len(steps)
        found = [
            {**s, 'near': i == near.get(k), 'shared': list(o)}
            for i, (s, o) in enumerate(zip(steps, others, strict=True))
        ]
        out[k] = sorted(found, key=lambda s: not s['near'])
    return out


def brief(text: str, most: int = 100) -> str:
    """A step in few words: without the examples in brackets, cut at a word. The whole text is one click away."""
    short = ' '.join(re.sub(r'\s*\([^()]*\)', '', str(text)).split())
    return short if len(short) <= most else short[:most].rsplit(' ', 1)[0].rstrip(' ,;:') + ' …'


# ------------------------------------------------------------------ which way a rule catches
def telling(text: object) -> dict[str, str]:
    """{word without its ending: the word as written} for the words of a rule that can name a way."""
    out = {}
    for x in re.findall(r'[A-Za-z0-9]{2,}', str(text or '').translate(_JOINED)):
        short = words(x)
        if short and short[0] not in _EVERYDAY and (len(x) > 3 or x.casefold() in SHORT) and not x.isdigit():
            out.setdefault(short[0], x)
    return out


def fits(core: str, tid: str, rows: list[dict], text: object) -> dict[str, list[str]]:
    """{way (norm): [words]}: the ways that share the most rare words with the text of a rule. A word in the name of a way counts double, a
    word that every way has does not count, and a hint for most of the ways is none. {} = the text does not say which way.
    A longer word counts when it begins with the other one ("encoded", "EncodedCommand")."""
    named = [w for w in rows if w['steps']]
    if len(named) < 2:
        return {}
    rare, mine = _rarity(core), telling(text)
    names = [set(words(w['way'])) for w in named]
    # a step that other ways have too does not tell which way it is
    also = shared_steps(core, tid)
    own = lambda w: [s for s, o in zip(_steps(w), also.get(ways.norm(w['way'])) or repeat(()), strict=False) if not o]
    said = [n | {x for s in own(w) for x in words(_told(s))} for w, n in zip(named, names, strict=True)]

    def same(x: str, theirs: set[str]) -> str:
        if x in theirs:
            return x
        long = (y for y in theirs if min(len(x), len(y)) >= 5 and (y.startswith(x) or x.startswith(y)))
        return min(long, key=len, default='')

    hits = [{x: y for x in mine if (y := same(x, t))} for t in said]
    known = Counter(x for h in hits for x in h)
    hits = [{x: y for x, y in h.items() if rare.get(y, 0) >= RARE and known[x] < len(named)} for h in hits]
    worth = [sum(2 if y in n else 1 for y in set(h.values())) for h, n in zip(hits, names, strict=True)]
    best = [i for i, n in enumerate(worth) if n and n == max(worth)]
    if len(best) > max(1, len(named) // 2):
        return {}
    return {ways.norm(named[i]['way']): _shown(mine[x] for x in hits[i]) for i in best}


def _shown(found: Iterable[str]) -> list[str]:
    """The words to show: without those another one begins with, the longest ones, at most three."""
    ws = sorted(set(found), key=lambda x: (-len(x), x.casefold()))
    return [x for i, x in enumerate(ws) if not any(y.casefold().startswith(x.casefold()) for y in ws[:i])][:3]


def alike_rules(rules: list[dict]) -> list[list[dict]]:
    """Rules to answer for together: same tool, machine groups and kind of alert, and at least half of their telling words in common."""
    out: list[list[dict]] = []
    key = lambda r: (
        str(r.get('system') or '').casefold(),
        sorted(str(a).casefold() for a in r.get('applies_to') or ['all']),
        int(r.get('score') or 0) > 0,
    )
    said = lambda r: {x for x in words(r['name']) if len(x) > 2}
    for r in rules:
        for group in out:
            if all(key(g) == key(r) and 2 * len(said(g) & said(r)) >= len(said(g) | said(r)) > 0 for g in group):
                group.append(r)
                break
        else:
            out.append([r])
    return out


# ------------------------------------------------------------------ a published rule beside a way
ENOUGH = 0.6  # how much of what the user's rule says a published rule must say too


@functools.lru_cache(maxsize=1024)
def _condition(source: RuleSource, core: str, path: str) -> tuple[str, str]:
    """(what a published rule looks for, its author): the `detection` part of a Sigma rule, the search of a Splunk one."""
    doc = next(iter(yaml.load_all(source.read(core, path), LOADER)), None) or {}
    look = doc.get('detection') or doc.get('search') or ''
    text = yaml.safe_dump(look, sort_keys=False, allow_unicode=True, width=110) if isinstance(look, dict) else str(look)
    return text.strip(), str(doc.get('author') or '')


def _worth(mine: set[str], theirs: set[str], rare: Mapping[str, float]) -> float:
    return sum(rare.get(x, OWN) for x in mine & theirs)


def public_rules(
    core: str,
    tid: str,
    rows: list[dict],
    way: str,
    sources: Iterable[RuleSource],
    texts: Iterable[str] = (),
    limit: int = 2,
) -> list[dict]:
    """Published rules of this technique that look for the same as the user's rule (texts) does in this way: [{'title', 'source',
    'licence', 'path', 'author', 'looks_for' (its condition), 'words'}], the best first. Such a rule says most of what the user's rule
    says, its title is about it, and it looks for the same step. None is better than a poor one: [] when the user's rule says too little."""
    at, rare, found = ways.norm(way), _idea_rarity(core), []
    row = next((w for w in rows if ways.norm(w['way']) == at), None)
    said = [x for x in texts if str(x).strip()]
    steps = _steps(row) if row else []
    if not steps or not said:
        return []
    near = closest(core, tid, rows, said).get(at)
    # of a long search only the ideas count that are in the steps of this technique
    # the words of the technique's name are in every rule of the technique; they count when the user's rule says nothing else
    name = _ideas(attack(core).techniques[tid]['name'] if tid in attack(core).techniques else '')
    known = set().union(*(_ideas(_told(s)) for w in rows for s in _steps(w)))
    mine = []
    for x in map(_ideas, said):
        x = (x & known) or x
        mine.append((x - name, ENOUGH) if x - name else (x, 0.01))
    logs = set().union(*map(_logs, said))
    step = _ideas(_told(steps[near])) if near is not None else _ideas(row['way'])
    for s in sources:
        for r in rule_sources.index(core, s)['by_tech'].get(tid, []):
            try:
                text, author = _condition(s, core, r['path'])
            except (OSError, yaml.YAMLError, StopIteration):
                continue
            title, theirs = _ideas(r['title']), _ideas(f'{r["title"]} {text}')
            like = max(
                (part, _worth(m, title, rare))
                if m and (part := _worth(m, theirs, rare) / _worth(m, m, rare)) >= enough
                else (0, 0)
                for m, enough in mine
            )
            if not like[1] or (logs and not logs & _logs(f'{r["title"]} {text}')):
                continue
            if near is not None:
                close = _nearness(core, tid, steps, f'{r["title"]} {text}')
                if close[near] < FITS * max(close):
                    continue
            elif len(rows) > 1 and at not in fits(core, tid, rows, text):
                continue
            about = set().union(*(m for m, _ in mine)) | step
            hit = _shown(w for x, w in telling(text).items() if _ideas(x) & about or x in about)
            if hit:
                score = like[0] * 4 + like[1] + _worth(step, theirs, rare) / math.log(20 + len(text))
                found.append((score, r, s, text, author, hit))
    found.sort(key=lambda x: -x[0])
    return [
        {
            'title': r['title'],
            'source': s.name,
            'source_id': s.id,
            'licence': s.licence,
            'path': r['path'],
            'author': author,
            'looks_for': text[:2500] + (' …' if len(text) > 2500 else ''),
            'words': hit,
        }
        for _, r, s, text, author, hit in found[:limit]
    ]
