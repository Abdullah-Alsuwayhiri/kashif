"""Rule sets: the detection rules as named files, <data>/rules/<name>.yaml, one per environment, customer or tool.

An assessment uses ONE rule set. Detection scores live in DeTT&CT's technique file, and that file used to be shared by
every assessment on the same log sources; with several rule sets the scores of one would show up under another. So each
pair of log sources and rule set has a technique file of its own:

    techniques/<log sources>.yaml              with the first set, "my-rules" (the name files had before sets existed)
    techniques/<log sources>.<rule set>.yaml   with every other set

The dot cannot be typed in a name (common.slug_name, items.NAME_RE), so two pairs never share a file name.
"""

from collections.abc import Iterable

from ..config import Settings
from ..engine.attack import attack
from ..storage.repo import locked
from ..storage.store import Store
from . import asked as asked_
from . import datasources as dsf
from . import machines, myrules, samples
from . import ways as wy

FIRST = myrules.FILE


def read(settings: Settings, name: str = FIRST, rev: str | None = None) -> list[dict]:
    """The rules of a set ([] when there is no such set)."""
    st = Store(settings, 'rules')
    return myrules.load(st.read(name, rev)).get('rules') or [] if st.exists(name) else []


def read_ways(settings: Settings, name: str = FIRST) -> dict:
    """The user's choices per way (services/ways.py) of a set ({} when there are none)."""
    st = Store(settings, 'rules')
    return wy.clean(myrules.load(st.read(name)).get('ways')) if st.exists(name) else {}


def read_asked(settings: Settings, name: str = FIRST) -> dict:
    """Which rules of a set the user was asked about (services/asked.py)."""
    st = Store(settings, 'rules')
    return asked_.clean(myrules.load(st.read(name)).get('asked')) if st.exists(name) else {}


def open_rules(settings: Settings, name: str = FIRST) -> dict[str, dict]:
    """{technique: {label of a rule nobody answered for yet: why it is asked about}} of a set."""
    return asked_.open_rules(settings.core, read(settings, name), read_ways(settings, name), read_asked(settings, name))


def machine_groups(settings: Settings, name: str, logs: str = '') -> list[machines.Machines]:
    """The machine groups a rule set is about: those of these log sources, else of all it has scores for, else of all there are."""
    st = Store(settings)
    files = [logs] if logs else [n for n, _ in score_files(settings, name)] or st.list()
    return machines.of(*(dsf.load(st.read(n)) for n in files if st.exists(n)))


def env(settings: Settings, name: str, logs: str = '') -> wy.Env:
    """What decides which machines the rules of a set reach (services/ways.py)."""
    return wy.Env.of(read(settings, name), machine_groups(settings, name, logs), attack(settings.core))


@locked
def save(
    settings: Settings,
    rules: list[dict],
    message: str,
    name: str = FIRST,
    ways: dict | None = None,
    renamed: dict[tuple, tuple] | None = None,
    answered: Iterable[tuple[str, tuple]] = (),
    asked: dict | None = None,
) -> str | None:
    """Save the rules of a set as a new version (makes the set when it does not exist).
    ways = the new choices per way; None keeps the saved ones. Either way they follow the rules: renamed = {old key: new key}
    (new choices name the rules as they are now); ways whose rule is gone become "No rule". answered = the (technique, rule key)
    pairs the user answered for just now; asked = marks that come with an uploaded rule set, for rules without one (services/asked.py)."""
    st = Store(settings, 'rules')
    old = (read(settings, name), read_ways(settings, name))
    ways = wy.follow_rules(old[1], rules, renamed) if ways is None else wy.follow_rules(ways, rules)
    marks = asked_.after(asked_.joined(read_asked(settings, name), asked or {}), old, (rules, ways), renamed, answered)
    text = myrules.dump({'rules': rules, 'ways': ways, 'asked': marks})
    return st.save_version(name, text, message) if st.exists(name) else st.create(name, text, message)


def listing(settings: Settings) -> list[dict]:
    """Every rule set: name, number of rules and techniques, and whether it is the sample. First set first, sample last."""
    sample, out = samples.rule_set(settings), []
    for n in Store(settings, 'rules').list():
        doc = myrules.load(Store(settings, 'rules').read(n))
        rules, ways = doc.get('rules') or [], wy.clean(doc.get('ways'))
        techniques = {t for r in rules for t in r.get('techniques') or []}
        out.append(
            {
                'name': n,
                'rules': len(rules),
                'techniques': len(techniques),
                'sample': n == sample,
                'na': sum(len(es) for es in wy.not_applicable(ways).values()),
            }
        )
    return sorted(out, key=lambda x: (x['sample'], x['name'] != FIRST, x['name']))


def table(settings: Settings) -> list[dict]:
    """The sets for the rules page: "my-rules" is listed too while it is still empty (it gets a file with its first rule), unless
    the user renamed or deleted it. Assessments only offer the sets of listing()."""
    from ..storage import items

    sets = listing(settings)
    gone = items.resolve(settings, 'rules', FIRST) or any(
        x['kind'] == 'rules' and x['name'] == FIRST for x in items.trash_list(settings)
    )
    if gone or any(x['name'] == FIRST for x in sets):
        return sets
    return [{'name': FIRST, 'rules': 0, 'techniques': 0, 'sample': False, 'na': 0, 'empty': True}, *sets]


def own(settings: Settings) -> list[str]:
    """Names of the user's own rule sets (without the sample)."""
    return [x['name'] for x in listing(settings) if not x['sample']]


def default(settings: Settings) -> str:
    """The set a page shows when none is named: "my-rules", or the first own set when that one was renamed."""
    names = own(settings)
    return FIRST if FIRST in names or not names else names[0]


# ------------------------------------------------------------------ technique file of a pair
def technique_file(logs: str, rules: str) -> str:
    """Name of the technique file that keeps the scores of these log sources with this rule set."""
    return logs if rules == FIRST else f'{logs}.{rules}'


def score_files(settings: Settings, rules: str) -> list[tuple[str, str]]:
    """[(log sources, technique file)] with scores that belong to this rule set."""
    names = Store(settings, 'techniques').names()
    if rules == FIRST:
        logs = set(Store(settings, 'datasources').list())
        return [(n, n) for n in names if n in logs]
    return [(n[: -len(rules) - 1], n) for n in names if n.endswith(f'.{rules}')]


def pair_of(settings: Settings, file: str) -> tuple[str, str]:
    """(log sources, rule set) whose scores this technique file keeps; ('', '') for any other technique file."""
    logs, _, name = file.rpartition('.') if '.' in file else (file, '', FIRST)
    known = Store(settings, 'rules').exists(name) and Store(settings, 'datasources').exists(logs)
    return (logs, name) if known and technique_file(logs, name) == file else ('', '')


def name_error(settings: Settings, name: str) -> str:
    """Why a new rule set cannot have this name ('' = it can)."""
    from ..storage import items

    if not items.NAME_RE.match(name or ''):
        return 'Type a name: 2-63 characters, lower-case letters, digits, "-" or "_".'
    if Store(settings, 'rules').exists(name):
        return f"'{name}' already exists."
    if name != FIRST and score_files(settings, name):
        return f"There are detection scores with this name already ('{score_files(settings, name)[0][1]}'). Choose another name."
    return ''


def copy_scores(settings: Settings, old: str, new: str) -> int:
    """Give the new set a copy of every score file of the old one (scores set by hand, notes and their history).
    Returns the number of files."""
    from .wizard import generated_from

    fs, n = Store(settings, 'techniques'), 0
    for logs, file in score_files(settings, old):
        made = generated_from(fs, file)
        # the same first line as a generated file: the copy is as up to date with its log sources as the original
        head = f'Generated from {made[0]} ({made[1]}) by run {made[2]}' if made else f'Copy of {file}'
        fs.create(technique_file(logs, new), fs.read(file), f'{head}\n\nScores copied with rule set {old} -> {new}.')
        n += 1
    return n


# ------------------------------------------------------------------ which set an assessment uses
def on_sample(settings: Settings, doc: dict) -> bool:
    """The sample assessment, or any assessment on the sample log sources."""
    logs = samples.datasource_name(settings)
    return bool(doc.get('sample')) or bool(logs and doc.get('datasource') == logs)


def _there(settings: Settings, doc: dict, name: str) -> bool:
    """The rule set can be used: it exists, or it is "my-rules" and scores were set by hand without any rule."""
    if Store(settings, 'rules').exists(name):
        return True
    logs = doc.get('datasource')
    return name == FIRST and bool(logs) and Store(settings, 'techniques').exists(technique_file(logs, FIRST))


def deleted(settings: Settings, doc: dict) -> str:
    """The rule set this assessment was made with, when it was deleted; else ''."""
    from ..storage import items

    name = doc.get('rules') or (FIRST if doc.get('detection_saved') else '')
    gone = name and not Store(settings, 'rules').exists(name)
    return name if gone and any(x['kind'] == 'rules' and x['name'] == name for x in items.trash_list(settings)) else ''


def chosen(settings: Settings, doc: dict) -> str | None:
    """The rule set of an assessment; None = the user must choose (there are several, or the one it used was deleted:
    never switch to another customer's rules silently). Assessments made before rule sets existed have no choice
    stored: they used "my-rules" and keep it."""
    names = own(settings)
    sample = samples.rule_set(settings)
    had = doc.get('rules') or ''
    if not had and sample and on_sample(settings, doc):
        return sample
    if not had and doc.get('detection_saved'):
        had = FIRST
    if had:
        return had if _there(settings, doc, had) else None if names else FIRST
    return default(settings) if len(names) < 2 else None


def rules_for(settings: Settings, doc: dict) -> list[dict]:
    """The rules that may prefill this assessment's detection scores. Data folders from before rule sets can hold the
    sample rules inside "my-rules": those only count for the sample, and the user's own never do there."""
    name = chosen(settings, doc) or FIRST
    rules = read(settings, name)
    if name != FIRST:
        return rules
    keys = samples.rule_keys(settings)
    want = on_sample(settings, doc) and any(myrules.is_sample(r, keys) for r in rules)
    return [r for r in rules if myrules.is_sample(r, keys) == want]
