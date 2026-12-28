"""Plugins: Python modules that add something to Kashif without a change in Kashif's own code.

A plugin is Python code with full access to Kashif and its data. Only the administrator of the machine can install one:
put the module on the machine and name it in the KASHIF_PLUGINS environment variable (comma-separated import paths).
There is no upload of plugin code through the web pages, on purpose. How to write one: docs/PLUGINS.md.

    KASHIF_INTERFACE = 1            # the version of this interface the plugin was written for
    def register(kashif):
        kashif.add(kashif.RuleSource(id='acme', ...))

Kinds (one class each; a new kind = a new class here):
- RuleSource: a public or own collection of detection rules, listed on the rule ideas page (services/rule_sources.py);
- Drafter:    writes a draft of report text from the run outputs (none is installed);
- Query:      a query text for a product plus the meaning of its result columns. Accepted and kept; nothing uses it yet
              (planned: measured data quality of log sources).

Each plugin is loaded on its own: one that fails, or was written for another interface version, is left out with a plain
message (problems()), and everything else keeps working. Kashif's own rule sources are loaded the same way.
"""

import importlib
import logging
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

INTERFACE = 1  # raise it when a plugin written for the old version could stop working
BUILTIN = ('kashif.services.sigma', 'kashif.services.splunk')
UUID = r'[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}'
log = logging.getLogger('kashif')


class PluginError(RuntimeError):
    """A plugin failed while it worked; the message names it."""


@dataclass(frozen=True)
class RuleSource:
    """A collection of detection rules. `rules(core)` returns dicts with:
    id, title, techniques (list of ATT&CK IDs), platforms (ATT&CK platform names; empty = not stated), logs (text),
    level and/or type (as the source words them), description; optional: status, folder, group, path (for `read`)."""

    id: str  # short, for addresses and settings: 'acme'
    name: str  # as shown: 'Acme'
    ref: str  # one word that ties a marked row to its rule, written in the rule's note: 'Acme <rule id>'
    licence: str
    commit: str  # the pinned version of the rules
    url: str
    rules: Callable[[str], list[dict]]
    read: Callable[[str, str], str] | None = None  # (core, path) -> text of one rule file; FileNotFoundError if unknown
    id_pattern: str = UUID  # what a rule id looks like: a note that only starts with the same word is not a reference
    mark: str = ''  # put behind the rule's name in lists, so equal titles of two sources stay two rules


@dataclass(frozen=True)
class Drafter:
    """Drafts report text: `draft(section_key, run_outputs)`. It may only use the run outputs it is given."""

    id: str
    draft: Callable[[str, dict], str]


@dataclass(frozen=True)
class Query:
    """A ready query for a product, and what each column of its result means ({column name: Kashif field})."""

    id: str
    name: str
    product: str
    text: str
    columns: Mapping[str, str] = field(default_factory=dict)
    licence: str = ''


KINDS = (RuleSource, Drafter, Query)
_items: dict[type, dict[str, object]] = {k: {} for k in KINDS}
_problems: dict[str, str] = {}  # plugin or source -> plain message
_state = {'loaded': False}


class Kit:
    """What a plugin's register() gets: the classes and add()."""

    INTERFACE = INTERFACE
    RuleSource, Drafter, Query = KINDS

    @staticmethod
    def add(item: object) -> None:
        """Take one item of a plugin; ValueError when it cannot be used."""
        kind = type(item)
        if kind not in _items:
            raise ValueError('it adds something of an unknown kind')
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,40}', str(item.id)):
            raise ValueError(f"the id '{item.id}' must be short: lower-case letters, digits, '-' or '_'")
        if item.id in _items[kind]:
            raise ValueError(f"the id '{item.id}' is used already")
        if kind is RuleSource:
            _check_source(item)
        elif kind is Query and not (item.text.strip() and isinstance(item.columns, Mapping)):
            raise ValueError('a query needs its text and a column mapping')
        _items[kind][item.id] = item


def _check_source(s: RuleSource) -> None:
    others = [x for x in _items[RuleSource].values() if isinstance(x, RuleSource)]
    if not re.fullmatch(r'[A-Za-z][\w.-]*', s.ref):
        raise ValueError(f"the reference word '{s.ref}' must be one word")
    if s.ref.lower() in {'att&ck', *(x.ref.lower() for x in others)} or s.name.lower() in {
        x.name.lower() for x in others
    }:
        raise ValueError(f"the name '{s.name}' or reference word '{s.ref}' is used already")
    if not (s.licence and s.commit and callable(s.rules)):
        raise ValueError('a rule source needs a licence, a pinned version and its rules')
    re.compile(s.id_pattern)


# ------------------------------------------------------------------ loading
def report(name: str, message: str) -> None:
    """Remember a problem of a plugin for the pages (and the log)."""
    if _problems.get(name) != message:
        _problems[name] = message
        log.warning('Plugin %s: %s', name, message)


def problems() -> list[tuple[str, str]]:
    """[(plugin, plain message)] of everything that was left out."""
    return sorted(_problems.items())


def load(module: str) -> bool:
    """Load one plugin module. Whatever goes wrong stays with this plugin: nothing it added is kept."""
    before = {k: dict(v) for k, v in _items.items()}
    try:
        m = importlib.import_module(module)
        version = getattr(m, 'KASHIF_INTERFACE', None)
        if version != INTERFACE:
            said = (
                f'was made for version {version} of'
                if version is not None
                else 'does not say which version it needs of'
            )
            raise _Refused(f'It {said} the plugin interface; this Kashif has version {INTERFACE}. It was not loaded.')
        m.register(Kit)
        return True
    except (Exception, SystemExit) as e:
        for k, v in before.items():
            _items[k].clear()
            _items[k].update(v)
        why = str(e) if isinstance(e, _Refused) else f'It could not be loaded ({type(e).__name__}: {e}).'
        report(module, why)
        return False


class _Refused(Exception):
    """A plugin for another interface version."""


def load_all() -> None:
    """Load Kashif's own rule sources, then the plugins the administrator named in KASHIF_PLUGINS."""
    _state['loaded'] = True
    for module in (*BUILTIN, *(m.strip() for m in os.environ.get('KASHIF_PLUGINS', '').split(',') if m.strip())):
        load(module)


def rule_sources() -> list[RuleSource]:
    """The rule sources that can be used, in the order they were loaded (Kashif's own first)."""
    if not _state['loaded']:  # used outside the web app
        load_all()
    return [x for x in _items[RuleSource].values() if isinstance(x, RuleSource)]


def queries() -> list[Query]:
    """The queries plugins brought (not used by any page yet)."""
    return [x for x in _items[Query].values() if isinstance(x, Query)]


# ------------------------------------------------------------------ report drafters
def register(name: str, fn: Callable[[str, dict], str]) -> None:
    """Register a report-text drafter under `name`."""
    _items[Drafter][name] = Drafter(name, fn)


def available() -> list[str]:
    """Names of the report-text drafters. Drafts are stored with source "ai-draft" and labelled until accepted."""
    return sorted(_items[Drafter])


def draft(name: str, section: str, run_outputs: dict) -> str:
    """Draft text for one report section with the named drafter."""
    d = _items[Drafter][name]
    assert isinstance(d, Drafter)
    try:
        text = d.draft(section, run_outputs)
    except (Exception, SystemExit) as e:
        log.exception('Plugin %s failed', name)
        raise PluginError(f'The plugin “{name}” failed ({type(e).__name__}: {str(e)[:300]}).') from e
    if not isinstance(text, str):
        raise PluginError(f'The plugin “{name}” did not give back a text.')
    return text
