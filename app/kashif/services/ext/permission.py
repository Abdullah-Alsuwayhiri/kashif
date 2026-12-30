"""Which plugins may run and what each may read. The answers are in prefs.yaml: plugins_external (the switch) and plugins,
{id: {"off": true}} for one that comes with Kashif, {id: {"hash", "version", "reads"}} for one of somebody else that was approved."""

from collections.abc import Iterable
from dataclasses import dataclass

from ...config import Settings
from ...storage import prefs
from ...storage.repo import locked
from . import data, registry
from .registry import Plugin
from .runner import Stopped

ON, OFF, WAITS, CHANGED = 'on', 'off', 'not_approved', 'changed'
SWITCH = 'plugins_external'


@dataclass(frozen=True)
class Entry:
    """A plugin with its state. reads = the parts it gets; new, gone = how the parts it asks for differ from the ones that were approved."""

    plugin: Plugin
    state: str
    reads: tuple[str, ...] = ()
    new: tuple[str, ...] = ()
    gone: tuple[str, ...] = ()


@dataclass(frozen=True)
class Overview:
    """What Settings and the Reports page show."""

    external: bool
    entries: dict[str, Entry]
    problems: list[tuple[str, str]]

    @property
    def usable(self) -> list[Entry]:
        """The ones that can be started."""
        return [e for e in self.entries.values() if e.state == ON]


def overview(settings: Settings) -> Overview:
    """Every plugin and its state. The folders are read again each time, so a new or a changed plugin is seen without a restart."""
    kept = prefs.load(settings)
    found = registry.scan(settings, external=kept[SWITCH])
    return Overview(
        kept[SWITCH], {n: _entry(p, kept['plugins'].get(n)) for n, p in found.plugins.items()}, found.problems
    )


def _entry(plugin: Plugin, said: object) -> Entry:
    said, asks = said if isinstance(said, dict) else {}, plugin.manifest.reads
    if plugin.builtin:
        return Entry(plugin, OFF) if said.get('off') is True else Entry(plugin, ON, asks)
    if not isinstance(said.get('hash'), str) or not isinstance(said.get('reads'), list):
        return Entry(plugin, WAITS)
    reads = said['reads']
    if said['hash'] != plugin.hash:
        asked = said.get('asked') if isinstance(said.get('asked'), list) else reads
        return Entry(
            plugin, CHANGED, (), tuple(x for x in asks if x not in asked), tuple(x for x in asked if x not in asks)
        )
    return Entry(plugin, ON, tuple(x for x in asks if x in reads))


def allowed(settings: Settings, plugin_id: str) -> Entry:
    """The plugin, if it may run now; Stopped says why not."""
    seen = overview(settings)
    e = seen.entries.get(plugin_id)
    if e is None:
        why = next((words for name, words in seen.problems if name == plugin_id), '')
        raise Stopped(
            'bad_manifest' if why else 'off',
            why or f'There is no plugin “{plugin_id[:60]}”, or plugins of others are off.',
        )
    if e.state == ON:
        return e
    name = f'“{e.plugin.manifest.name}”'
    words = {
        OFF: f'{name} is turned off. Turn it on in Settings.',
        WAITS: f'{name} is not approved yet. Approve it in Settings.',
        CHANGED: f'The files of {name} changed after the approval. Check it in Settings.',
    }
    raise Stopped(e.state, words[e.state])


@locked
def switch(settings: Settings, on: bool) -> None:
    """Turn plugins of others on or off. What was approved stays written down."""
    prefs.save(settings, plugins_external=on)


@locked
def approve(settings: Settings, plugin_id: str, shown_hash: str, reads: Iterable[str]) -> str:
    """Approve a plugin of somebody else as it was shown (shown_hash), with these parts. Returns what went wrong, or ''."""
    e = overview(settings).entries.get(plugin_id)
    if e is None or e.plugin.builtin:
        return 'This plugin is not there any more. Nothing was approved.'
    name = f'“{e.plugin.manifest.name}”'
    if e.plugin.hash != shown_hash:
        return (
            f'The files of {name} changed after this page was opened. Nothing was approved. Read again what it is now.'
        )
    may = [x for x in e.plugin.manifest.reads if x in set(reads)]
    if e.plugin.manifest.reads and not may:
        return f'Tick what {name} may read. Nothing was approved.'
    asked = list(e.plugin.manifest.reads)
    _keep(settings, plugin_id, {'hash': shown_hash, 'version': e.plugin.manifest.version, 'reads': may, 'asked': asked})
    return ''


@locked
def turn(settings: Settings, plugin_id: str, on: bool) -> None:
    """Turn a plugin off, or one that comes with Kashif on again. For one of somebody else the approval ends."""
    if e := overview(settings).entries.get(plugin_id):
        _keep(settings, plugin_id, None if on or not e.plugin.builtin else {'off': True})


def _keep(settings: Settings, plugin_id: str, said: dict | None) -> None:
    kept = dict(prefs.load(settings)['plugins'])
    kept.pop(plugin_id, None)
    prefs.save(settings, plugins=kept | ({plugin_id: said} if said else {}))


def words(reads: Iterable[str]) -> list[str]:
    """The parts in plain words."""
    return [data.PARTS.get(x, x) for x in reads]
