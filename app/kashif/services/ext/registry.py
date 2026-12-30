"""Which plugins are there: folders with a manifest, in the folder that comes with Kashif and in the one the administrator fills. A folder
is only read here. Nothing in it runs, and a fault in one leaves out that one, with a sentence."""

import hashlib
import os
from dataclasses import dataclass, field

from ...config import Settings
from . import manifest as mf

MAX_FILES, MAX_BYTES = 500, 20 * 1024 * 1024  # of one plugin


@dataclass(frozen=True)
class Plugin:
    """A plugin that can be used, if it is switched on (services/ext/permission.py)."""

    manifest: mf.Manifest
    folder: str
    hash: str  # over the name and the content of every file
    builtin: bool

    @property
    def id(self) -> str:
        """Its short name."""
        return self.manifest.id


@dataclass
class Found:
    """The plugins, and the folders that were left out: [(folder, sentence)]."""

    plugins: dict[str, Plugin] = field(default_factory=dict)
    problems: list[tuple[str, str]] = field(default_factory=list)


def scan(settings: Settings, external: bool) -> Found:
    """Every plugin. external = also those somebody else wrote."""
    out, seen = Found(), {}
    for kind, root in settings.plugin_dirs.items():
        if not root or not os.path.isdir(root) or (kind == 'external' and not external):
            continue
        for entry in sorted(os.listdir(root)):
            folder, name = os.path.join(root, entry), ''.join(c if c.isprintable() else '?' for c in entry)
            if name.startswith(('.', '__')) or not (os.path.isdir(folder) or os.path.islink(folder)):
                continue
            seen.setdefault(name, []).append(kind)
            try:
                out.plugins[name] = one(folder, builtin=kind == 'builtin')
            except mf.Fault as e:
                out.problems.append((name, f'The plugin in folder “{name}” was left out: {e}'))
            except OSError as e:
                out.problems.append(
                    (name, f'The plugin in folder “{name}” was left out: it cannot be read ({e.strerror}).')
                )
    for name in [n for n, kinds in seen.items() if len(kinds) > 1]:
        out.plugins.pop(name, None)
        words = f'Two plugins have the id “{name}”: one built in and one in the plugin folder. Both were left out.'
        out.problems = [p for p in out.problems if p[0] != name] + [(name, words)]
    return out


def one(folder: str, builtin: bool = False) -> Plugin:
    """The plugin in this folder; manifest.Fault says why it cannot be used."""
    if os.path.islink(folder):
        raise mf.Fault('it is a link to another place, not a folder.')
    m = mf.read(folder)
    if not os.path.isfile(os.path.join(folder, 'main.py')):
        raise mf.Fault('it has no main.py.')
    return Plugin(m, folder, content_hash(folder), builtin)


def content_hash(folder: str) -> str:
    """One value over the name and the content of every file: it changes with any byte. A link is refused: what it points to could change
    without the plugin changing."""
    paths, size = [], 0
    for at, folders, files in os.walk(folder):
        for name in [*folders, *files]:
            if os.path.islink(os.path.join(at, name)):
                raise mf.Fault(f'“{name}” in it is a link. A plugin may only have files of its own.')
        paths += [os.path.join(at, name) for name in files]
        if len(paths) > MAX_FILES:
            raise mf.Fault(f'it has more than {MAX_FILES} files.')
    h = hashlib.sha256()
    for path in sorted(paths):
        size += os.path.getsize(path)
        if size > MAX_BYTES or not os.path.isfile(path):
            raise mf.Fault(f'it is larger than {MAX_BYTES // 1024 // 1024} MB.')
        with open(path, 'rb') as f:
            content = f.read()
        name = os.path.relpath(path, folder).encode()
        h.update(b'%d %b %d ' % (len(name), name, len(content)))
        h.update(content)
    return h.hexdigest()
