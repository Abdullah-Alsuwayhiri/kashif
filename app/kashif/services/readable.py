"""Can Kashif use a file of the data folder? Files get there in other ways than through the pages: from a backup, from an older version,
by hand. One that cannot be read must not stop a page that lists many. storage/store.py asks here: its list() has the files that can be
used, broken() the others with the reason, and read() of a broken one is an UnreadableError.
"""

import os
from collections.abc import Callable, Mapping
from typing import Any

from ruamel.yaml.error import YAMLError

from . import yamltext

LISTS = {  # the parts a file must have as a list of entries, when it has them
    'datasources': ('systems', 'data_sources'),
    'techniques': ('techniques',),
    'threats': ('groups',),
    'rules': ('rules',),
    'reports': ('gaps',),
    'assessments': (),
}
WHAT = {
    'datasources': 'log sources',
    'techniques': 'detection scores',
    'threats': 'a threat scenario',
    'rules': 'detection rules',
    'reports': 'a report',
    'assessments': 'a threat assessment',
}


def _tries() -> dict[str, Callable[[Any], object]]:
    """What the pages do with a file of each folder; an exception = its parts are not what they should be."""
    from . import editing, machines, techfiles
    from . import threats as thr
    from . import ways as wy

    def techniques(d: dict) -> None:
        for t in d.get('techniques') or []:
            str(t['technique_id'])
            for kind in techfiles.KINDS_OF_SCORE:
                for o in t.get(kind) or []:
                    techfiles.current(o)
                    list(o.get('applicable_to') or [])

    def rules(d: dict) -> None:
        for r in d.get('rules') or []:
            r['name'].strip(), int(r['score']), [t.upper() for t in r['techniques']], (r.get('system') or '').strip()
            [a.casefold() for a in r.get('applies_to') or []]
        wy.clean(d.get('ways'))

    return {
        'datasources': lambda d: (editing.model_from_doc(d), machines.of(d)),
        'techniques': techniques,
        'threats': thr.summary,
        'rules': rules,
        'reports': lambda d: d['run'].strip(),
        'assessments': lambda d: (d.get('threat') or {}).get('kind'),
    }


_known: dict[str, tuple[tuple, str]] = {}  # path -> (its state on the disk, what is wrong with it)


def problem(folder: str, path: str) -> str:
    """Why the file cannot be used, in one plain sentence ('' = it can). Looked at once per version of the file."""
    try:
        st = os.stat(path)
    except OSError:
        return ''  # no such file: that is said elsewhere
    state = (st.st_mtime_ns, st.st_size, st.st_ino)
    if (was := _known.get(path)) and was[0] == state:
        return was[1]
    said = _look(folder, path)
    _known[path] = (state, said)
    return said


def _look(folder: str, path: str) -> str:
    what = WHAT.get(folder, 'data')
    try:
        with open(path, encoding='utf-8') as f:
            doc = yamltext.load(f.read())
    except UnicodeDecodeError:
        return 'it is not a text file.'
    except OSError as e:
        return f'the system does not give it to Kashif ({e.strerror}).'
    except YAMLError as e:
        said = yamltext.said(e)
        return said[0].lower() + said[1:]
    except ValueError:  # a date that does not exist, a number that is none
        return 'one of its values is not what it says it is, for example a date that does not exist.'
    if not isinstance(doc, Mapping):
        return f'it does not hold {what}.'
    for part in LISTS.get(folder, ()):
        entries = doc.get(part)
        if entries is not None and not (isinstance(entries, list) and all(isinstance(x, Mapping) for x in entries)):
            return f'it is damaged: “{part}” is not a list of entries.'
    try:
        _tries().get(folder, bool)(doc)
    except Exception:
        return f'it is damaged: parts of it are not what {what} should have.'
    return ''
