"""Small app preferences kept in the data folder (prefs.yaml), so they survive an edition switch or an upgrade."""

import os

from ..config import Settings
from .repo import locked
from .side_files import read_side, write_side

DEFAULTS = {
    'report_author_credit': False,  # reports carry the organisation's name, not the tool's, unless enabled
    'rule_sources': ['sigma'],  # rule sources shown on the rule ideas page
}


def _path(settings: Settings) -> str:
    return os.path.join(settings.data, 'prefs.yaml')


def load(settings: Settings) -> dict:
    """Preferences from prefs.yaml, with defaults for missing keys."""
    saved = read_side(_path(settings), dict)
    return DEFAULTS | {k: v for k, v in saved.items() if k in DEFAULTS and isinstance(v, type(DEFAULTS[k]))}


@locked
def save(settings: Settings, **changes: object) -> dict:
    """Store the given known preferences and return all of them."""
    cur = load(settings)
    cur.update({k: v for k, v in changes.items() if k in DEFAULTS})
    write_side(_path(settings), cur)
    return cur
