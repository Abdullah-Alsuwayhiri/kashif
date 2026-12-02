"""Small app preferences kept in the data folder (prefs.yaml), so they survive an edition switch or an upgrade."""

import os

from ruamel.yaml import YAML

from ..config import Settings

DEFAULTS = {'report_author_credit': False}  # reports carry the organisation's name, not the tool's, unless enabled


def _path(settings: Settings) -> str:
    return os.path.join(settings.data, 'prefs.yaml')


def load(settings: Settings) -> dict:
    """Preferences from prefs.yaml, with defaults for missing keys."""
    out = dict(DEFAULTS)
    try:
        with open(_path(settings)) as f:
            out.update({k: v for k, v in (YAML(typ='safe').load(f) or {}).items() if k in DEFAULTS})
    except FileNotFoundError:
        pass
    return out


def save(settings: Settings, **changes: object) -> dict:
    """Store the given known preferences and return all of them."""
    cur = load(settings)
    cur.update({k: v for k, v in changes.items() if k in DEFAULTS})
    tmp = _path(settings) + '.tmp'
    y = YAML()
    y.default_flow_style = False
    with open(tmp, 'w') as f:
        y.dump(cur, f)
    os.replace(tmp, _path(settings))
    return cur
