"""The small files Kashif keeps for itself in the data folder: moves.yaml, renames.yaml, prefs.yaml, sample.yaml, trash/index.yaml.

A damaged one must not stop a page, so it reads as empty (and the app log says so). It is never written over: the damaged file is kept
beside the new one."""

import datetime as dt
import io
import logging
import os
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from ..services import yamltext

log = logging.getLogger('kashif')


def _load(path: str, kind: type) -> tuple[Any, bool]:
    """(its content, True when it cannot be used)"""
    try:
        with open(path, encoding='utf-8') as f:
            doc = yamltext.load(f.read())
    except FileNotFoundError:
        return kind(), False
    except (OSError, ValueError, YAMLError):
        return kind(), True
    return (doc, False) if isinstance(doc, kind) else (kind(), doc is not None)


def read_side(path: str, kind: type) -> Any:
    """The content (kind = list or dict); empty when the file is not there or damaged."""
    doc, damaged = _load(path, kind)
    if damaged:
        log.warning('%s is damaged and was read as empty.', os.path.basename(path))
    return doc


def write_side(path: str, doc: object) -> None:
    """Write the file in one step. A damaged one is kept under another name first."""
    if _load(path, type(doc))[1]:
        os.replace(path, f'{path}.damaged-{dt.datetime.now(dt.UTC):%Y%m%d-%H%M%S}')
    y, buf = YAML(), io.StringIO()
    y.default_flow_style = False
    y.dump(doc, buf)
    tmp = f'{path}.{os.getpid()}.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(buf.getvalue())
    os.replace(tmp, path)
