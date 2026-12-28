"""Reading rule files of the reference data."""

import os
from typing import Any

import yaml

LOADER = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)


def load_yaml(path: str) -> Any:
    """One YAML document, with PyYAML's fast safe loader."""
    with open(path, encoding='utf-8') as f:
        return yaml.load(f, LOADER)


def file_in(root: str, rel: str) -> str:
    """Text of a .yml rule file inside this folder; FileNotFoundError for anything else."""
    root = os.path.realpath(root)
    p = os.path.realpath(os.path.join(root, rel))
    if not p.startswith(root + os.sep) or not p.endswith('.yml') or not os.path.isfile(p):
        raise FileNotFoundError(rel)
    with open(p, encoding='utf-8') as f:
        return f.read()
