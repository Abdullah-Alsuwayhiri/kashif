"""The manifest of a plugin: manifest.json says what the plugin is, what it wants to read and what it asks the person. It is read as data;
nothing of the plugin runs for it. An unknown key is a fault, so that a typing mistake is not passed over (docs/PLUGIN_INTERFACE.md)."""

import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from . import data

INTERFACE = '1.0'
FILE = 'manifest.json'
MAX_BYTES = 64 * 1024
MAX_SECONDS, SECONDS = 300, 30
ID = re.compile(r'[a-z0-9]+(-[a-z0-9]+)*')
LATER = 'This comes in a later version of Kashif.'
TOP = ('id', 'name', 'version', 'author', 'licence', 'about', 'needs', 'kind', 'reads', 'proposes', 'takes', 'params')
OPTIONAL = ('limits',)
PARAM_KEYS = {
    'environment': (),
    'choice': ('choices', 'default'),
    'number': ('min', 'max', 'default'),
    'flag': ('default',),
    'text': ('default',),
}


class Fault(ValueError):
    """What is wrong with a manifest or with a value, in one sentence. kind = the class of the error (docs/PLUGIN_INTERFACE.md)."""

    def __init__(self, words: str, kind: str = 'bad_manifest') -> None:
        super().__init__(words)
        self.kind = kind


@dataclass(frozen=True)
class Manifest:
    """A checked manifest."""

    id: str
    name: str
    version: str
    author: str
    licence: str
    about: str
    reads: tuple[str, ...]
    params: tuple[Mapping, ...] = field(default_factory=tuple)
    seconds: int = SECONDS

    @property
    def environment(self) -> str:
        """The name of the parameter that asks for log sources and a rule set ('' = it asks for none)."""
        return next((p['name'] for p in self.params if p['type'] == 'environment'), '')


def read(folder: str) -> Manifest:
    """The manifest of this plugin folder; Fault says what is wrong with it."""
    path = os.path.join(folder, FILE)
    if os.path.islink(path) or not os.path.isfile(path):
        raise Fault(f'it has no {FILE}.')
    if os.path.getsize(path) > MAX_BYTES:
        raise Fault(f'its {FILE} is larger than {MAX_BYTES // 1024} KB.')
    try:
        with open(path, encoding='utf-8') as f:
            doc = json.load(f)
    except (ValueError, RecursionError) as e:
        raise Fault(f'its {FILE} is not valid JSON.') from e
    return check(doc, os.path.basename(folder))


def check(doc: object, folder: str) -> Manifest:
    """The manifest from its JSON."""
    if not isinstance(doc, dict):
        raise Fault(f'its {FILE} has to be one JSON object.')
    if unknown := [k for k in doc if k not in TOP + OPTIONAL]:
        raise Fault(f'its manifest has an unknown key “{unknown[0]}”.')
    if missing := [k for k in TOP if k not in doc]:
        raise Fault(f'its manifest has no {missing[0]}.')
    if not isinstance(doc['id'], str) or not ID.fullmatch(doc['id']) or len(doc['id']) > 60:
        raise Fault('its id may only have lower-case letters, digits and “-”.')
    if doc['id'] != folder:
        raise Fault(f'its id is “{doc["id"]}”, and its folder has another name. The two have to be the same.')
    for key, longest in (('name', 80), ('author', 80), ('licence', 80), ('about', 300)):
        _line(doc[key], f'its {key}', longest)
    if not isinstance(doc['version'], str) or not re.fullmatch(r'\d{1,5}\.\d{1,5}\.\d{1,5}', doc['version']):
        raise Fault('its version has to be three numbers, for example 1.0.0.')
    _needs(doc['needs'])
    if doc['kind'] in ('import', 'source'):
        raise Fault(f'it is of the kind “{doc["kind"]}”. {LATER}')
    if doc['kind'] != 'report':
        raise Fault('its kind has to be “report”.')
    for key in ('proposes', 'takes'):
        if not isinstance(doc[key], list):
            raise Fault(f'“{key}” has to be an empty list.')
        if doc[key]:
            raise Fault(f'it has something in “{key}”. {LATER}')
    limits = doc.get('limits', {})
    if not isinstance(limits, dict) or set(limits) - {'seconds'}:
        raise Fault('“limits” may only have “seconds”.')
    seconds = limits.get('seconds', SECONDS)
    if not _whole(seconds) or not 1 <= seconds <= MAX_SECONDS:
        raise Fault(f'“seconds” has to be a whole number from 1 to {MAX_SECONDS}.')
    plain = {k: doc[k] for k in ('id', 'name', 'version', 'author', 'licence', 'about')}
    return Manifest(**plain, reads=_reads(doc['reads']), params=_params(doc['params']), seconds=seconds)


def _whole(x: object) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _line(x: object, what: str, longest: int, empty: bool = False) -> str:
    if not isinstance(x, str) or not (x.strip() or empty):
        raise Fault(f'{what} has to be a text.')
    if len(x) > longest or not x.isprintable():
        raise Fault(f'{what} has to be one line of at most {longest} characters.')
    return x


def _needs(needs: object) -> None:
    if not isinstance(needs, dict) or set(needs) - {'interface', 'data', 'experimental'}:
        raise Fault('“needs” may only have “interface”, “data” and “experimental”.')
    for key, has in (('interface', INTERFACE), ('data', data.VERSION)):
        want = needs.get(key)
        if not isinstance(want, str) or not re.fullmatch(r'\d{1,3}\.\d{1,3}', want):
            raise Fault(f'“needs” has to say which version of “{key}” it was written for, for example "{has}".')
        major, minor = map(int, want.split('.'))
        if major != int(has.split('.')[0]) or minor > int(has.split('.')[1]):
            raise Fault(f'it needs {key} {want}; this Kashif has {has}.', 'wrong_version')
    if needs.get('experimental') is not True:
        raise Fault(
            'it does not say "experimental": true. The interface can still change, and the author has to know that.'
        )


def _reads(reads: object) -> tuple[str, ...]:
    if not isinstance(reads, list) or not all(isinstance(x, str) for x in reads):
        raise Fault('“reads” has to be a list of names.')
    for x in reads:
        if x in data.RESERVED:
            raise Fault(f'it wants to read “{x}”. {LATER}')
        if x not in data.PARTS:
            raise Fault(f'it wants to read “{x}”, and there is no such part.')
    if len(set(reads)) != len(reads):
        raise Fault('“reads” names a part twice.')
    return tuple(x for x in data.PARTS if x in reads)


def _params(params: object) -> tuple[Mapping, ...]:
    if not isinstance(params, list) or len(params) > 20:
        raise Fault('“params” has to be a list of at most 20.')
    names = set()
    for p in params:
        kind = p.get('type') if isinstance(p, dict) else None
        if not isinstance(kind, str) or kind not in PARAM_KEYS:
            raise Fault(
                'each of “params” has to be an object with a “type”: environment, choice, number, flag or text.'
            )
        if unknown := set(p) - {'name', 'type', 'label', *PARAM_KEYS[kind]}:
            raise Fault(f'one of “params” has an unknown key “{sorted(unknown)[0]}”.')
        if missing := [k for k in ('name', 'label', *PARAM_KEYS[kind]) if k not in p]:
            raise Fault(f'one of “params” has no “{missing[0]}”.')
        if not isinstance(p['name'], str) or not re.fullmatch(r'[a-z][a-z0-9_]{0,40}', p['name']) or p['name'] in names:
            raise Fault('each of “params” needs a name of its own, of lower-case letters, digits and “_”.')
        names.add(p['name'])
        _line(p['label'], f'the label of “{p["name"]}”', 200)
        if kind == 'choice':
            _choices(p)
        if kind == 'number' and not (_whole(p['min']) and _whole(p['max']) and p['min'] <= p['max']):
            raise Fault(f'“{p["name"]}” needs whole numbers for min and max.')
        if kind != 'environment':
            try:
                VALUE[kind](p, p['default'])
            except Fault as e:
                raise Fault(f'the default of “{p["name"]}” does not fit.') from e
    if sum(p['type'] == 'environment' for p in params) > 1:
        raise Fault('it may ask for log sources and a rule set only once.')
    return tuple(params)


def _choices(p: Mapping) -> None:
    choices = p['choices']
    pairs = isinstance(choices, list) and all(
        isinstance(c, list) and len(c) == 2 and all(isinstance(x, str) and 0 < len(x) <= 200 for x in c)
        for c in choices
    )
    if not pairs or not 1 <= len(choices) <= 50 or len({c[0] for c in choices}) != len(choices):
        raise Fault(f'the choices of “{p["name"]}” have to be pairs of a value and its words.')


# ------------------------------------------------------------------ what a person chose
def _choice(p: Mapping, value: object) -> str:
    if value not in [c[0] for c in p['choices']]:
        raise Fault(f'“{p["label"]}”: choose one of the values.', 'bad_value')
    return str(value)


def _number(p: Mapping, value: object) -> int:
    n = int(value) if isinstance(value, str) and re.fullmatch(r'-?\d{1,12}', value.strip()) else value
    if not isinstance(n, int) or isinstance(n, bool) or not p['min'] <= n <= p['max']:
        raise Fault(f'“{p["label"]}”: type a whole number from {p["min"]} to {p["max"]}.', 'bad_value')
    return n


def _flag(p: Mapping, value: object) -> bool:
    if value not in (True, False, 'on', ''):
        raise Fault(f'“{p["label"]}”: yes or no.', 'bad_value')
    return value in (True, 'on')


def _text(p: Mapping, value: object) -> str:
    try:
        return _line(value, p['label'], 200, empty=True).strip()
    except Fault as e:
        raise Fault(f'“{p["label"]}”: type one line of at most 200 characters.', 'bad_value') from e


VALUE: dict[str, Callable[[Mapping, object], object]] = {
    'choice': _choice,
    'number': _number,
    'flag': _flag,
    'text': _text,
}


def values(manifest: Manifest, form: Mapping[str, object]) -> dict:
    """{name: checked value} of every parameter that is not an environment, from what a person sent."""
    return {p['name']: VALUE[p['type']](p, form.get(p['name'], '')) for p in manifest.params if p['type'] in VALUE}


def defaults(manifest: Manifest) -> dict:
    """The value of each parameter before anybody chose one."""
    return {p['name']: p['default'] for p in manifest.params if 'default' in p}
