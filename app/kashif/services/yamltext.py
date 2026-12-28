"""Reading YAML text that somebody uploaded.

YAML can name a part once (&name) and use it again (*name). A few lines that use each other this way stand for billions of values, and
every program that walks through them never ends. Aliases as such are fine, DeTT&CT's own Editor and other tools write them. So the file
is measured first, each part once, and refused only when it would become larger than any real file."""

import re
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.constructor import DuplicateKeyError
from ruamel.yaml.error import YAMLError
from ruamel.yaml.nodes import MappingNode, Node, ScalarNode

MAX_VALUES = 1_000_000  # with every alias written out; the largest technique file seen has about 60,000
MAX_DEPTH = 500  # lists inside lists; DeTT&CT's files have about 10
BRACKET = re.compile(r'[\[{\]}]')
BLOCK_DEEP = re.compile(rf'^[ \t]*(?:[-?] +){{{MAX_DEPTH}}}|^ {{4000}}', re.M)
ALIAS = re.compile(r'(?:^|[\s\[{,:-])\*[^\s,\]}]', re.M)


DEEP = f'The file has lists inside lists, more than {MAX_DEPTH} levels deep, the limit. It cannot be a data file for Kashif.'


class RefusedError(YAMLError):
    """A file that is not read; the message is complete and in plain words."""

    def __str__(self) -> str:
        return str(self.args[0])


def _children(n: Node) -> list[Node]:
    if isinstance(n, ScalarNode):
        return []
    return [x for pair in n.value for x in pair] if isinstance(n, MappingNode) else list(n.value)


def measure(root: Node | None) -> int:
    """How many values the document has when every alias is written out. Each part is looked at once."""
    done: dict[int, int] = {}
    inside: set[int] = set()
    todo = [root] if root is not None else []
    while todo:
        n = todo[-1]
        if id(n) in done:
            todo.pop()
            continue
        below = _children(n)
        if id(n) in inside:
            done[id(n)] = 1 + sum(done[id(x)] for x in below) + (len(n.value) // 64 if not below else 0)
            inside.discard(id(n))
            todo.pop()
            continue
        inside.add(id(n))
        for x in below:
            if id(x) in inside:
                raise RefusedError(
                    'The file has a part that contains itself (a YAML alias inside its own anchor), so it has no end.'
                )
            if id(x) not in done:
                todo.append(x)
    return done[id(root)] if root is not None else 0


def _nested(text: str) -> bool:
    """True when lists or maps are nested hundreds deep. The YAML library calls itself for every level: 200 KB of "[" ended the whole
    program, so this is looked at before the library sees the text."""
    if text.count('[') + text.count('{') > MAX_DEPTH:
        depth = 0
        for m in BRACKET.finditer(text):
            depth = depth + 1 if m.group() in '[{' else max(depth - 1, 0)
            if depth > MAX_DEPTH:
                return True
    return bool(BLOCK_DEEP.search(text))


def check(text: str) -> None:
    """RefusedError when the text would become too large, or is nested too deeply to be read."""
    if _nested(text):
        raise RefusedError(DEEP)
    if not ALIAS.search(text):
        return
    n = measure(YAML(typ='safe').compose(text))
    if n > MAX_VALUES:
        raise RefusedError(
            f'The file is small, but its YAML aliases (*name) stand for more than {MAX_VALUES:,} values, the limit. Save it without '
            'aliases, or leave out the parts that repeat each other.'
        )


def load(text: str, reader: YAML | None = None) -> Any:
    """Parsed YAML, by the safe loader or by `reader`. YAMLError when it cannot be read."""
    try:
        check(text)
        return (reader or YAML(typ='safe')).load(text)
    except RecursionError:
        raise RefusedError(DEEP) from None


def said(e: YAMLError) -> str:
    """One plain sentence for a file that could not be read."""
    if isinstance(e, RefusedError):
        return str(e)
    mark = getattr(e, 'problem_mark', None)
    if isinstance(e, DuplicateKeyError):  # its own words quote the file, which can hold the search of a rule
        return f'The file is not valid YAML (line {mark.line + 1 if mark else "?"}: a field is there twice).'
    if mark is not None:
        return f'The file is not valid YAML (line {mark.line + 1}: {e.problem}).'
    return f'The file is not valid YAML ({(str(e).splitlines() or ["unreadable"])[0]}).'
