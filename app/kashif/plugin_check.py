"""Try a plugin without Kashif running:

    python -m kashif.plugin_check <folder of the plugin> [--answer FILE]

It checks the manifest, runs the plugin on invented sample data with the same limits, and checks the answer. It prints "passed", or the
sentences the page would show. --answer also writes the checked answer, with the values Kashif filled in."""

import json
import os
import sys
from collections.abc import Sequence

from .config import load_settings
from .services.ext import data, manifest, registry, response, runner

SAMPLE = os.path.join(runner.SDK, 'sample')


def sample(parts: Sequence[str]) -> dict[str, dict]:
    """The invented data that comes with Kashif: exactly these parts."""
    out = {}
    for name in parts:
        with open(os.path.join(SAMPLE, f'{name}.json'), encoding='utf-8') as f:
            out[name] = json.load(f)
    if 'rules' in out and data.SEARCH_TEXT in out:  # as services/ext/data.py: then each rule carries its text
        texts = {(r['tool'], r['name']): r['search_text'] for s in out[data.SEARCH_TEXT]['sets'] for r in s['rules']}
        for r in out['rules']['sets'][0]['rules']:
            r['search_text'] = texts.get((r['tool'], r['name']), '')
    return out


def check(folder: str) -> tuple[list[str], dict | None]:
    """(the sentences the page would show, the checked answer). No sentence: it passed."""
    folder = os.path.abspath(folder)
    try:
        plugin = registry.one(folder)
    except manifest.Fault as e:
        return [f'The plugin in folder “{os.path.basename(folder)}” was left out: {e}'], None
    except OSError as e:
        return [f'The folder cannot be read: {e.strerror}.'], None
    m = plugin.manifest
    parts, params = sample(m.reads), manifest.defaults(m)
    pair = sample(['scores'])['scores']['pairs'][0]
    environment = {'log_sources': pair['log_sources'], 'rules': pair['rules']} if m.environment else None
    if environment:
        params[m.environment] = environment
    try:
        got = runner.run(plugin, params, parts)
        return [], response.check(got.doc, load_settings().core, parts, environment)
    except runner.Stopped as e:
        return [str(e), *([f'The end of what it printed:\n{e.printed}'] if e.printed else [])], None
    except response.Unusable as e:
        return [f'The plugin “{m.name}” gave an answer Kashif cannot use:', *(f'- {x}.' for x in e.problems)], None


def main(args: Sequence[str]) -> int:
    """0 = passed, 1 = something is wrong, 2 = called in a wrong way."""
    folders = [a for i, a in enumerate(args) if not a.startswith('--') and (i == 0 or args[i - 1] != '--answer')]
    if len(folders) != 1 or {a for a in args if a.startswith('--')} - {'--answer'} or args[-1] == '--answer':
        print(__doc__)
        return 2
    said, answer = check(folders[0])
    for line in said:
        print(line)
    if said:
        return 1
    assert answer
    tables = [b for s in answer['sections'] for b in s['blocks'] if b['type'] == 'table']
    print(
        f'passed: {len(answer["sections"])} sections, {len(tables)} tables, {sum(len(t["rows"]) for t in tables)} rows.'
    )
    print(
        f'It was given the data version {data.VERSION}, invented: {", ".join(sorted(registry.one(folders[0]).manifest.reads)) or "nothing"}.'
    )
    if '--answer' in args:
        with open(args[args.index('--answer') + 1], 'w', encoding='utf-8') as f:
            json.dump(answer, f, ensure_ascii=False, indent=1)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
