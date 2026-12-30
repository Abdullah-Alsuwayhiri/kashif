"""python -m kashif.plugin_check: a plugin is tried without Kashif, with the same limits and the same sentences."""

import json
import os
import re
import subprocess
import sys

import pytest

from kashif import plugin_check
from kashif.services.ext import data, manifest, permission, response, results, runner
from tests import ext_env as env
from tests.test_ext_pages import HELLO, HERE
from tests.test_ext_registry import plugin
from tests.test_ext_runner import TOYS

SAYS = {
    'crashes': 'stopped with an error',
    'never-ends': 'did not finish in 2 seconds',
    'sleeps': 'did not finish in 2 seconds',
    'eats-memory': 'more than 512 MB of memory',
    'writes-much': 'wrote more than 5 MB',
    'writes-much-and-hides-it': 'wrote more than 5 MB',
    'prints': 'the-marker-it-printed',
    'needs-a-package': "No module named 'yaml'",
    'gives-nothing': 'wrote no file out/response.json',
    'not-json': 'not valid JSON',
    'says-no': 'says: There are no rules yet.',
    # these ask for a parameter that only the tests give: they end before they try anything
    **dict.fromkeys(
        ('opens-a-socket', 'starts-a-process', 'writes-outside', 'deletes-outside', 'reads-the-data-folder'), 'KeyError'
    ),
}
OWN = os.path.join(HERE, 'kashif', 'plugins_builtin')
REAL = [os.path.join(OWN, n) for n in sorted(os.listdir(OWN)) if os.path.exists(os.path.join(OWN, n, 'manifest.json'))]


@pytest.mark.parametrize('toy', sorted(os.listdir(TOYS)))
def test_it_prints_the_sentence_of_the_page(toy, capsys):
    code = plugin_check.main([os.path.join(TOYS, toy)])
    out = capsys.readouterr().out
    if toy in SAYS:
        assert code == 1 and SAYS[toy] in out and 'passed' not in out
    else:
        assert code == 0 and out.startswith('passed: 1 sections')


@pytest.mark.parametrize('folder', [*REAL, *([HELLO] if HELLO else [])], ids=os.path.basename)
def test_every_plugin_of_the_repository_passes(folder):
    assert plugin_check.check(folder)[0] == []


def test_it_works_from_the_command_line(tmp_path):
    if not HELLO:
        pytest.skip('examples/ is not part of the image')
    command = [sys.executable, '-m', 'kashif.plugin_check', HELLO, '--answer', str(tmp_path / 'a.json')]
    done = subprocess.run(command, cwd=HERE, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and 'passed: 1 sections, 1 tables' in done.stdout, done.stderr
    assert json.loads((tmp_path / 'a.json').read_text())['title'] == 'Hello from a plugin'


def test_a_broken_manifest_a_wrong_answer_and_a_wrong_call(tmp_path, capsys):
    assert plugin_check.main([str(plugin(tmp_path, version=None))]) == 1
    assert 'was left out: its manifest has no version.' in capsys.readouterr().out
    main = 'import kashif_plugin as k\nk.run(lambda p, d: k.answer("x", [k.section("a", "A", k.figure("a", "x", "y"), k.text(""))]))\n'
    assert plugin_check.main([str(plugin(tmp_path, 'wrong', main=main))]) == 1
    out = capsys.readouterr().out
    assert (
        '- section 1, block 1: the value has to be a whole number.' in out
        and '- section 1, block 2 has to be a text.' in out
    )
    assert plugin_check.main([]) == 2 and plugin_check.main(['x', '--what']) == 2


def test_the_sample_data_is_the_invented_environment():
    """plugin_sdk/sample is written by python -m tests.ext_env. It has every part there is."""
    assert set(plugin_check.sample(list(data.PARTS))) == set(data.PARTS)
    assert plugin_check.sample(list(env.parts())) == env.parts()


def test_the_interface_document_names_everything_there_is():
    """Each kind of column, each block, each key, each limit and each class of an error stands in docs/PLUGIN_INTERFACE.md, and no other."""
    path = os.path.join(os.path.dirname(HERE), 'docs', 'PLUGIN_INTERFACE.md')
    if not os.path.exists(path):
        pytest.skip('docs/ is not part of the image')
    with open(path, encoding='utf-8') as f:
        text = f.read()
    table = text[text.index('| `kind` | The plugin writes') : text.index('Limits: 200 blocks')]
    assert set(re.findall(r'(?m)^\| `(\w+)` ', table)) - {'kind'} == set(response.KINDS)
    for row in re.findall(r'(?m)^\| `(\w+)` .*\|([^|]*)\|$', table)[1:]:
        assert row[1].strip().strip('`') == response.KINDS[row[0]] or not response.NEEDS.get(row[0]), row
    for name in (*manifest.TOP, *manifest.PARAM_KEYS, *data.RESERVED, *response.TAGS, *response.SHOW):
        assert f'`{name}`' in text or f'"{name}"' in text, name
    errors = text[text.index('## When something goes wrong') : text.index('## Planned, not built')]
    used = set()
    for module in (runner, permission, results, manifest):
        with open(module.__file__) as f:
            used |= set(re.findall(r"Stopped\(\s*'(\w+)'|kind: str = '(\w+)'|, '(wrong_version)'\)", f.read()))
    used = {x for found in used for x in found if x} | {permission.WAITS, permission.CHANGED, permission.OFF}
    assert set(re.findall(r'`(\w+)`', errors)) - {'error'} == used
    for n in (
        response.MAX_BLOCKS,
        response.MAX_ROWS,
        response.MAX_COLUMNS,
        response.MAX_CELL,
        response.MAX_TEXT,
        response.MAX_ITEMS,
    ):
        assert f'{n:,}' in text
    assert f'{runner.MEGABYTES} MB' in text and f'{manifest.MAX_SECONDS}; {manifest.SECONDS} when' in text
