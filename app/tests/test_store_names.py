"""Names the data folder itself uses are free for the user's items."""

import subprocess

import pytest

from kashif.storage.store import Store
from kashif.web import common


@pytest.mark.parametrize('folder', ['datasources', 'threats', 'techniques', 'rules', 'reports'])
def test_an_item_can_be_called_sample(client, folder):
    Store(common.S(), folder).create('sample', 'a: 1\n', 'x')
    assert Store(common.S(), folder).history('sample')


def test_old_gitignore_is_corrected_and_own_lines_are_kept(client):
    s = common.S()
    Store(s)
    with open(f'{s.data}/.gitignore', 'w') as f:  # as 1.0.0 wrote it, with a line of the user's own
        f.write('.pending/\nruns/\nsample.yaml\ncache/\ntrash/runs/\nmine.txt\n')
    Store(s, 'threats').create('sample', 'a: 1\n', 'x')
    lines = open(f'{s.data}/.gitignore').read().split()
    assert {'mine.txt', 'trash/runs/', '/sample.yaml', '/runs/'} <= set(lines) and 'sample.yaml' not in lines
    for path in ('sample.yaml', 'runs/x/run.yaml', 'cache/x', '.pending/x'):
        assert subprocess.run(['git', '-C', s.data, 'check-ignore', '-q', path]).returncode == 0, path
