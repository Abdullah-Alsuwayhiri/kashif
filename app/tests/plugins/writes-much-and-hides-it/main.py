"""A toy plugin for the tests. Writes 50 MB as its answer, and goes on when that is refused."""

import contextlib

with contextlib.suppress(OSError), open('out/response.json', 'w') as f:
    for _ in range(50):
        f.write('x' * 1024 * 1024)
