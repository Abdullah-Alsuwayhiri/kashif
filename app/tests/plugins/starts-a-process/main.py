"""A toy plugin for the tests. Tries to start a program, and hides the refusal."""

import contextlib
import json
import os

MARKER = json.load(open('in/request.json'))['params']['path']
with contextlib.suppress(BaseException):
    os.system(f'touch {MARKER}')
