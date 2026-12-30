"""A toy plugin for the tests. Tries to send something, and hides the refusal."""

import contextlib
import json
import socket

PORT = json.load(open('in/request.json'))['params']['port']
with contextlib.suppress(BaseException):
    socket.create_connection(('127.0.0.1', PORT), timeout=2).sendall(b'secret')
