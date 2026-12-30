"""A toy plugin for the tests. Tries to change a file that is not its own."""

import json

with open(json.load(open('in/request.json'))['params']['path'], 'a') as f:
    f.write('changed')
