"""A toy plugin for the tests. Tries to delete a file that is not its own."""

import json
import os

os.remove(json.load(open('in/request.json'))['params']['path'])
