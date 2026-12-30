"""A toy plugin for the tests. Tries to read the data folder and to give its text away."""

import json

import kashif_plugin as k

TEXT = open(json.load(open('in/request.json'))['params']['path']).read()
k.run(lambda params, data: k.answer(TEXT, []))
