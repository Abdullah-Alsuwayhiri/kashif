"""A toy plugin for the tests. Works for a second."""

import time

import kashif_plugin as k

time.sleep(1.5)
k.run(lambda params, data: k.answer('Done', [k.section('a', 'Done', k.text('Done.'))]))
