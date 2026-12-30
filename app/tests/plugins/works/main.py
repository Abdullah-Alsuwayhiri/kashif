"""A toy plugin for the tests. Gives its parameters and the names of its data parts back."""

import kashif_plugin as k


def report(params, data):
    return k.answer('It works', [k.section('a', 'What it got', k.text(', '.join(data)), k.text(str(params)))])


k.run(report)
