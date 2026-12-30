"""A toy plugin for the tests. Says why it cannot help."""

import kashif_plugin as k


def report(params, data):
    raise k.No('There are no rules yet.')


k.run(report)
