"""What the frame around every page needs to know about it: its place in the navigation, and its help.

Every page has its lines behind "? Explain this page" in services/explain.py; tests/test_frame.py fails for a new template without."""

from ..services import explain as notes

# the guide behind "? Explain this page" (services/guide.py); True = its picture shows another page than this one
HELP = {
    'ds_new.html': ('logs', False),
    'ds_list.html': ('logs', True),
    'rules.html': ('rules', False),
    'review.html': ('questions', False),
    'review_quick.html': ('yesno', False),
    'wz_detection.html': ('detection', False),
}

MENU = ('/', '/datasources', '/rules', '/threats', '/assessments', '/reports', '/more')

# the first part of an address -> its place in the navigation
PLACES = {
    '': '/',
    'coverage': '/',
    'datasources': '/datasources',
    'rules': '/rules',
    'sigma': '/rules',
    'threats': '/threats',
    'assess': '/assessments',
    'assessments': '/assessments',
    'reports': '/reports',
    'other-reports': '/reports',
}


def frame(template: str, path: str, ctx: dict) -> dict:
    """place = where the page stands in the navigation, page_notes = [(word or '', its line)] behind "? Explain this page",
    explain = (the guide with pictures, shows another page) or None."""
    kind = ctx.get('action') or ctx.get('how') or ''
    key = f'{template}:{kind}'
    return {
        'place': '/threats' if ctx.get('only') else PLACES.get(path.strip('/').split('/')[0], '/more'),
        'explain': None if key in notes.PAGES else HELP.get(template),
        'page_notes': [notes.parts(x) for x in notes.PAGES.get(key) or notes.PAGES.get(template, ())],
        'notes_title': 'Explain this page',
    }
