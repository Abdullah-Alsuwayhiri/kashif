"""Requests from other web sites: Kashif has no login, so the browser of the person using it is the door.

Two checks on headers the browser sets itself:
- Host: a page on another site can point its own domain name at 127.0.0.1 ("DNS rebinding") and then read
  everything. Such a request carries that domain in Host. Kashif answers only when Host is an IP address, a
  name without a dot (localhost, a container name) or a name listed in KASHIF_ALLOWED_HOSTS.
- Origin: a form on another site can post to Kashif. A request that changes something must come from
  Kashif's own pages (Origin equal to Host, or no Origin at all, as for command-line tools). A browser that leaves Origin
  out still says in Sec-Fetch-Site that the request comes from another site; that is refused too.

HEADERS go out with every answer: no other site may show Kashif in a frame (a click there would be a click here), files are
only what their type says, and an address inside Kashif is not told to other sites.
"""

import ipaddress
import os
from urllib.parse import urlsplit

SAFE_METHODS = ('GET', 'HEAD', 'OPTIONS')
HEADERS = {
    'Content-Security-Policy': "frame-ancestors 'self'",
    'X-Frame-Options': 'SAMEORIGIN',  # the report editor shows its preview in a frame
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
}


def _hostname(host: str) -> str:
    host = host.strip().lower()
    if host.startswith('['):  # [::1]:8000
        return host[1 : host.find(']')] if ']' in host else host
    return host.rsplit(':', 1)[0] if host.count(':') == 1 else host


def allowed_names() -> set[str]:
    return {h.strip().lower() for h in os.environ.get('KASHIF_ALLOWED_HOSTS', '').split(',') if h.strip()}


def host_ok(host: str | None) -> bool:
    name = _hostname(host or '')
    if not name:
        return False
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return '.' not in name or name in allowed_names()


def origin_ok(method: str, origin: str | None, host: str | None) -> bool:
    if method in SAFE_METHODS or not origin:
        return True
    if origin == 'null':
        return False
    return urlsplit(origin).netloc.lower() == (host or '').strip().lower()


def refusal(method: str, headers: dict) -> tuple[int, str] | None:
    """(status, plain message) when the request must be refused, else None."""
    host = headers.get('host')
    if not host_ok(host):
        return 400, (
            f"Kashif does not answer to the name '{_hostname(host or '')}'. Open it by its IP address or as "
            'localhost, or list this name in KASHIF_ALLOWED_HOSTS (comma-separated) and restart.'
        )
    from_outside = method not in SAFE_METHODS and headers.get('sec-fetch-site') == 'cross-site'
    if from_outside or not origin_ok(method, headers.get('origin'), host):
        return (
            403,
            'This request came from another web site, so nothing was changed. Use the buttons on the Kashif pages.',
        )
    return None
