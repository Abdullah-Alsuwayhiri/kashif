"""The PDF service of the Full edition: the only address that Kashif itself ever calls. It is a container beside this one.

A wrong KASHIF_PDF_URL must not send a report away, so the address has to be on this machine or in its private network, a proxy from the
environment is not used, and an answer that points somewhere else is not followed.
"""

import ipaddress
import logging
import socket
import urllib.error
import urllib.request
from urllib.parse import urlsplit

log = logging.getLogger('kashif')
TIMEOUT = 120


class _StayHere(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: object, **kw: object) -> None:
        return None  # the redirect becomes an HTTPError


def is_local(url: str) -> bool:
    """The address is http(s), and every machine behind its name is this one or in a private network."""
    parts = urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        return False
    found = socket.getaddrinfo(parts.hostname, parts.port or 80, type=socket.SOCK_STREAM)
    ips = [ipaddress.ip_address(str(x[4][0]).split('%')[0]) for x in found]
    return bool(ips) and all((ip.is_private or ip.is_loopback) and not ip.is_unspecified for ip in ips)


def make(address: str, html: str) -> bytes | None:
    """The report as a PDF, or None when the service is not there (then the page to print is opened instead)."""
    try:
        if not is_local(address):
            log.error('KASHIF_PDF_URL is not an address on this machine or in its private network. Nothing was sent.')
            return None
        req = urllib.request.Request(
            address + '/pdf', data=html.encode(), headers={'Content-Type': 'text/html; charset=utf-8'}, method='POST'
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _StayHere)
        with opener.open(req, timeout=TIMEOUT) as r:
            return r.read()
    except (OSError, ValueError):
        return None
