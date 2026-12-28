"""What a browser sends: one reader for the forms of all pages, and a limit that works while the data comes in.

A handler takes `form: PageForm` (or `file: UploadFile`) and is a plain function. FastAPI then runs it in a worker thread, so a slow
check of one user never stops the pages of the others."""

from collections.abc import Awaitable, Callable, Coroutine, MutableMapping
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, Response
from fastapi.routing import APIRoute
from starlette.datastructures import FormData, UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException

MB = 1024 * 1024
MAX_UPLOAD = 5 * MB  # one data file
MAX_TECH = 20 * MB  # a technique file: with its history it is the largest of DeTT&CT's files
MAX_REPORT = 40 * MB  # one threat report: vendor PDFs are full of pictures
MAX_REPORTS = 120 * MB  # all reports of one upload together
MAX_FIELDS = 100_000  # of one page: 10 machine groups x 200 techniques need about 5,000, x all log sources about 13,000
MAX_PAGE = 30 * MB  # the fields of one page together, and one pasted text
ROOM = MB  # what a browser adds around a file

LIMITS = {  # address -> what it takes at most; every other one takes MAX_PAGE
    '/datasources/upload': MAX_UPLOAD + ROOM,
    '/threats/import': MAX_UPLOAD + ROOM,
    '/techniques/import': MAX_TECH + ROOM,
    '/rules/upload': MAX_UPLOAD + ROOM,
    '/assess/new/report': MAX_REPORTS + ROOM,
}


def limit_of(path: str) -> int:
    """How many bytes a request to this address may send."""
    if path.startswith('/datasources/') and path.endswith('/import'):
        return MAX_UPLOAD + ROOM
    if path.startswith('/techniques/') and path.endswith('/return'):
        return MAX_TECH + ROOM
    return LIMITS.get(path, MAX_PAGE)


def size(n: int) -> str:
    """5 MB, 1.5 MB, 300 KB"""
    return f'{n / MB:.1f}'.rstrip('0').rstrip('.') + ' MB' if n >= MB else f'{max(n // 1024, 1)} KB'


def too_large(limit: int) -> HTTPException:
    """The refusal of a request that sends more than its limit."""
    return HTTPException(
        413,
        f'What you sent is larger than {size(limit)}, the limit here. Kashif stopped reading it; nothing was saved.',
    )


class BodyLimit:
    """ASGI middleware: counts what comes in and stops at the limit, before anything is parsed or kept."""

    def __init__(self, app: Callable[..., Awaitable[None]]) -> None:
        self.app = app

    async def __call__(self, scope: MutableMapping[str, Any], receive: Callable, send: Callable) -> None:
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return
        limit, got = limit_of(scope['path']), 0
        said = next((v for k, v in scope['headers'] if k == b'content-length'), b'0')

        async def counted() -> MutableMapping[str, Any]:
            nonlocal got
            if said.isdigit() and int(said) > limit:
                raise too_large(limit)
            message = await receive()
            got += len(message.get('body') or b'')
            if got > limit:
                raise too_large(limit)
            return message

        await self.app(scope, counted, send)


class PageRequest(Request):
    """A request whose form is read with Kashif's limits. Also FastAPI's own reading of Form and File parameters comes through here."""

    async def form(self, **_: Any) -> FormData:
        """The fields and files of the page that was sent."""
        try:
            return await super().form(max_fields=MAX_FIELDS, max_files=100, max_part_size=MAX_PAGE)
        except StarletteHTTPException as e:
            if e.status_code == 413:  # from BodyLimit, while the form came in
                raise
            text = str(e.detail)
        if 'Too many fields' in text:
            why = f'This page sent more than {MAX_FIELDS:,} fields, the limit for one page. Nothing was saved. Save it in parts.'
            raise HTTPException(413, why)
        if 'exceeded maximum size' in text:
            raise too_large(MAX_PAGE)
        raise HTTPException(
            400, 'What the browser sent could not be read, so nothing was saved. Go back and try again.'
        )


class PageRoute(APIRoute):
    """The route class of every page of Kashif."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        """FastAPI's handler, given a PageRequest."""
        handler = super().get_route_handler()

        async def with_limits(request: Request) -> Response:
            return await handler(PageRequest(request.scope, request.receive))

        return with_limits


async def page_form(request: Request) -> FormData:
    """The fields of the page, for `form: PageForm`."""
    return await request.form()


PageForm = Annotated[FormData, Depends(page_form)]


def read(up: UploadFile | None, limit: int = MAX_UPLOAD) -> bytes | None:
    """The content of an uploaded file; None when it is larger than the limit."""
    data = up.file.read(limit + 1) if up is not None and hasattr(up, 'file') else b''
    return None if len(data) > limit else data
