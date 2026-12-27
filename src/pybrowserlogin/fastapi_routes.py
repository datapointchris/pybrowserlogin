"""The login, callback and logout routes for FastAPI, installed with the `fastapi` extra.

    from fastapi import FastAPI
    from pybrowserlogin import Sessions
    from pybrowserlogin.fastapi_routes import router

    app = FastAPI()
    app.include_router(router(sessions))

`router` takes a `Sessions` or a `Connecting`. Each route is a plain `def`,
which FastAPI runs in its thread pool, because both are synchronous. The
callback is served at `Config.redirect_url`'s path, which is the one the
provider sends the browser to. The logout answers 403 without the CSRF header.
Otherwise it clears the cookie, and answers 204, or 503 where the store could
not delete the session row. A `Connecting` not ready yet answers a logout
holding a session with a 503 that leaves the cookie in place.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response

from .browser import CSRF_HEADER
from .browser import Answer
from .connecting import Connecting
from .errors import NoCSRFHeader
from .sessions import Sessions

LOGIN_PATH = '/api/auth/login'
LOGOUT_PATH = '/api/auth/logout'


def router(sessions: Sessions | Connecting, *, login_path: str = LOGIN_PATH, logout_path: str = LOGOUT_PATH) -> APIRouter:
    """The three routes a browser logs in and out through, served by `sessions`, a `Sessions` or a `Connecting`.

    The callback is served at `sessions.config.redirect_url`'s path, so the
    provider's redirect always reaches it. Mount the router with no prefix,
    because a prefix would move the callback off that path. An API whose routes
    live under a prefix passes the login and logout paths whole instead.
    """
    routes = APIRouter()

    @routes.get(login_path, include_in_schema=False)
    def login(request: Request) -> Response:
        """A navigation, never a fetch: it answers with a redirect off this site."""
        return written(sessions.login(request))

    @routes.get(urlsplit(sessions.config.redirect_url).path or '/', include_in_schema=False)
    def callback(request: Request) -> Response:
        return written(sessions.callback(request))

    @routes.post(logout_path, status_code=204, include_in_schema=False)
    def logout(request: Request) -> Response:
        try:
            answer = sessions.logout(request)
        except NoCSRFHeader:
            raise HTTPException(403, f'The request carries no {CSRF_HEADER} header') from None
        return written(answer)

    return routes


def written(answer: Answer) -> Response:
    """The Starlette response that writes `answer`, each header line kept, `Set-Cookie` lines included."""
    response = Response(content=answer.body, status_code=answer.status)
    for name, value in answer.headers:
        response.headers.append(name, value)
    return response
