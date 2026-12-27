"""The login, callback and logout routes for FastAPI, installed with the `fastapi` extra.

    from fastapi import FastAPI
    from pybrowserlogin import Sessions
    from pybrowserlogin.fastapi_routes import router

    app = FastAPI()
    app.include_router(router(sessions))

Each route is a plain `def`, which FastAPI runs in its thread pool, because
`Sessions` is synchronous. The callback is served at `/api/auth/callback`, so
`Config.redirect_url` ends in that path. The logout answers 403 without the CSRF
header, 503 where the store fails, and 204 once the session row is gone.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response

from .browser import CSRF_HEADER
from .browser import Answer
from .errors import NoCSRFHeader
from .sessions import Sessions

log = logging.getLogger(__name__)

LOGIN_PATH = '/api/auth/login'
CALLBACK_PATH = '/api/auth/callback'
LOGOUT_PATH = '/api/auth/logout'


def router(sessions: Sessions) -> APIRouter:
    """The three routes a browser logs in and out through, served by `sessions`."""
    routes = APIRouter()

    @routes.get(LOGIN_PATH, include_in_schema=False)
    def login(request: Request) -> Response:
        """A navigation, never a fetch: it answers with a redirect off this site."""
        return written(sessions.login(request))

    @routes.get(CALLBACK_PATH, include_in_schema=False)
    def callback(request: Request) -> Response:
        return written(sessions.callback(request))

    @routes.post(LOGOUT_PATH, status_code=204, include_in_schema=False)
    def logout(request: Request) -> Response:
        try:
            answer = sessions.logout(request)
        except NoCSRFHeader:
            raise HTTPException(403, f'The request carries no {CSRF_HEADER} header') from None
        except Exception:
            log.exception('could not end a session')
            raise HTTPException(503, 'The session could not be ended') from None
        return written(answer)

    return routes


def written(answer: Answer) -> Response:
    """The Starlette response that writes `answer`, each header line kept, `Set-Cookie` lines included."""
    response = Response(content=answer.body, status_code=answer.status)
    for name, value in answer.headers:
        response.headers.append(name, value)
    return response
