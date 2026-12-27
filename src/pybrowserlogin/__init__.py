"""Log a browser in to a Python web API through an OIDC provider, with the API holding the session.

It is the backend-for-frontend pattern of RFC 10017, the OAuth 2.0 best current
practice for browser-based applications, for an API that serves its own
single-page front end. The API is a confidential client of the provider. It
runs the authorization code flow with PKCE, pushing its authorization request
(RFC 9126) wherever the provider takes one, keeps the resulting session in a
server-side store, and gives the browser nothing but an opaque cookie. No token
ever reaches JavaScript, and none is kept.

    from pybrowserlogin import Config, Sessions
    from pybrowserlogin.sqlitestore import SqliteStore

    sessions = Sessions.new(
        Config(
            issuer='https://auth.example.com',
            client_id='myapp-web',
            client_secret=secret,
            redirect_url='https://myapp.example.com/api/auth/callback',
            store=SqliteStore(write=db.write, read=db.read),
        )
    )
    identity = sessions.authenticate(request)  # NoSession, or NoCSRFHeader

`Sessions.new` reads the provider's discovery document before it returns, and
raises `ProviderError` where it cannot. `Connecting` reads it in the background
instead, so an API built with one starts while the provider is down.

The FastAPI routes live in `pybrowserlogin.fastapi_routes`, installed with the
`fastapi` extra. Every other module imports no web framework.
"""

from pybrowserlogin.browser import CSRF_HEADER
from pybrowserlogin.browser import CSRF_HEADER_VALUE
from pybrowserlogin.browser import RETURN_TO_PARAMETER
from pybrowserlogin.browser import Answer
from pybrowserlogin.browser import BrowserRequest
from pybrowserlogin.config import DEFAULT_ABSOLUTE_TIMEOUT
from pybrowserlogin.config import DEFAULT_IDLE_TIMEOUT
from pybrowserlogin.config import DEFAULT_SCOPES
from pybrowserlogin.config import Config
from pybrowserlogin.connecting import Connecting
from pybrowserlogin.errors import BrowserLoginError
from pybrowserlogin.errors import NoCSRFHeader
from pybrowserlogin.errors import NoSession
from pybrowserlogin.errors import NotReady
from pybrowserlogin.errors import ProviderError
from pybrowserlogin.sessions import Sessions
from pybrowserlogin.store import Identity
from pybrowserlogin.store import Key
from pybrowserlogin.store import LoginAttempt
from pybrowserlogin.store import Session
from pybrowserlogin.store import Store

__all__ = [
    'CSRF_HEADER',
    'CSRF_HEADER_VALUE',
    'DEFAULT_ABSOLUTE_TIMEOUT',
    'DEFAULT_IDLE_TIMEOUT',
    'DEFAULT_SCOPES',
    'RETURN_TO_PARAMETER',
    'Answer',
    'BrowserLoginError',
    'BrowserRequest',
    'Config',
    'Connecting',
    'Identity',
    'Key',
    'LoginAttempt',
    'NoCSRFHeader',
    'NoSession',
    'NotReady',
    'ProviderError',
    'Session',
    'Sessions',
    'Store',
]
