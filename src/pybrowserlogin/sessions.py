"""`Sessions`: the login and callback routes, `authenticate`, `logout`, and the session cookie's policy.

The session cookie is `__Host-Http-session`: Secure, HttpOnly, SameSite=Strict,
Path=/ and no Domain, as RFC 10017 § 6.1.3.2 asks. Its value is 256 random bits,
and the store keys the session by the value's SHA-256.
"""

from __future__ import annotations

import datetime as dt
import logging
from collections.abc import Callable

from .browser import CSRF_HEADER
from .browser import CSRF_HEADER_VALUE
from .browser import SESSION_COOKIE
from .browser import Answer
from .browser import BrowserRequest
from .browser import clear_cookie
from .browser import header_value
from .callback import complete_login
from .config import Config
from .errors import NoCSRFHeader
from .errors import NoSession
from .login import start_login
from .provider import ProviderConnection
from .provider import ProviderMetadata
from .provider import default_client
from .provider import discover
from .store import Identity
from .store import key_of

log = logging.getLogger(__name__)

# How stale a session's seen_at may grow before a request writes it. Writing it
# on every request would make every read a write.
TOUCH_INTERVAL = dt.timedelta(minutes=1)


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


class Sessions:
    """Logs browsers in through one provider and authenticates their requests.

    Build it with `Sessions.new`. Serve `login`, `callback` and `logout` as
    routes, as `pybrowserlogin.fastapi_routes.router` does, and call
    `authenticate` from the API's own authentication. Every method is
    synchronous and safe to call from many threads at once.
    """

    def __init__(
        self, config: Config, metadata: ProviderMetadata, connection: ProviderConnection, clock: Callable[[], dt.datetime]
    ) -> None:
        self.config = config
        self.metadata = metadata
        self.connection = connection
        self.clock = clock

    @classmethod
    def new(cls, config: Config, *, clock: Callable[[], dt.datetime] = utc_now) -> Sessions:
        """Read the provider's discovery document and return the `Sessions` for `config`.

        Raises `ProviderError` where the document cannot be read, names an
        issuer other than `config.issuer`, or rules the client out. `clock`
        returns the timezone-aware time every timeout is counted from.
        """
        connection = ProviderConnection(config.http_client or default_client(), config.client_id, config.client_secret)
        return cls(config, discover(connection, config.issuer), connection, clock)

    def login(self, request: BrowserRequest) -> Answer:
        """Start a login and send the browser to the provider. Serve it on GET, as a navigation, never a fetch.

        The attempt is recorded under its OAuth state, with the nonce and the
        PKCE verifier. A cookie naming the state binds it to this browser. Where
        the provider advertises RFC 9126 pushed authorization requests, the
        request goes to the provider directly, and the browser carries only a
        reference to it. Otherwise the browser carries the whole request.
        """
        return start_login(self.config, self.metadata, self.connection, self.clock(), request)

    def callback(self, request: BrowserRequest) -> Answer:
        """Complete a login. Serve it on GET at `Config.redirect_url`'s path.

        The attempt's cookie is checked before the attempt is taken, then the
        issuer, then the code is redeemed with the client secret and the PKCE
        verifier. A new session is created under a new secret, and the browser
        goes to the attempt's `return_to` path.
        """
        return complete_login(self.config, self.metadata, self.connection, self.clock(), request)

    def authenticate(self, request: BrowserRequest) -> Identity:
        """The identity of the session the request's cookie names.

        Raises `NoSession` where there is none, and `NoCSRFHeader` where the
        cookie arrives without `CSRF_HEADER`. The header is checked before the
        store is read, so a forged request costs no query. Any other exception
        is the store failing, which says nothing about the browser.

        It authenticates a script's request. A navigation, and anything a page
        loads by URL, sends the cookie without the header and is refused. So
        the front end's files and the routes a browser navigates to are served
        without it.

        A session unused for the idle timeout, or older than the absolute
        timeout, has ended. A request on a live session moves its idle deadline,
        writing the store at most once per `TOUCH_INTERVAL`.
        """
        return authenticate_from_store(self.config, self.clock, request)

    def logout(self, request: BrowserRequest) -> Answer:
        """End the session the request's cookie names, and clear the cookie. Serve it on POST.

        Raises `NoCSRFHeader` where the header is missing, and does nothing
        then, so a cross-site form cannot log anyone out. A request with no
        session is already logged out. Either way the answer is a 204.

        Where the store cannot delete the session, the answer is a 503 that
        still clears the cookie. A logout is the user saying this browser holds
        no session, which matters most on a shared machine. A row whose secret
        no browser holds lets nobody in, and its timeouts end it.

        It ends this API's session alone. The browser's session at the provider
        goes on, so the next login completes without asking the user anything.
        """
        return logout_from_store(self.config, request)


def authenticate_from_store(config: Config, clock: Callable[[], dt.datetime], request: BrowserRequest) -> Identity:
    """`Sessions.authenticate`, which reads `config.store` and never the provider, so a `Connecting` calls it before it is ready."""
    secret = request.cookies.get(SESSION_COOKIE, '')
    if not secret:
        raise NoSession('the request carries no session cookie')
    if header_value(request.headers, CSRF_HEADER) != CSRF_HEADER_VALUE:
        raise NoCSRFHeader(f'the request carries the session cookie without the {CSRF_HEADER} header')

    key = key_of(secret)
    session = config.store.load_session(key)
    if session is None:
        raise NoSession('the session cookie names no session')
    now = clock()
    if now >= config.session_expires_at(session.created_at, session.seen_at):
        try:
            config.store.delete_session(key)
        except Exception as error:
            log.warning(f'could not delete an ended session: {error!r}')
        raise NoSession('the session has ended')
    if now - session.seen_at >= TOUCH_INTERVAL:
        # The request is authenticated whether or not this lands. A failed
        # write costs the session up to a TOUCH_INTERVAL of idle time.
        try:
            config.store.touch_session(key, now, config.session_expires_at(session.created_at, now))
        except Exception as error:
            log.warning(f"could not record a session's use: {error!r}")
    return session.identity


def logout_from_store(config: Config, request: BrowserRequest) -> Answer:
    """`Sessions.logout`, which reads `config.store` and never the provider, so a `Connecting` calls it before it is ready."""
    if header_value(request.headers, CSRF_HEADER) != CSRF_HEADER_VALUE:
        raise NoCSRFHeader(f'the logout carries no {CSRF_HEADER} header')
    if not (secret := request.cookies.get(SESSION_COOKIE, '')):
        return Answer(204, (('Cache-Control', 'no-store'),))
    lines = (('Cache-Control', 'no-store'), clear_cookie(SESSION_COOKIE, 'Strict'))
    try:
        config.store.delete_session(key_of(secret))
    except Exception:
        log.exception('could not delete a session at logout; its cookie is cleared, and its timeouts end the row')
        return Answer(503, lines)
    return Answer(204, lines)
