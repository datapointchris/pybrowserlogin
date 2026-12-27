"""`Connecting`: a login that reads its provider in the background, so an API starts while the provider is down.

`Sessions.new` reads the provider's discovery document before it returns. An
API building it at start therefore cannot start while the provider is down or
restarting, and every route goes down with the login. A `Connecting` reads
nothing when it is built. Its `run` builds the `Sessions` on a thread of its
own, and retries until the provider answers. Meanwhile only the requests that
need the login wait.
"""

from __future__ import annotations

import datetime as dt
import logging
import threading
from collections.abc import Callable

from .browser import CSRF_HEADER
from .browser import CSRF_HEADER_VALUE
from .browser import SESSION_COOKIE
from .browser import Answer
from .browser import BrowserRequest
from .browser import header_value
from .browser import refusal
from .config import Config
from .errors import NoCSRFHeader
from .errors import NotReady
from .provider import ProviderRefusesClient
from .sessions import Sessions
from .sessions import presented_session
from .sessions import utc_now
from .store import Identity

log = logging.getLogger(__name__)

FIRST_RETRY = dt.timedelta(seconds=1)
"""How long `Connecting.run` waits after its first failure. Each wait after a failure doubles, up to `LAST_RETRY`."""

LAST_RETRY = dt.timedelta(minutes=1)

# The seconds a browser is asked to wait before trying a login, or a logout, again.
RETRY_AFTER_SECONDS = 30

NOT_READY_SENTENCE = 'Logging in is not available yet, because the identity provider has not been reached. Try again in a minute.'


class Connecting:
    """A login that reads its provider in the background.

    Build it at start, where `Sessions.new` would raise while the provider is
    down, and call `run` on a daemon thread. Once `run` has built the
    `Sessions`, each method is that `Sessions`' own. Before then:

    - `login` and `callback` answer a 503 page with `Retry-After`. The
      callback leaves the attempt and its cookie, so a reload once the login is
      ready completes it.
    - `authenticate` raises `NoSession` for a request presenting no session
      cookie, and `NoCSRFHeader` for the cookie without the header, as
      `Sessions.authenticate` does. It raises `NotReady` for a request
      presenting both.
    - `logout` raises `NoCSRFHeader` without the header, and answers 204 to a
      request holding no session. It answers 503 with `Retry-After` to one
      holding a session, and leaves the cookie in place, because the session
      may be sound.

    Every method is safe to call from many threads at once, while `run` runs.
    """

    def __init__(self, config: Config, *, clock: Callable[[], dt.datetime] = utc_now) -> None:
        self.config = config
        self.clock = clock
        # run publishes the Sessions in one assignment, and each method reads it
        # once, so a request that found it absent never calls into it.
        self.sessions: Sessions | None = None
        self.failure: Exception | None = None

    @property
    def is_ready(self) -> bool:
        """Whether `run` has built the `Sessions`.

        Keep it out of a readiness probe where the API serves anything without
        the login, or a provider outage takes those routes down with it.
        """
        return self.sessions is not None

    def run(self, stop: threading.Event | None = None) -> None:
        """Build the `Sessions`, retrying after each failure, until it succeeds or `stop` is set.

        It blocks, so start it on a daemon thread, once. The wait after a
        failure doubles from `FIRST_RETRY` to `LAST_RETRY`. Each failure is
        logged at WARNING, or at ERROR where the provider's discovery document
        rules this client out, and the success at INFO.
        """
        stop = stop or threading.Event()
        wait = FIRST_RETRY
        while not stop.is_set():
            try:
                sessions = Sessions.new(self.config, clock=self.clock)
            except Exception as error:
                if stop.is_set():
                    return
                self.failure = error
                level = logging.ERROR if isinstance(error, ProviderRefusesClient) else logging.WARNING
                log.log(
                    level,
                    f'browser login not ready: issuer={self.config.issuer} client_id={self.config.client_id}'
                    f' error={error!r} retry_in={wait.total_seconds():g}s',
                )
                if stop.wait(wait.total_seconds()):
                    return
                wait = min(2 * wait, LAST_RETRY)
                continue
            self.sessions = sessions
            log.info(
                f'browser login ready: issuer={self.config.issuer} client_id={self.config.client_id}'
                f' redirect_url={self.config.redirect_url}'
            )
            return

    def login(self, request: BrowserRequest) -> Answer:
        """`Sessions.login` once `run` has built the `Sessions`, and a 503 page before then."""
        if (sessions := self.sessions) is not None:
            return sessions.login(request)
        return refusal(503, NOT_READY_SENTENCE, '', ('Retry-After', str(RETRY_AFTER_SECONDS)))

    def callback(self, request: BrowserRequest) -> Answer:
        """`Sessions.callback` once `run` has built the `Sessions`, and a 503 page before then."""
        if (sessions := self.sessions) is not None:
            return sessions.callback(request)
        return refusal(503, NOT_READY_SENTENCE, '', ('Retry-After', str(RETRY_AFTER_SECONDS)))

    def authenticate(self, request: BrowserRequest) -> Identity:
        """`Sessions.authenticate` once `run` has built the `Sessions`.

        Before then it raises `NoSession` and `NoCSRFHeader` as that does, and
        `NotReady` for a request presenting the session cookie and the header.
        """
        if (sessions := self.sessions) is not None:
            return sessions.authenticate(request)
        presented_session(request)
        failure = self.failure
        reason = '' if failure is None else f': {failure}'
        raise NotReady(f'the login has not read the provider yet{reason}') from failure

    def logout(self, request: BrowserRequest) -> Answer:
        """`Sessions.logout` once `run` has built the `Sessions`.

        Before then it raises `NoCSRFHeader` without the header, as that does,
        and answers 204 to a request holding no session. A request holding one
        gets a 503 that leaves its cookie in place.
        """
        if (sessions := self.sessions) is not None:
            return sessions.logout(request)
        if header_value(request.headers, CSRF_HEADER) != CSRF_HEADER_VALUE:
            raise NoCSRFHeader(f'the logout carries no {CSRF_HEADER} header')
        if not request.cookies.get(SESSION_COOKIE, ''):
            return Answer(204, (('Cache-Control', 'no-store'),))
        return Answer(503, (('Cache-Control', 'no-store'), ('Retry-After', str(RETRY_AFTER_SECONDS))))
