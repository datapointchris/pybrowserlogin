"""`Connecting`: a login that reads its provider in the background, so an API starts while the provider is down.

`Sessions.new` reads the provider's discovery document before it returns. An
API building it at start therefore cannot start while the provider is down or
restarting, and every route goes down with the login. A `Connecting` reads
nothing when it is built. Its `run` builds the `Sessions` on a thread of its
own, and retries until the provider answers. Meanwhile only the login waits:
`authenticate` and `logout` read the store alone, so they answer as ever.
"""

from __future__ import annotations

import datetime as dt
import logging
import threading
from collections.abc import Callable

from .browser import Answer
from .browser import BrowserRequest
from .browser import refusal
from .config import Config
from .provider import ProviderUnavailable
from .sessions import Sessions
from .sessions import authenticate_from_store
from .sessions import logout_from_store
from .sessions import utc_now
from .store import Identity

log = logging.getLogger(__name__)

FIRST_RETRY = dt.timedelta(seconds=1)
"""How long `Connecting.run` waits after its first failure. Each wait after a failure doubles, up to `LAST_RETRY`."""

LAST_RETRY = dt.timedelta(minutes=1)

# The seconds a browser is asked to wait before trying a login again.
RETRY_AFTER_SECONDS = 30

NOT_READY_SENTENCE = 'Logging in is not available yet, because the identity provider has not been reached. Try again in a minute.'


class Connecting:
    """A login that reads its provider in the background.

    Build it at start, where `Sessions.new` would raise while the provider is
    down, and call `run` on a daemon thread. Once `run` has built the
    `Sessions`, `login` and `callback` are that `Sessions`' own. Before then
    they answer a 503 page with `Retry-After`. The callback leaves the attempt
    and its cookie, so a reload once the login is ready completes it.

    `authenticate` and `logout` need no provider, so they answer as
    `Sessions`' own do from the start. A browser logged in before the API
    restarted keeps its pages, and can log out, while the provider is down.

    `failure` holds the last reason `run` could not build the `Sessions`. Every
    method is safe to call from many threads at once, while `run` runs.
    """

    def __init__(self, config: Config, *, clock: Callable[[], dt.datetime] = utc_now) -> None:
        self.config = config
        self.clock = clock
        # run publishes the Sessions in one assignment, and login and callback
        # each read it once, so a request that found it absent never calls into it.
        self.sessions: Sessions | None = None
        self.failure: Exception | None = None

    @property
    def is_ready(self) -> bool:
        """Whether `run` has built the `Sessions`, so a login can start.

        Keep it out of a readiness probe where the API serves anything without
        the login, or a provider outage takes those routes down with it.
        """
        return self.sessions is not None

    def run(self, stop: threading.Event | None = None) -> None:
        """Build the `Sessions`, retrying after each failure, until it succeeds or `stop` is set.

        It blocks, so start it on a daemon thread, once. The wait after a
        failure doubles from `FIRST_RETRY` to `LAST_RETRY`. A failure a retry
        may mend, a provider that cannot be reached or answers an error status,
        is logged at WARNING. Any other failure, such as a discovery document
        naming another issuer, is logged at ERROR, and the success at INFO.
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
                level = logging.WARNING if isinstance(error, ProviderUnavailable) else logging.ERROR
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
        """`Sessions.authenticate`, ready or not, because it reads the store and never the provider."""
        return authenticate_from_store(self.config, self.clock, request)

    def logout(self, request: BrowserRequest) -> Answer:
        """`Sessions.logout`, ready or not, because it reads the store and never the provider."""
        return logout_from_store(self.config, request)
