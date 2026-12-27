"""`Config`, its defaults and its validation."""

from __future__ import annotations

import datetime as dt
import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
from urllib.parse import urlsplit

import httpx2

from .store import Store

DEFAULT_SCOPES = ('openid', 'profile')
"""What a login asks for by default. openid makes it an OIDC login, and profile yields the username and display name."""

DEFAULT_IDLE_TIMEOUT = dt.timedelta(hours=2)
"""Ends a session no request has used for two hours."""

DEFAULT_ABSOLUTE_TIMEOUT = dt.timedelta(hours=12)
"""Ends a session twelve hours after its login, however busy it is.

A login after that goes back to the provider, which is what notices a user who
was disabled there.
"""


@dataclass(frozen=True, kw_only=True)
class Config:
    """One web API's login for its browser front end, at one provider.

    The constructor checks every field and raises `ValueError` naming each
    problem, so a configuration that can never work stops the API at start.
    """

    issuer: str
    """The OIDC provider's base URL. Discovery hangs off it, and the document must name it exactly."""

    client_id: str
    """The API's registration at the provider, as a confidential client authenticating with HTTP Basic."""

    client_secret: str = field(repr=False)
    """The registration's secret. RFC 10017 § 6.1.3.1 requires a confidential client.

    The secret is what stops anyone else redeeming a code issued to this API.
    """

    redirect_url: str
    """Where the provider sends the browser after login, and where `Sessions.callback` is served.

    It must be registered at the provider exactly. It is https, or http on a
    loopback host, which browsers treat as secure and keep secure cookies for.
    """

    store: Store
    """Keeps login attempts and sessions."""

    scopes: Sequence[str] = DEFAULT_SCOPES
    """Requested at login. openid is required. Add groups where the provider has that scope and the API reads `Identity.groups`."""

    idle_timeout: dt.timedelta = DEFAULT_IDLE_TIMEOUT
    """Ends a session no request has used for this long."""

    absolute_timeout: dt.timedelta = DEFAULT_ABSOLUTE_TIMEOUT
    """Ends a session this long after its login. It is also the session cookie's lifetime."""

    http_client: httpx2.Client | None = None
    """Makes every request to the provider. None means a client of the library's own that keeps no cookies.

    Each request sets its own timeout, User-Agent and refusal to follow a
    redirect, so a client passed here carries them too.
    """

    def __post_init__(self) -> None:
        problems = [
            *secure_url_problems('issuer', self.issuer),
            *secure_url_problems('redirect_url', self.redirect_url),
        ]
        if not self.client_id:
            problems.append('client_id is empty')
        if not self.client_secret:
            problems.append('client_secret is empty, and RFC 10017 requires a confidential client')
        if self.idle_timeout <= dt.timedelta(0) or self.absolute_timeout <= dt.timedelta(0):
            problems.append('idle_timeout and absolute_timeout must be positive')
        if isinstance(self.scopes, str):
            problems.append(f"scopes is the one string {self.scopes!r}; give each scope as its own item, as ('openid', 'profile')")
        elif 'openid' not in self.scopes:
            problems.append('openid is not among the scopes, so the provider would issue no ID token')
        if problems:
            raise ValueError('pybrowserlogin: ' + '; '.join(problems))

    def session_expires_at(self, created_at: dt.datetime, seen_at: dt.datetime) -> dt.datetime:
        """When a session created and last used at these instants ends, under these timeouts."""
        return min(created_at + self.absolute_timeout, seen_at + self.idle_timeout)


def secure_url_problems(name: str, raw: str) -> list[str]:
    """What keeps `raw` from being an absolute https URL, or http on a loopback host."""
    if not raw:
        return [f'{name} is empty']
    try:
        parts = urlsplit(raw)
        host = parts.hostname or ''
    except ValueError as error:
        return [f'{name} {raw!r}: {error}']
    if not parts.netloc:
        return [f'{name} {raw!r} is not an absolute URL']
    if parts.fragment:
        return [f'{name} {raw!r} carries a fragment']
    if parts.scheme == 'https' or (parts.scheme == 'http' and is_loopback(host)):
        return []
    return [f'{name} {raw!r} is neither https nor http on a loopback host']


def is_loopback(host: str) -> bool:
    if host == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
