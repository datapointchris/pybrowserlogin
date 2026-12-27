"""What a store keeps for a login, and the protocol every store implements.

The store keeps login attempts and sessions on the server, where script in the
page cannot reach them. `pybrowserlogin.postgresstore` and
`pybrowserlogin.sqlitestore` are the implementations for PostgreSQL and SQLite,
and `pybrowserlogin.storetest` checks any implementation against what
`Sessions` relies on.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from typing import NewType
from typing import Protocol

Key = NewType('Key', bytes)
"""Names a stored login attempt or session: the SHA-256 of the secret the browser holds.

The secret is the OAuth state for an attempt, and the cookie's value for a
session. A copy of a store therefore names nothing a reader could present as a
browser.
"""


def key_of(secret: str) -> Key:
    """The key a store holds the attempt or session for `secret` under."""
    return Key(hashlib.sha256(secret.encode()).digest())


@dataclass(frozen=True)
class Identity:
    """Who a session belongs to and what it was granted, as the provider stated at login.

    `username`, `name` and `groups` are read from the ID token's claims and then
    the userinfo response's, so a claim either one carries is kept. A claim the
    granted scopes did not cover is empty. `scopes` comes from the token
    response alone. RFC 6749 § 5.1 lets a provider leave that parameter out
    where it granted what was asked, and a response without it leaves `scopes`
    empty, so a session never holds a scope the provider did not name.
    """

    subject: str
    """The provider's stable identifier for the user, the `sub` claim."""

    username: str = ''
    """The `preferred_username` claim, from the profile scope."""

    name: str = ''
    """The display name, from the profile scope."""

    groups: tuple[str, ...] = ()
    """The `groups` claim, which most providers grant through a groups scope."""

    scopes: tuple[str, ...] = ()
    """What the provider granted at login, as the token response's scope parameter lists it."""

    def to_json(self) -> str:
        """The shape a store keeps: the claim names, leaving out each empty one."""
        document: dict[str, object] = {'sub': self.subject}
        if self.username:
            document['preferred_username'] = self.username
        if self.name:
            document['name'] = self.name
        if self.groups:
            document['groups'] = list(self.groups)
        if self.scopes:
            document['scopes'] = list(self.scopes)
        return json.dumps(document, separators=(',', ':'))

    @classmethod
    def from_json(cls, text: str) -> Identity:
        """The identity `to_json` wrote."""
        document = json.loads(text)
        return cls(
            subject=document['sub'],
            username=document.get('preferred_username', ''),
            name=document.get('name', ''),
            groups=tuple(document.get('groups', ())),
            scopes=tuple(document.get('scopes', ())),
        )


@dataclass(frozen=True)
class Session:
    """One browser's login, as a store keeps it. Every time is timezone-aware."""

    identity: Identity

    created_at: dt.datetime
    """When the login completed. The absolute timeout runs from it."""

    seen_at: dt.datetime
    """When a request last used the session, to within `sessions.TOUCH_INTERVAL`. The idle timeout runs from it."""

    expires_at: dt.datetime
    """The earlier of the two timeouts, as configured when the session was last written.

    A store may delete the session after it. `Sessions` checks both timeouts
    against its own configuration on every request, so a shortened timeout
    applies to sessions already stored.
    """


@dataclass(frozen=True)
class LoginAttempt:
    """A login a browser has started and not finished. Every time is timezone-aware."""

    nonce: str
    """The value the ID token must carry back."""

    code_verifier: str
    """The PKCE secret the token request proves the code with."""

    return_to: str
    """The path on this site the browser goes to after login."""

    expires_at: dt.datetime
    """When the attempt stops being accepted: `browser.ATTEMPT_LIFETIME` after it began."""


class Store(Protocol):
    """Keeps login attempts and sessions. Every method is called from many threads at once.

    Each time a store returns is timezone-aware and equal to the one it was
    given, to the second at least.
    """

    def save_login_attempt(self, key: Key, attempt: LoginAttempt) -> None:
        """Record an attempt under a key no other attempt holds."""
        ...

    def take_login_attempt(self, key: Key) -> LoginAttempt | None:
        """Return the attempt and delete it in one step, so it completes one login at most. None where `key` holds none."""
        ...

    def save_session(self, key: Key, session: Session) -> None:
        """Record a session under a key no other session holds."""
        ...

    def load_session(self, key: Key) -> Session | None:
        """The session `key` holds, or None."""
        ...

    def touch_session(self, key: Key, seen_at: dt.datetime, expires_at: dt.datetime) -> None:
        """Set a session's `seen_at` and `expires_at`. A key holding none is not an error."""
        ...

    def delete_session(self, key: Key) -> None:
        """Remove a session. A key holding none is not an error."""
        ...

    def delete_expired(self, now: dt.datetime) -> None:
        """Remove every attempt and session whose `expires_at` is not after `now`."""
        ...
