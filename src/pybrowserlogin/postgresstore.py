"""Login attempts and sessions in PostgreSQL, through the application's own connection pool.

`PostgresStore` takes one callable, returning a context manager that yields a
DB-API connection. psycopg_pool's `ConnectionPool.connection` is one:

- The context manager commits when the block ends without an exception, and
  rolls back otherwise. The store never commits itself, so the transaction
  stays the application's.
- Each block runs one method's statements. Every method is called from many
  threads at once, so the callable hands each block a connection of its own.

The store imports no driver. It writes `%s` placeholders, the DB-API style
psycopg takes. It passes the identity to the database as text, so it relies on
no driver's JSON adaptation.

The tables are `SCHEMA`, which the application applies, in its migrations or
on every open. The constructor checks that the connections reach them, so a
database missing them fails at startup rather than at the first login.
"""

from __future__ import annotations

import contextlib
import datetime as dt
from collections.abc import Callable
from collections.abc import Iterator
from collections.abc import Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Any
from typing import Protocol

from .store import Identity
from .store import Key
from .store import LoginAttempt
from .store import Session

SCHEMA = """
-- Each row is a login that a browser started and has not finished.
-- state_sha256 is the SHA-256 of the OAuth state. A callback deletes the row
-- as it reads it.
CREATE TABLE IF NOT EXISTS browser_login_attempts (
    state_sha256  BYTEA PRIMARY KEY,
    nonce         TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    return_to     TEXT NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS browser_login_attempts_expires_at ON browser_login_attempts (expires_at);

-- Each row is one browser's login. cookie_sha256 is the SHA-256 of the session
-- cookie's value, so a reader holding a copy of this table cannot present any
-- cookie from it. identity is the Identity as JSON.
CREATE TABLE IF NOT EXISTS browser_sessions (
    cookie_sha256 BYTEA PRIMARY KEY,
    identity      JSONB NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    seen_at       TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS browser_sessions_expires_at ON browser_sessions (expires_at);
"""
"""The two tables the store reads and writes. Each statement is IF NOT EXISTS, so it can run on every open.

They are the tables gobrowserlogin's postgresstore reads and writes. Apply it
with one `execute(SCHEMA)`, which psycopg runs as several statements when it
is given no parameters.
"""


class Cursor(Protocol):
    """The part of a DB-API cursor the store uses."""

    def execute(self, operation: Any, parameters: Any = ..., /) -> object: ...

    def fetchall(self) -> Sequence[Any]: ...

    def close(self) -> None: ...


class Connection(Protocol):
    """The part of a DB-API connection the store uses."""

    def cursor(self) -> Cursor: ...


Connections = Callable[[], AbstractContextManager[Connection]]

SCHEMA_MISSING = frozenset({'42P01', '42703'})
"""The SQLSTATEs undefined_table and undefined_column."""


@dataclass(frozen=True)
class Table:
    """One of `SCHEMA`'s tables. The probe and the statements build their column lists from it."""

    name: str
    key: str
    columns: tuple[str, ...]
    """The columns after the key, in the order the statements bind and read them."""

    def listed(self) -> str:
        return ', '.join(self.columns)

    def probe(self) -> str:
        """Selects every column and no row, so it fails where one is missing."""
        return f'SELECT {self.key}, {self.listed()} FROM {self.name} WHERE false'


LOGIN_ATTEMPTS = Table('browser_login_attempts', 'state_sha256', ('nonce', 'code_verifier', 'return_to', 'expires_at'))
SESSIONS = Table('browser_sessions', 'cookie_sha256', ('identity', 'created_at', 'seen_at', 'expires_at'))

INSERT_LOGIN_ATTEMPT = f'INSERT INTO {LOGIN_ATTEMPTS.name} ({LOGIN_ATTEMPTS.key}, {LOGIN_ATTEMPTS.listed()}) VALUES (%s, %s, %s, %s, %s)'
TAKE_LOGIN_ATTEMPT = f'DELETE FROM {LOGIN_ATTEMPTS.name} WHERE {LOGIN_ATTEMPTS.key} = %s RETURNING {LOGIN_ATTEMPTS.listed()}'
INSERT_SESSION = f'INSERT INTO {SESSIONS.name} ({SESSIONS.key}, {SESSIONS.listed()}) VALUES (%s, CAST(%s AS jsonb), %s, %s, %s)'
LOAD_SESSION = f'SELECT CAST(identity AS text), created_at, seen_at, expires_at FROM {SESSIONS.name} WHERE {SESSIONS.key} = %s'
TOUCH_SESSION = f'UPDATE {SESSIONS.name} SET seen_at = %s, expires_at = %s WHERE {SESSIONS.key} = %s'
DELETE_SESSION = f'DELETE FROM {SESSIONS.name} WHERE {SESSIONS.key} = %s'
DELETE_EXPIRED = tuple(f'DELETE FROM {table.name} WHERE expires_at <= %s' for table in (LOGIN_ATTEMPTS, SESSIONS))


def sqlstate(error: BaseException) -> str | None:
    """The SQLSTATE PostgreSQL answered with, which psycopg names `sqlstate` and psycopg2 `pgcode`."""
    return getattr(error, 'sqlstate', None) or getattr(error, 'pgcode', None)


class PostgresStore:
    """A `Store` in PostgreSQL, running each method's statements on a connection from `connections`.

    The pool stays the application's to configure and close.
    """

    def __init__(self, *, connections: Connections) -> None:
        self.connections = connections
        try:
            with self.cursor() as cursor:
                for table in (LOGIN_ATTEMPTS, SESSIONS):
                    cursor.execute(table.probe())
        except Exception as error:
            if sqlstate(error) in SCHEMA_MISSING:
                error.add_note("the database lacks postgresstore.SCHEMA's tables, which the application applies")
            raise

    @contextlib.contextmanager
    def cursor(self) -> Iterator[Cursor]:
        with self.connections() as connection, contextlib.closing(connection.cursor()) as cursor:
            yield cursor

    def save_login_attempt(self, key: Key, attempt: LoginAttempt) -> None:
        with self.cursor() as cursor:
            cursor.execute(INSERT_LOGIN_ATTEMPT, (key, attempt.nonce, attempt.code_verifier, attempt.return_to, attempt.expires_at))

    def take_login_attempt(self, key: Key) -> LoginAttempt | None:
        """The row is deleted by the statement that returns it, so two callbacks racing on one attempt cannot both read it."""
        with self.cursor() as cursor:
            cursor.execute(TAKE_LOGIN_ATTEMPT, (key,))
            rows = cursor.fetchall()
        if not rows:
            return None
        nonce, code_verifier, return_to, expires_at = rows[0]
        return LoginAttempt(nonce=nonce, code_verifier=code_verifier, return_to=return_to, expires_at=expires_at)

    def save_session(self, key: Key, session: Session) -> None:
        row = (key, session.identity.to_json(), session.created_at, session.seen_at, session.expires_at)
        with self.cursor() as cursor:
            cursor.execute(INSERT_SESSION, row)

    def load_session(self, key: Key) -> Session | None:
        with self.cursor() as cursor:
            cursor.execute(LOAD_SESSION, (key,))
            rows = cursor.fetchall()
        if not rows:
            return None
        identity, created_at, seen_at, expires_at = rows[0]
        return Session(identity=Identity.from_json(identity), created_at=created_at, seen_at=seen_at, expires_at=expires_at)

    def touch_session(self, key: Key, seen_at: dt.datetime, expires_at: dt.datetime) -> None:
        with self.cursor() as cursor:
            cursor.execute(TOUCH_SESSION, (seen_at, expires_at, key))

    def delete_session(self, key: Key) -> None:
        with self.cursor() as cursor:
            cursor.execute(DELETE_SESSION, (key,))

    def delete_expired(self, now: dt.datetime) -> None:
        with self.cursor() as cursor:
            for statement in DELETE_EXPIRED:
                cursor.execute(statement, (now,))
