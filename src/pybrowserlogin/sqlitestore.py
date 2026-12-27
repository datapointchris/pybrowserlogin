"""Login attempts and sessions in SQLite, through the application's own connections.

SQLite takes one writer at a time, so `SqliteStore` takes two callables, each
returning a context manager that yields a `sqlite3.Connection`:

- `write` takes every write. Its context manager commits when the block ends
  without an exception, and rolls back otherwise. The store never commits
  itself, so the transaction stays the application's. Serialize the writers,
  with a lock and `BEGIN IMMEDIATE`, or SQLite fails racing writers with
  `SQLITE_BUSY` under load. An application that already does passes the same
  method it writes through, so the library's writes queue with its own.
- `read` serves `load_session`, which `Sessions.authenticate` calls on every
  request. It may open any number of connections. Open them refusing writes,
  with `PRAGMA query_only` or `mode=ro`. In WAL mode the readers never wait on
  the writer.

The tables are `SCHEMA`, which the application applies, in its migrations or
on every open. The constructor checks that both handles reach them, so a
database missing them fails at startup rather than at the first login.

`take_login_attempt` deletes with RETURNING, which needs SQLite 3.35 or later.
"""

from __future__ import annotations

import datetime as dt
import sqlite3
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass

from .store import Identity
from .store import Key
from .store import LoginAttempt
from .store import Session

SCHEMA = """
-- SQLite has no time type, so each _ts column holds ISO 8601 text in UTC to
-- the millisecond. Every stamp has the same width, so text order is time order.

-- Each row is a login that a browser started and has not finished.
-- state_sha256 is the SHA-256 of the OAuth state. A callback deletes the row
-- as it reads it.
CREATE TABLE IF NOT EXISTS browser_login_attempts (
    state_sha256  BLOB PRIMARY KEY,
    nonce         TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    return_to     TEXT NOT NULL,
    expires_ts    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS browser_login_attempts_by_expiry ON browser_login_attempts (expires_ts);

-- Each row is one browser's login. cookie_sha256 is the SHA-256 of the session
-- cookie's value, so a reader holding a copy of this table cannot present any
-- cookie from it. identity is the Identity as JSON.
CREATE TABLE IF NOT EXISTS browser_sessions (
    cookie_sha256 BLOB PRIMARY KEY,
    identity      TEXT NOT NULL,
    created_ts    TEXT NOT NULL,
    seen_ts       TEXT NOT NULL,
    expires_ts    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS browser_sessions_by_expiry ON browser_sessions (expires_ts);
"""
"""The two tables the store reads and writes. Each statement is IF NOT EXISTS, so it can run on every open.

Apply it with `connection.executescript(SCHEMA)`.
"""

Connections = Callable[[], AbstractContextManager[sqlite3.Connection]]

OLDEST_SQLITE = (3, 35, 0)


@dataclass(frozen=True)
class Table:
    """One of `SCHEMA`'s tables. The probe and every statement build their column lists from it."""

    name: str
    key: str
    columns: tuple[str, ...]
    """The columns after the key, in the order the statements bind and read them."""

    def listed(self) -> str:
        return ', '.join(self.columns)

    def probe(self) -> str:
        """Selects every column and no row, so it fails where one is missing."""
        return f'SELECT {self.key}, {self.listed()} FROM {self.name} LIMIT 0'

    def insert(self) -> str:
        placeholders = ', ?' * len(self.columns)
        return f'INSERT INTO {self.name} ({self.key}, {self.listed()}) VALUES (?{placeholders})'


LOGIN_ATTEMPTS = Table('browser_login_attempts', 'state_sha256', ('nonce', 'code_verifier', 'return_to', 'expires_ts'))
SESSIONS = Table('browser_sessions', 'cookie_sha256', ('identity', 'created_ts', 'seen_ts', 'expires_ts'))

INSERT_LOGIN_ATTEMPT = LOGIN_ATTEMPTS.insert()
TAKE_LOGIN_ATTEMPT = f'DELETE FROM {LOGIN_ATTEMPTS.name} WHERE {LOGIN_ATTEMPTS.key} = ? RETURNING {LOGIN_ATTEMPTS.listed()}'
INSERT_SESSION = SESSIONS.insert()
LOAD_SESSION = f'SELECT {SESSIONS.listed()} FROM {SESSIONS.name} WHERE {SESSIONS.key} = ?'
TOUCH_SESSION = f'UPDATE {SESSIONS.name} SET seen_ts = ?, expires_ts = ? WHERE {SESSIONS.key} = ?'
DELETE_SESSION = f'DELETE FROM {SESSIONS.name} WHERE {SESSIONS.key} = ?'
DELETE_EXPIRED = tuple(f'DELETE FROM {table.name} WHERE expires_ts <= ?' for table in (LOGIN_ATTEMPTS, SESSIONS))

STAMP_FORMAT = '%Y-%m-%dT%H:%M:%S.%fZ'


def stamp(moment: dt.datetime) -> str:
    """ISO 8601 in UTC to the millisecond, as SQLite's strftime('%Y-%m-%dT%H:%M:%fZ') writes it."""
    return moment.astimezone(dt.UTC).strftime(STAMP_FORMAT)[:-4] + 'Z'


def parse_stamp(text: str) -> dt.datetime:
    return dt.datetime.strptime(text, STAMP_FORMAT).replace(tzinfo=dt.UTC)


class SqliteStore:
    """A `Store` in SQLite, writing through `write` and reading sessions through `read`.

    The connections stay the application's to configure and close.
    """

    def __init__(self, *, write: Connections, read: Connections) -> None:
        if sqlite3.sqlite_version_info < OLDEST_SQLITE:
            raise sqlite3.NotSupportedError(f'pybrowserlogin needs SQLite 3.35 or later for RETURNING, and has {sqlite3.sqlite_version}')
        for connections in (write, read):
            with connections() as connection:
                for table in (LOGIN_ATTEMPTS, SESSIONS):
                    try:
                        connection.execute(table.probe()).fetchall()
                    except sqlite3.OperationalError as error:
                        raise sqlite3.OperationalError(
                            f"the database lacks sqlitestore.SCHEMA's tables, which the application applies: {error}"
                        ) from error
        self.write = write
        self.read = read

    def save_login_attempt(self, key: Key, attempt: LoginAttempt) -> None:
        with self.write() as connection:
            connection.execute(
                INSERT_LOGIN_ATTEMPT, (key, attempt.nonce, attempt.code_verifier, attempt.return_to, stamp(attempt.expires_at))
            )

    def take_login_attempt(self, key: Key) -> LoginAttempt | None:
        """The row is deleted by the statement that returns it, so two callbacks racing on one attempt cannot both read it."""
        with self.write() as connection:
            rows = connection.execute(TAKE_LOGIN_ATTEMPT, (key,)).fetchall()
        if not rows:
            return None
        nonce, code_verifier, return_to, expires = rows[0]
        return LoginAttempt(nonce=nonce, code_verifier=code_verifier, return_to=return_to, expires_at=parse_stamp(expires))

    def save_session(self, key: Key, session: Session) -> None:
        row = (key, session.identity.to_json(), stamp(session.created_at), stamp(session.seen_at), stamp(session.expires_at))
        with self.write() as connection:
            connection.execute(INSERT_SESSION, row)

    def load_session(self, key: Key) -> Session | None:
        with self.read() as connection:
            row = connection.execute(LOAD_SESSION, (key,)).fetchone()
        if row is None:
            return None
        identity, created, seen, expires = row
        return Session(
            identity=Identity.from_json(identity),
            created_at=parse_stamp(created),
            seen_at=parse_stamp(seen),
            expires_at=parse_stamp(expires),
        )

    def touch_session(self, key: Key, seen_at: dt.datetime, expires_at: dt.datetime) -> None:
        with self.write() as connection:
            connection.execute(TOUCH_SESSION, (stamp(seen_at), stamp(expires_at), key))

    def delete_session(self, key: Key) -> None:
        with self.write() as connection:
            connection.execute(DELETE_SESSION, (key,))

    def delete_expired(self, now: dt.datetime) -> None:
        with self.write() as connection:
            for statement in DELETE_EXPIRED:
                connection.execute(statement, (stamp(now),))
