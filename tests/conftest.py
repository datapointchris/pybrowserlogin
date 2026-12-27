"""A SQLite database written under one lock and read through query-only connections, as an application holding a write lock keeps one."""

from __future__ import annotations

import contextlib
import itertools
import sqlite3
import threading
from collections.abc import Callable
from collections.abc import Iterator
from pathlib import Path

import pytest

from pybrowserlogin.sqlitestore import SCHEMA
from pybrowserlogin.sqlitestore import SqliteStore


class Database:
    def __init__(self, path: Path, *, schema: bool = True) -> None:
        self.path = path
        self.writing = threading.Lock()
        with contextlib.closing(sqlite3.connect(path)) as connection:
            connection.execute('PRAGMA journal_mode = WAL')
            if schema:
                connection.executescript(SCHEMA)

    @contextlib.contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        with self.writing, contextlib.closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute('BEGIN IMMEDIATE')
            try:
                yield connection
            except BaseException:
                connection.execute('ROLLBACK')
                raise
            connection.execute('COMMIT')

    @contextlib.contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        """A connection that refuses writes, so a store writing through it fails."""
        with contextlib.closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute('PRAGMA query_only = 1')
            yield connection

    def store(self) -> SqliteStore:
        return SqliteStore(write=self.write, read=self.read)


@pytest.fixture
def database(tmp_path: Path) -> Database:
    return Database(tmp_path / 'app.db')


@pytest.fixture
def new_database(tmp_path: Path) -> Callable[..., Database]:
    """Opens a new database file under the test's directory on each call."""
    paths = (tmp_path / f'store-{n}.db' for n in itertools.count())
    return lambda schema=True: Database(next(paths), schema=schema)
