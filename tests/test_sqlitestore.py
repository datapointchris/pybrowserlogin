"""SqliteStore keeps the store contract, and refuses a database without its tables at startup."""

from __future__ import annotations

import sqlite3

import pytest

from pybrowserlogin.sqlitestore import SqliteStore
from pybrowserlogin.storetest import check_store


def test_the_sqlite_store_keeps_the_contract(new_database) -> None:
    bare = new_database(schema=False)
    with pytest.raises(sqlite3.OperationalError, match='SCHEMA'):
        SqliteStore(write=bare.write, read=bare.read)

    check_store(lambda: new_database().store())
