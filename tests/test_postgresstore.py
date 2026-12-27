"""PostgresStore keeps the store contract, and refuses a database without its tables at startup.

The server is the one TEST_DATABASE_URL names, whose user can create
databases, or a PostgreSQL container the test starts where it is unset.
"""

from __future__ import annotations

import contextlib
import os
import uuid
from collections.abc import Callable
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg_pool import ConnectionPool
from testcontainers.community.postgres import PostgresContainer

from pybrowserlogin.postgresstore import SCHEMA
from pybrowserlogin.postgresstore import PostgresStore
from pybrowserlogin.storetest import check_store


@pytest.fixture(scope='module')
def server() -> Iterator[str]:
    if url := os.environ.get('TEST_DATABASE_URL'):
        yield url
        return
    with PostgresContainer('postgres:16-alpine', username='app', password='app', dbname='app', driver=None) as container:
        yield container.get_connection_url()


@pytest.fixture
def new_pool(server: str) -> Iterator[Callable[..., ConnectionPool]]:
    """Creates a database for this test alone on each call, and drops each once the test ends."""
    with psycopg.connect(server, autocommit=True) as admin, contextlib.ExitStack() as cleanup:

        def new(*, schema: bool = True) -> ConnectionPool:
            name = f'store_test_{uuid.uuid4().hex}'
            admin.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(name)))
            cleanup.callback(admin.execute, sql.SQL('DROP DATABASE {} WITH (FORCE)').format(sql.Identifier(name)))
            pool = cleanup.enter_context(ConnectionPool(make_conninfo(server, dbname=name), min_size=1, open=False))
            if schema:
                with pool.connection() as connection:
                    connection.execute(SCHEMA)
            return pool

        yield new


def test_the_postgres_store_keeps_the_contract(new_pool: Callable[..., ConnectionPool]) -> None:
    with pytest.raises(psycopg.errors.UndefinedTable):
        PostgresStore(connections=new_pool(schema=False).connection)

    check_store(lambda: PostgresStore(connections=new_pool().connection))
