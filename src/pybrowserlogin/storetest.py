"""The contract every `Store` keeps, for a store written for another database to run from its own test.

`SqliteStore` passes it, and so does a store of your own once its test reads:

    from pybrowserlogin.storetest import check_store


    def test_the_store_keeps_the_contract(tmp_path):
        check_store(lambda: open_an_empty_store(tmp_path))

`check_store` calls `new_store` once for each case and expects a store holding
nothing, so a store that keeps rows between calls needs a fresh database or
schema for each. Times are compared to the second. `Sessions` counts every
timeout in minutes, so a store that keeps times to the second keeps what it
needs.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable

from .store import Identity
from .store import Key
from .store import LoginAttempt
from .store import Session
from .store import Store

LIVE = Key(bytes([1]) * 32)
ENDED = Key(bytes([2]) * 32)


def check_store(new_store: Callable[[], Store]) -> None:
    """Run every case against a store `new_store` opens, raising `AssertionError` at the first the store breaks."""
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    for case in (a_login_attempt_is_taken_once, a_session_is_kept_touched_and_deleted, expired_rows_go_and_live_ones_stay):
        try:
            case(new_store(), now)
        except AssertionError as error:
            raise AssertionError(f'{case.__name__.replace("_", " ")}: {error}') from error


def a_login_attempt_is_taken_once(store: Store, now: dt.datetime) -> None:
    attempt = LoginAttempt(nonce='n', code_verifier='v', return_to='/trips', expires_at=now + dt.timedelta(minutes=1))
    store.save_login_attempt(LIVE, attempt)
    if (taken := store.take_login_attempt(LIVE)) != attempt:
        raise AssertionError(f'took {taken!r}, where {attempt!r} was saved')
    if (again := store.take_login_attempt(LIVE)) is not None:
        raise AssertionError(f'a second take returned {again!r}')


def a_session_is_kept_touched_and_deleted(store: Store, now: dt.datetime) -> None:
    identity = Identity(subject='user-1', username='alice', name='Alice', groups=('admins',), scopes=('openid', 'profile'))
    store.save_session(LIVE, Session(identity=identity, created_at=now, seen_at=now, expires_at=now + dt.timedelta(hours=1)))
    later = now + dt.timedelta(minutes=1)
    store.touch_session(LIVE, later, later + dt.timedelta(hours=1))
    wanted = Session(identity=identity, created_at=now, seen_at=later, expires_at=later + dt.timedelta(hours=1))
    if (loaded := store.load_session(LIVE)) != wanted:
        raise AssertionError(f'loaded {loaded!r}, where {wanted!r} was saved and touched')
    store.delete_session(LIVE)
    if (deleted := store.load_session(LIVE)) is not None:
        raise AssertionError(f'a deleted session loaded as {deleted!r}')
    store.touch_session(LIVE, later, later)
    store.delete_session(LIVE)


def expired_rows_go_and_live_ones_stay(store: Store, now: dt.datetime) -> None:
    for key, expires_at in ((LIVE, now + dt.timedelta(minutes=1)), (ENDED, now)):
        store.save_login_attempt(key, LoginAttempt(nonce='', code_verifier='', return_to='/', expires_at=expires_at))
        store.save_session(key, Session(identity=Identity(subject='user-1'), created_at=now, seen_at=now, expires_at=expires_at))
    store.delete_expired(now)
    if store.load_session(ENDED) is not None:
        raise AssertionError('an expired session outlived delete_expired')
    if store.take_login_attempt(ENDED) is not None:
        raise AssertionError('an expired attempt outlived delete_expired')
    if store.load_session(LIVE) is None:
        raise AssertionError('a live session went with the expired ones')
    if store.take_login_attempt(LIVE) is None:
        raise AssertionError('a live attempt went with the expired ones')
