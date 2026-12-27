"""Exceptions raised by pybrowserlogin.

`NoSession` and `NoCSRFHeader` are what `authenticate` says about the browser,
on a `Sessions` or a `Connecting`, and they need different answers. A 401
sends the front end to log in, and a 403 marks a forged request or a front end
missing the header. Any other exception from `authenticate` is the store
failing, which says nothing about the browser.
"""

from __future__ import annotations


class BrowserLoginError(Exception):
    """Base class for what `Sessions` and `Connecting` raise about a browser or the provider.

    That is `NoSession`, `NoCSRFHeader` and `ProviderError`. A `Config` that
    cannot work raises `ValueError`. A store's own failure passes through as
    the store raised it: `SqliteStore`'s as a `sqlite3` error, and
    `PostgresStore`'s as its driver's.
    """


class NoSession(BrowserLoginError):
    """The request carries no session cookie, or one naming no live session.

    The API answers 401, and the front end sends the browser to the login route.
    """


class NoCSRFHeader(BrowserLoginError):
    """The request carries the session cookie without `CSRF_HEADER`.

    The API answers 403. A front end that sends the header on every request
    never sees this, so it marks a forged request or a front end missing the
    header.
    """


class ProviderError(BrowserLoginError):
    """The provider could not be read, refused a request, or rules this client out.

    `Sessions.new` raises it where discovery fails, and `Connecting.run` retries
    after it. A login that meets it shows the browser a refusal page and logs
    the reason.
    """
