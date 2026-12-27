"""What passes between the browser and the library: the request read, the answer written, and the cookie policy.

No web framework is imported here. `BrowserRequest` is the three mappings a
request carries, which a Starlette or FastAPI `Request` already is, and
`Answer` is a status, header lines and a body that any framework can write.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal
from typing import Protocol

CSRF_HEADER = 'X-CSRF'
"""The header every request carrying the session cookie sends, with the value `CSRF_HEADER_VALUE`.

A page on another origin cannot add a custom header without a CORS preflight,
and an API that answers no preflight approves none, so the browser never sends
the forged request. That holds for a sibling subdomain too, which is same-site
and so passes SameSite. RFC 10017 § 6.1.3.3 leaves the name to the application.
"""

CSRF_HEADER_VALUE = '1'

RETURN_TO_PARAMETER = 'return_to'
"""The login route's query parameter naming where the browser goes once the login completes: a path on this site."""

# __Host- makes the browser refuse the cookie unless it is Secure, has Path=/
# and names no Domain, so a sibling subdomain cannot plant or overwrite it.
# Http- makes a browser that knows the prefix refuse it from script as well.
SESSION_COOKIE = '__Host-Http-session'

# Each attempt has its own cookie, so two tabs logging in at once do not
# overwrite each other's.
ATTEMPT_COOKIE_PREFIX = '__Host-Http-login-'

ATTEMPT_LIFETIME = dt.timedelta(minutes=10)

SameSite = Literal['Lax', 'Strict']


class BrowserRequest(Protocol):
    """The parts of a browser's request this library reads. A Starlette or FastAPI `Request` is one as it stands.

    `headers` is read without regard to case.
    """

    @property
    def query_params(self) -> Mapping[str, str]: ...

    @property
    def cookies(self) -> Mapping[str, str]: ...

    @property
    def headers(self) -> Mapping[str, str]: ...


@dataclass(frozen=True)
class Answer:
    """What the API answers a browser with, for its web framework to write.

    `headers` holds each header line in order, `Set-Cookie` lines included,
    because one answer can set or clear several cookies.
    """

    status: int
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b''

    def header(self, name: str) -> str:
        """The first value of the header `name`, or ''."""
        wanted = name.lower()
        return next((value for key, value in self.headers if key.lower() == wanted), '')


def header_value(headers: Mapping[str, str], name: str) -> str:
    """The value of the header `name`, whatever case `headers` keeps it in, or ''."""
    if (value := headers.get(name)) is not None:
        return value
    wanted = name.lower()
    return next((value for key, value in headers.items() if key.lower() == wanted), '')


def attempt_cookie_name(state: str) -> str:
    """The cookie binding the attempt with this state to its browser. It names a hash of the state, so the name never equals the value."""
    return ATTEMPT_COOKIE_PREFIX + hashlib.sha256(state.encode()).hexdigest()[:16]


def set_cookie(name: str, value: str, max_age: dt.timedelta, same_site: SameSite) -> tuple[str, str]:
    """A `Set-Cookie` line meeting the `__Host-` prefix's requirements."""
    return ('Set-Cookie', f'{name}={value}; Path=/; Max-Age={int(max_age.total_seconds())}; Secure; HttpOnly; SameSite={same_site}')


def clear_cookie(name: str, same_site: SameSite) -> tuple[str, str]:
    """A `Set-Cookie` line deleting a cookie. It carries the cookie's attributes, or a browser enforcing the prefix refuses it."""
    return ('Set-Cookie', f'{name}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite={same_site}')


def redirect(location: str, *lines: tuple[str, str]) -> Answer:
    """A 303 to `location` that no cache keeps, carrying `lines` as well."""
    return Answer(303, (('Location', location), ('Cache-Control', 'no-store'), *lines))


REFUSAL_PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Login</title>
<p>{sentence}{link}</p>
</html>
"""


def refusal(status: int, sentence: str, again: str, *lines: tuple[str, str]) -> Answer:
    """The page a navigation the library could not complete lands on.

    The browser shows it, so it says what happened and how to go on. The reason
    goes to the log instead. `again` is the path its link opens, where a reload
    of this page would not work. Empty writes no link.
    """
    link = f' <a href="{html.escape(again)}">Start again</a>.' if again else ''
    body = REFUSAL_PAGE.format(sentence=html.escape(sentence), link=link).encode()
    headers = (
        ('Content-Type', 'text/html; charset=utf-8'),
        ('X-Content-Type-Options', 'nosniff'),
        ('Content-Security-Policy', "default-src 'none'"),
        ('Cache-Control', 'no-store'),
        # The callback's URL carries the code, which the link must not send on.
        ('Referrer-Policy', 'no-referrer'),
        *lines,
    )
    return Answer(status, headers, body)
