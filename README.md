# pybrowserlogin

OIDC login for the browser front end of a Python web API. The API is a
confidential client of the provider and keeps the session on the server. The
browser holds one opaque cookie, and no token ever reaches JavaScript.

This is the backend-for-frontend pattern of
[RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html), the OAuth best
current practice for browser-based applications. The RFC recommends it above
every other pattern for an application holding personal data, because script
running in the page has no token to steal. It can act only while the page is
open, through the same requests the page makes.

It holds what a general OAuth client leaves to the application:

- the login attempt, bound to the browser that started it
- pushed authorization requests ([RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html)),
  which providers such as Authelia can require of a client
- PKCE with S256
- the [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) issuer check
- the session store, with idle and absolute lifetimes
- the cookie and CSRF policy RFC 10017 sets

It is a library with no command. `httpx2` speaks to the provider, and PyJWT
verifies ID tokens. FastAPI routes come with the `fastapi` extra, and nothing
else imports a web framework.

## Install

```bash
pip install 'pybrowserlogin[fastapi]'   # or: uv add 'pybrowserlogin[fastapi]'
pip install 'pybrowserlogin[fastapi,postgres]'   # with psycopg and its pool, for the PostgreSQL store
```

Python 3.11 or later, and SQLite 3.35 or later for the SQLite store.

## Starting from scratch

An API serving its own single-page front end on one origin mounts three
routes and calls `authenticate` wherever it admits a request from the front
end's script:

```python
import contextlib
import os
import threading

from fastapi import Depends, FastAPI, HTTPException, Request
from pybrowserlogin import Config, Connecting, Identity, NoCSRFHeader, NoSession
from pybrowserlogin.fastapi_routes import router
from pybrowserlogin.sqlitestore import SqliteStore

# database.write and database.read are the application's own: each returns a
# context manager yielding a sqlite3 connection. See "sqlitestore" below.
login = Connecting(
    Config(
        issuer='https://auth.example.com',
        client_id='myapp-web',
        client_secret=os.environ['MYAPP_OIDC_CLIENT_SECRET'],
        redirect_url='https://myapp.example.com/api/auth/callback',
        scopes=('openid', 'profile', 'groups'),
        store=SqliteStore(write=database.write, read=database.read),
    )
)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    stop = threading.Event()
    threading.Thread(target=login.run, args=(stop,), daemon=True, name='browser-login').start()
    yield
    stop.set()


app = FastAPI(lifespan=lifespan)
app.include_router(router(login))  # GET /api/auth/login, GET at redirect_url's path, POST /api/auth/logout


def identity(request: Request) -> Identity:
    try:
        return login.authenticate(request)
    except NoSession:
        raise HTTPException(401) from None  # the front end sends the browser to log in
    except NoCSRFHeader:
        raise HTTPException(403) from None  # a forged request, or a front end missing the header
    except Exception:
        raise HTTPException(503) from None  # the store failed, which says nothing about the browser


@app.get('/api/items')
def items(who: Identity = Depends(identity)) -> list[dict]:
    ...
```

`Connecting` reads nothing from the provider when it is built, so the API
starts while the provider is down. The lifespan starts `run` on a daemon
thread. `run` reads the provider's discovery document, retrying until the
provider answers, and returns once `stop` is set at shutdown. "`Connecting`"
below says what each route answers meanwhile. `Config` checks its fields as it
is built, and raises `ValueError` naming each problem, so a configuration that
can never work still stops the API at start.

`Sessions.new(config)` takes the same `Config` and reads the discovery document
before it returns, raising `ProviderError` where it cannot. A script or a test
that wants that failure at once builds the `Sessions` with it.

`router` serves the callback at `redirect_url`'s path, so the provider's
redirect always reaches it. Mount the router with no prefix, because a prefix
moves the callback off that path. An API whose routes live under a prefix
passes the other two paths whole:
`router(login, login_path='/api/v1/auth/login', logout_path='/api/v1/auth/logout')`.

`authenticate` authenticates a script's request, which carries the CSRF
header. A navigation cannot carry it. So the login and callback routes, the
front end's own files, and every route the browser navigates to are served
without it.

The same holds for anything a page loads by URL rather than by script. An
`<img src>`, a download link, an `EventSource` and a WebSocket upgrade each
send the session cookie without the header, and `authenticate` refuses them
with `NoCSRFHeader`. A resource that needs the session is read with `fetch`,
and the page shows it from there, through `URL.createObjectURL` for an image or
a download.

The front end sends the CSRF header on every request. A read that gets a 401
navigates to the login route with the page it was on. A write that gets a 401
fails where it was made instead. Navigating would leave its caller unsettled,
so the edit would be lost with no notice.

```js
let loggingIn = false

async function api(path, init = {}) {
  const resp = await fetch(path, { ...init, headers: { ...init.headers, 'X-CSRF': '1' } })
  if (resp.status !== 401) return resp
  if ((init.method ?? 'GET').toUpperCase() !== 'GET') {
    throw new Error('Your login has ended, so this change was not saved.')
  }
  if (!loggingIn) {
    loggingIn = true
    const here = location.pathname + location.search + location.hash
    location.assign('/api/auth/login?return_to=' + encodeURIComponent(here))
  }
  return new Promise(() => {}) // the page is leaving, so nothing renders an error
}
```

A page's reads all get the 401 together, and `loggingIn` makes them one
login. A login that completes while the API still answers 401, as with cookies
blocked, would send the browser round the provider forever. So count the login
starts in `sessionStorage`, and fail the read once a third page starts one
inside a minute. Allow two, because the refused callback's link below starts a
second.

The provider needs the API registered as a confidential client:

- redirect URI exactly `redirect_url`
- grant type `authorization_code`, response type `code`
- token endpoint authentication `client_secret_basic`
- PKCE with `S256`
- the scopes in `Config.scopes`

Where the provider supports them, also require pushed authorization requests
for this client, and let a first-party client skip the consent screen.
Otherwise every login asks the user to approve their own application.

## Which name answers which question

| Ask | Name | Reads |
| --- | --- | --- |
| How does a browser log in | `Sessions.login`, then `Sessions.callback` | the provider's discovery document, its pushed request, token, key and userinfo endpoints, and the store |
| Who sent this request | `Sessions.authenticate` | the session cookie, the CSRF header, and the store |
| How does a browser log out | `Sessions.logout` | the session cookie, the CSRF header, and the store |
| How does the API start while the provider is down | `Connecting`, then `Connecting.run` | the provider's discovery document, retried in the background |
| How do the routes reach FastAPI | `pybrowserlogin.fastapi_routes.router` | — |
| How do they reach another framework | `BrowserRequest` in, `Answer` out | — |
| Where do sessions live | `Store`, `pybrowserlogin.postgresstore.PostgresStore`, `pybrowserlogin.sqlitestore.SqliteStore` | PostgreSQL or SQLite, through the application's connections |
| What tables does that need | `pybrowserlogin.postgresstore.SCHEMA`, `pybrowserlogin.sqlitestore.SCHEMA` | — |
| Does a store of my own keep what the sessions need | `pybrowserlogin.storetest.check_store` | the store under test |
| How does an application test its login | `pybrowserlogin.testing.Provider` | nothing outside the test process |

## `login` and `callback` — a code completes one login, in the browser that asked for it

`login` records the attempt in the store under a hash of its OAuth state:

- the nonce the ID token must carry back
- the PKCE verifier
- the `return_to` path

It sets a cookie naming the state and sends the browser to the provider.
Each attempt has its own cookie, so two tabs logging in at once do not
overwrite each other's.

`callback` refuses an answer whose state this browser holds no cookie for. A
code obtained in an attacker's browser therefore cannot log a victim's browser
in to the attacker's account. The attempt is deleted as it is read, so each
code completes one login at most. An attempt that has outlived its lifetime is
refused.

`return_to` must be a path on this site. A full URL, `//host`, a backslash or a
control character is refused before anything is recorded. No login link on
this site can land its follower on another one.

**Pushed authorization requests.** Where the provider's discovery document
advertises a `pushed_authorization_request_endpoint`, `login` posts the
authorization request there, authenticated with the client secret. The
browser's authorization URL then carries only the client ID and the reference
that the provider returned. The provider knows the request came from this
client before any user sees it. Where the document advertises none, the
browser carries the whole request.

**Issuer check.** Where the provider promises RFC 9207 issuer identification,
`callback` refuses an answer naming another issuer, or none. That closes the
mix-up attack, where an answer from one provider is passed off as another's.

**Redemption.** The code is redeemed with the client secret and the PKCE
verifier. The ID token's signature, issuer, audience, expiry and nonce are
checked, against keys read from the provider on each login. The identity is
read from the ID token's claims and then from the userinfo response, so a
claim either one carries is kept. A userinfo response naming another subject is
refused. The identity's `scopes` are the ones the token response lists as
granted. A provider may leave that list out where it granted what was asked,
and the session then holds no scope, rather than the ones the login asked for.
So an API that admits by scope never admits on a grant the provider did not
state.

A new session is created under a new secret, so a cookie planted before the
login names nothing after it. Where the provider shares this site, the browser
also sends the session it held, and that session is deleted.

**A refused answer links onward.** `callback` checks the attempt's cookie
before it reads the attempt. An answer without that cookie is refused, and the
attempt stays usable in the browser that started it. Once the cookie matches,
`callback` clears it and takes the attempt, so a reload after a later refusal
cannot complete the login. The refusal page therefore links to the attempt's
`return_to` path, or to `/` where no attempt was read. The front end there
answers its next 401 by starting a new login. Where the store fails as the
attempt is taken, the cookie stays, and the page asks for a reload, which tries
the take again.

## `authenticate` — one cookie, one header, and nothing a script can read

The session cookie is `__Host-Http-session`:

- `Secure` and `HttpOnly`
- `SameSite=Strict`
- `Path=/`, with no `Domain`

That is what RFC 10017 § 6.1.3.2 asks for. `__Host-` makes the browser refuse
the cookie unless it carries those attributes, so a sibling subdomain cannot
plant or overwrite it. `Http-` makes a browser that knows the prefix refuse it
from script too. Its value is 256 random bits. The store keys the session by
the value's SHA-256, so a copy of the store names no cookie anyone could
present.

**CSRF.** Every request carrying the cookie must also carry `X-CSRF: 1`
(`CSRF_HEADER`, `CSRF_HEADER_VALUE`). A page on another origin cannot add a
custom header without a CORS preflight. An API that answers no preflight
approves none, so the browser never sends the forged request. `SameSite=Strict`
alone falls short when the API shares its site with other applications, as RFC
10017 § 6.1.3.3 notes: a sibling subdomain is same-site, and its requests carry
the cookie. The header is checked before the store is read, so a forged request
costs no query.

**Lifetimes.** A session ends after `idle_timeout` with no request, which
defaults to `DEFAULT_IDLE_TIMEOUT`. It also ends `absolute_timeout` after its
login however busy it is, which defaults to `DEFAULT_ABSOLUTE_TIMEOUT`. Both
are checked against the configuration on every request, so a shortened timeout
reaches sessions already stored. A request moves the idle deadline. The store
is written at most once per `sessions.TOUCH_INTERVAL`, rather than on every
request.

The absolute timeout is what sends a user back to the provider. A user
disabled there keeps a session here until it runs out. Where the provider still
holds its own session, the next login completes without the user doing
anything.

## `logout` — this API's session ends, and the provider's goes on

`logout` deletes the session and clears the cookie, answering 204. Serve it on
POST. It requires the CSRF header like any other request, and raises
`NoCSRFHeader` without it, so a cross-site form cannot log anyone out. The
FastAPI route answers that with 403.

Where the store cannot delete the session, `logout` still clears the cookie and
answers 503. The user asked for this browser to hold no session, which matters
most on a shared machine. The row left behind names a secret no browser holds,
and its timeouts end it.

It does not end the user's session at the provider. Where the provider still
holds one, the next login completes without asking anything. Ending that
session means sending the browser to the provider's own logout page.

## `Connecting` — the API serves while the provider is down, and only the login waits

`Sessions.new` reads the provider's discovery document before it returns. An
API building it at start cannot start while the provider is down or
restarting. Every route goes down with the login, the health route and any
route taking a bearer token among them. Browsers already logged in lose their
pages, although their sessions sit in the API's own store. On Kubernetes the
pod crash-loops, and its restart backoff grows to five minutes, so the API can
stay down past the provider's return.

`Connecting(config)` reads nothing when it is built. `run(stop)` builds the
`Sessions` in the background, retrying after each failure with a wait that
doubles from a second to a minute. It blocks, so the lifespan in "Starting
from scratch" starts it on a daemon thread, and sets `stop` at shutdown.

Until `run` has built the `Sessions`, `login` and `callback` answer a 503 page
with `Retry-After: 30`. A callback leaves its attempt and cookie, so a reload
once the login is ready completes it. After that, both are the `Sessions`'
own.

`authenticate` and `logout` read the store and never the provider, so they
answer as `Sessions`' own do from the start. A browser logged in before the
API restarted keeps its pages through the outage, and can log out. A request
presenting no session is `NoSession` as always, so an API that also takes
bearer tokens answers it with its 401 challenge.

`run` retries the provider alone. `Config` holds a store that is already
built, so a store's own failure at start is the application's to handle.
`SqliteStore` and `PostgresStore` each check their tables when built, and
raise where the database lacks them.

`is_ready` is true once `run` has built the `Sessions`. Keep it out of a
readiness probe where the API serves anything without the login, or a provider
outage takes those routes down with it. `run` logs each failure to the
`pybrowserlogin` logger. A provider that cannot be reached, answers an error
status or answers no JSON object logs at WARNING, because a retry may mend it.
Every other failure logs at ERROR, such as a discovery document naming another
issuer, because only a change to the `Config` or the provider mends it. `run`
logs `browser login ready` at INFO once it gets through.

## Another web framework reaches the same methods through `BrowserRequest` and `Answer`

`Sessions` and `Connecting` import no web framework. Each method takes a
`BrowserRequest`: any object with `query_params`, `cookies` and `headers`
mappings. A Starlette or FastAPI `Request` is one as it stands. `login`,
`callback` and `logout` return an `Answer`: a status, header lines in order,
`Set-Cookie` included, and a body. `pybrowserlogin.fastapi_routes` is the whole adapter for FastAPI, and
an adapter for another framework is the same few lines.

Both are synchronous. An async framework runs its routes in a thread pool, as
FastAPI does for a plain `def`.

## `sqlitestore` — the application's writer, and a pool of readers

SQLite takes one writer at a time, so `SqliteStore` takes two callables, each
returning a context manager that yields a `sqlite3.Connection`. Every write goes
through `write`, whose context manager commits when the block ends without an
exception. The store never commits itself, so an application that already
serializes its writers passes the method it writes through, and the library's
writes queue with its own. `load_session` runs on every request, and reads
through `read`. Open those connections refusing writes:

```python
import contextlib
import sqlite3
import threading

from pybrowserlogin.sqlitestore import SCHEMA, SqliteStore


class Database:
    def __init__(self, path):
        self.path = path
        self.writing = threading.Lock()
        with contextlib.closing(sqlite3.connect(path)) as connection:
            connection.execute('PRAGMA journal_mode = WAL')
            connection.executescript(SCHEMA)  # IF NOT EXISTS, so safe on every open

    @contextlib.contextmanager
    def write(self):
        with self.writing, contextlib.closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute('BEGIN IMMEDIATE')
            try:
                yield connection
            except BaseException:
                connection.execute('ROLLBACK')
                raise
            connection.execute('COMMIT')

    @contextlib.contextmanager
    def read(self):
        with contextlib.closing(sqlite3.connect(self.path, isolation_level=None)) as connection:
            connection.execute('PRAGMA query_only = 1')
            yield connection


database = Database('app.db')
store = SqliteStore(write=database.write, read=database.read)
```

`SCHEMA` creates `browser_login_attempts` and `browser_sessions`. Copy it into
a migration, or run it on every open. `SqliteStore` checks that both
callables reach every column it uses, so a database missing them fails at
startup rather than at the first login. Each time is ISO 8601 text in UTC to
the millisecond, in a column ending `_ts`. Every stamp has the same width, so
comparing two as text compares their times.

`login` deletes expired attempts and sessions each time it runs. A login is
rare, so the tables stay small without the application scheduling anything.

## `postgresstore` — one pool, and the application's transactions

`PostgresStore` takes one callable, returning a context manager that yields a
DB-API connection. psycopg_pool's `ConnectionPool.connection` is one. Its block
commits when it ends without an exception, and rolls back otherwise. The store
never commits itself, so the transaction stays the application's:

```python
import os

from psycopg_pool import ConnectionPool
from pybrowserlogin.postgresstore import SCHEMA, PostgresStore

pool = ConnectionPool(os.environ['DATABASE_URL'], open=True)
with pool.connection() as connection:
    connection.execute(SCHEMA)  # IF NOT EXISTS, so safe on every open
store = PostgresStore(connections=pool.connection)
```

`SCHEMA` creates `browser_login_attempts` and `browser_sessions`, the tables
gobrowserlogin's PostgreSQL store keeps. Copy it into a migration, or run it on
every open. `PostgresStore` checks every column it uses when it is built. A
database missing them raises the driver's own error, such as psycopg's
`UndefinedTable`, with a note naming `SCHEMA`.

The store imports no driver. It writes `%s` placeholders, and passes the
identity to the database as text, so it relies on no driver's JSON adaptation.
The `postgres` extra installs psycopg and its pool. psycopg needs libpq, so add
`psycopg[binary]` where the system has none.

## `storetest` — a store for another database runs the same contract test

When you write a `Store` for another database, run `check_store` from its
test. `SqliteStore` and `PostgresStore` pass the same check:

```python
from pybrowserlogin.storetest import check_store


def test_the_store_keeps_the_contract(tmp_path):
    check_store(lambda: open_an_empty_store(tmp_path))  # a fresh database or schema on each call
```

It raises `AssertionError` naming the first case the store breaks. Each case
opens its own store, and expects it to hold nothing. Times are compared to the
second, which is the precision `Store` asks for.

## `testing` — an application tests its login against a provider in the test process

`pybrowserlogin.testing.Provider` is an OIDC provider that answers through an
`httpx2.MockTransport`, so no socket opens. It refuses what a strict provider
refuses: a request without the client secret, an authorization request with no
PKCE S256 challenge, a browser carrying the whole request where it takes pushed
ones, a code redeemed twice, and a request naming only its HTTP library as its
User-Agent. `Provider.config(store)` is a `Config` for its client, and
`Provider.approve(location)` plays its login page:

```python
from fastapi.testclient import TestClient
from pybrowserlogin import Sessions
from pybrowserlogin.fastapi_routes import router
from pybrowserlogin.testing import Provider


def test_a_browser_logs_in(store):
    provider = Provider()
    app = make_app(router(Sessions.new(provider.config(store))))
    browser = TestClient(app, base_url='https://app.example', follow_redirects=False)  # https: the cookie is Secure

    to_provider = browser.get('/api/auth/login', params={'return_to': '/trips'}).headers['location']
    landed = browser.get(provider.approve(to_provider))
    assert landed.headers['location'] == '/trips'
    assert browser.get('/api/items', headers={'X-CSRF': '1'}).status_code == 200
```

`approve(location)` answers naming this provider as the issuer. Pass
`issuer=None` to name no issuer, or any other `issuer` to name that one, to
test the mix-up refusal. `Provider(push=False)` advertises no pushed request
endpoint, as some development providers do.

## What it deliberately does not do

It keeps no tokens. The session holds the identity the provider stated at
login, and the access token is dropped once the userinfo response is read. An
API answering its own front end needs nothing else, and a refresh token kept at
rest is a credential nobody uses. The cost is that a user disabled at the
provider keeps a session here until its absolute timeout. An API that calls
another API on the user's behalf needs the tokens, and that is the requirement
that would add them.

It does not do RP-initiated, front-channel or back-channel logout. It does not
do DPoP or mTLS-bound tokens either. Each needs the tokens it does not keep, or
a provider capability not every provider has.

It is not a general OIDC client. [Authlib](https://authlib.org/) is one.

The Go library [gobrowserlogin](https://github.com/datapointchris/gobrowserlogin)
holds the same design for a Go web API, and its SQLite and PostgreSQL stores keep the same tables.
