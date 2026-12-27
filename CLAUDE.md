# pybrowserlogin — Claude Code instructions

A public Python library, not a server. There is no entry point; it ships to
PyPI and is imported by Python web APIs that serve their own single-page front
end on one origin, and log its users in through an OIDC provider.

Written to be used by strangers. Treat the public API, the README and the
docstrings as the product. A change that suits one known consumer is not right
for that reason alone.

It is the Python sibling of gobrowserlogin, and shares its design and
conventions rather than its code. A behavior changed here is checked against
gobrowserlogin first.

## Layout

Every module sits under `src/pybrowserlogin/`, and the tests under `tests/`.

| Path | Holds |
| --- | --- |
| `__init__.py` | The public names, as `__all__` lists them |
| `errors.py` | `BrowserLoginError`, `NoSession`, `NoCSRFHeader`, `ProviderError` |
| `config.py` | `Config`, its defaults and its validation |
| `provider.py` | `ProviderConnection`, the one door to the provider, discovery, and `ProviderUnavailable` |
| `browser.py` | `BrowserRequest`, `Answer`, the cookie policy, the refusal page |
| `sessions.py` | `Sessions`: `new`, `login`, `callback`, `authenticate`, `logout`, and the store-only `authenticate_from_store` and `logout_from_store` |
| `connecting.py` | `Connecting`: `run` builds the `Sessions` in the background, and only `login` and `callback` wait for it |
| `login.py` | The attempt cookie, PKCE S256, the pushed request, `return_to` checking |
| `callback.py` | The browser binding, the RFC 9207 issuer check, redemption, ID token verification |
| `store.py` | `Store`, `Key`, `Session`, `LoginAttempt`, `Identity` |
| `sqlitestore.py` | `SqliteStore` on the caller's write and read callables, and `SCHEMA` |
| `storetest.py` | `check_store`, the contract every `Store` passes, exported for stores in other packages |
| `fastapi_routes.py` | `router`: login, callback and logout as FastAPI routes. The only module importing FastAPI |
| `testing.py` | `Provider`: an in-process provider refusing what a strict one refuses, exported for adopters' tests |

## Constraints that must not regress

- **No token reaches the browser, and none is kept.** The session holds the
  identity alone. Adding token storage is a design change with a README
  section to rewrite, not a field to add.
- **The callback checks the attempt cookie before it takes the attempt.** A
  forged callback, carrying another browser's state, must not consume the
  attempt it names.
  `test_a_browser_logs_in_logs_out_and_a_forged_callback_takes_no_attempt`
  completes the attacker's login after the victim's refusal, and fails
  otherwise.
- **Each attempt has its own cookie.** One shared name makes the second tab's
  login overwrite the first's. `test_two_tabs_logging_in_at_once_stay_apart`
  fails on that.
- **The CSRF header is checked before the store is read**, so a forged request
  costs no query. `logout` checks it too and does nothing without it.
  `test_the_csrf_header_is_checked_before_the_store_is_read` holds the order.
- **Every cookie keeps the `__Host-` requirements**: `Secure`, `Path=/`, no
  `Domain`. A deletion carries them as well, or a browser enforcing the prefix
  ignores it and the cookie survives logout.
- **The timeouts are checked against `Config` on every request**, never against
  the stored `expires_at` alone. That field exists so a store can delete rows,
  and it holds whatever the configuration was at the last write.
- **Every request to the provider goes through `ProviderConnection.send`.** It
  sets the timeout, the User-Agent and the refusal to follow a redirect on the
  request itself, so a client the caller passes carries them too. PyJWT never
  fetches keys itself.
- **`authenticate` and `logout` never wait on the provider.** Both read the
  store alone, through `authenticate_from_store` and `logout_from_store`,
  which `Sessions` and `Connecting` both call. A browser logged in before a
  restart keeps its pages through a provider outage, and can log out.
  `test_an_api_restarted_while_its_provider_is_down_refuses_only_the_login`
  fails otherwise.
- **`Connecting.login` and `callback` each read `sessions` once, into a
  local.** `run` publishes the `Sessions` in one assignment, so a request that
  found it absent never calls into it, and one that found it calls into a
  whole one.
- **The SQLite store never commits.** The caller's `write` context manager owns
  the transaction. A `commit()` here would end an application's
  `BEGIN IMMEDIATE` early, and its own `COMMIT` would then fail.
- **FastAPI stays confined to `fastapi_routes.py`,** installed through the
  `fastapi` extra. `cross-platform.yml` imports every other module without it.
- **The floor is Python 3.11.** CI tests it.
- **Each dependency earns its place.** This is the credential path. `httpx2`
  speaks to the provider. `pyjwt[crypto]` verifies ID tokens, and its
  `cryptography` signs them in `testing.py`. Both reach the network only
  through `Config.http_client`.

## Where it differs from gobrowserlogin

- `Sessions` takes a `BrowserRequest` and returns an `Answer`, rather than
  writing a response, because Python's web frameworks share no request type.
  A Starlette `Request` is a `BrowserRequest` as it stands.
- A store returns None for a key it does not hold, where gobrowserlogin
  returns `ErrNotFound`.
- The library logs through the `pybrowserlogin` logger, and `Config` takes no logger.
- The ID token's keys are read on each login rather than cached, and every
  request sets its own timeout, so no client is refused for lacking one.
- `Connecting` takes no `open_store`. `Config` holds a store that is already
  built, so `run` retries the provider alone.
- Before `run` gets through, `Connecting.authenticate` and `logout` answer
  from the store, where gobrowserlogin returns `ErrNotReady`. gobrowserlogin
  opens its store inside `Run`, so it has none to read before then. There is
  no `NotReady`.
- `run` takes a `threading.Event` to stop on, where gobrowserlogin's `Run`
  takes a context, and `is_ready` is a bool where `Ready` is an error.
- `run` logs at WARNING only for `ProviderUnavailable`, and at ERROR for every
  other failure, as goapiauth's `Connecting.Run` does. `ProviderConnection.send`
  raises it for a provider that cannot be reached, answers an error status
  with no OAuth error, or answers no JSON object. gobrowserlogin marks the
  opposite case, and logs at ERROR only for a provider refusing
  `client_secret_basic`.
- `testing.Provider` ships in the package, where gobrowserlogin keeps its
  provider in a test file no adopter can import.
- When the store fails as the callback takes the attempt, the attempt cookie
  stays, so a reload can still finish the login. gobrowserlogin clears the
  cookie before the take, and loses that login.

## The tests run by hand before a commit

The commit hooks lint and type-check but run no tests. Run `uv run pytest`
before committing. CI runs the suite on every pull request.
