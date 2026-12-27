"""Starting a login: the attempt and its cookie, PKCE S256, the pushed request, and `return_to` checking."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import logging
import secrets
from collections.abc import Mapping
from urllib.parse import urlencode
from urllib.parse import urlsplit

from .browser import ATTEMPT_LIFETIME
from .browser import RETURN_TO_PARAMETER
from .browser import Answer
from .browser import BrowserRequest
from .browser import attempt_cookie_name
from .browser import redirect
from .browser import refusal
from .browser import set_cookie
from .config import Config
from .errors import ProviderError
from .provider import ProviderConnection
from .provider import ProviderMetadata
from .store import LoginAttempt
from .store import key_of

log = logging.getLogger(__name__)


def start_login(
    config: Config, metadata: ProviderMetadata, connection: ProviderConnection, now: dt.datetime, request: BrowserRequest
) -> Answer:
    """Record a login attempt, bind it to this browser with a cookie, and send the browser to the provider."""
    try:
        return_to = local_path(request.query_params.get(RETURN_TO_PARAMETER, ''))
    except ValueError as error:
        return refusal(400, str(error), '')

    # Expired rows are deleted here rather than on a timer. A login is rare, so
    # the store stays small without the caller running anything.
    try:
        config.store.delete_expired(now)
    except Exception as error:
        log.warning(f'could not delete expired login attempts and sessions: {error!r}')

    state, nonce, verifier = new_secret(), new_secret(), new_secret()
    attempt = LoginAttempt(nonce=nonce, code_verifier=verifier, return_to=return_to, expires_at=now + ATTEMPT_LIFETIME)
    try:
        config.store.save_login_attempt(key_of(state), attempt)
    except Exception:
        log.exception('could not record a login attempt')
        return refusal(503, 'The login could not start. Reload the page to try again.', '')

    try:
        target = authorization_url(config, metadata, connection, state, nonce, verifier)
    except ProviderError as error:
        log.error(f'could not start a login at the provider: {error}')
        return refusal(502, 'The login server did not accept the login. Reload the page to try again.', '')
    return redirect(target, set_cookie(attempt_cookie_name(state), state, ATTEMPT_LIFETIME, 'Lax'))


def authorization_url(
    config: Config, metadata: ProviderMetadata, connection: ProviderConnection, state: str, nonce: str, verifier: str
) -> str:
    """Where the browser goes to log in: a reference to a pushed request where the provider takes them, the whole request otherwise.

    A pushed request travels to the provider directly, authenticated with the
    client secret. The browser's URL then carries only the client ID and the
    reference, so the provider knows the request came from this client before
    any user sees it.
    """
    request = {
        'response_type': 'code',
        'client_id': config.client_id,
        'redirect_uri': config.redirect_url,
        'scope': ' '.join(config.scopes),
        'state': state,
        'nonce': nonce,
        'code_challenge': s256_challenge(verifier),
        'code_challenge_method': 'S256',
    }
    if not metadata.push_endpoint:
        return with_query(metadata.authorization_endpoint, request)
    pushed = connection.post_form(metadata.push_endpoint, request)
    request_uri = pushed.get('request_uri')
    if not isinstance(request_uri, str) or not request_uri:
        raise ProviderError('the pushed authorization response carries no request_uri')
    return with_query(metadata.authorization_endpoint, {'client_id': config.client_id, 'request_uri': request_uri})


def s256_challenge(verifier: str) -> str:
    """RFC 7636's S256 code challenge: the verifier's SHA-256, base64url-encoded without padding."""
    digest = hashlib.sha256(verifier.encode('ascii')).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


def with_query(endpoint: str, parameters: Mapping[str, str]) -> str:
    separator = '&' if '?' in endpoint else '?'
    return endpoint + separator + urlencode(parameters)


def new_secret() -> str:
    """256 random bits as URL-safe text, for a state, a nonce, a PKCE verifier or a session."""
    return secrets.token_urlsafe(32)


def local_path(raw: str) -> str:
    """`raw` where it is a path on this site, and '/' where it is empty.

    Anything a browser could resolve to another host is refused, so no login
    link on this site can land its follower on another one.
    """
    if not raw:
        return '/'
    refused = ValueError(f'{RETURN_TO_PARAMETER} must be a path on this site, beginning with a single /')
    # A browser reads a backslash as a slash, so /\host is //host to it. It also
    # reads ///host as //host.
    if not raw.startswith('/') or raw.startswith('//') or '\\' in raw:
        raise refused
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise refused
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc:
        raise refused
    return raw
