"""Completing a login: the browser binding, the RFC 9207 issuer check, redemption, and ID token verification."""

from __future__ import annotations

import datetime as dt
import hmac
import logging
from collections.abc import Mapping
from typing import Any

import jwt

from .browser import ATTEMPT_LIFETIME
from .browser import SESSION_COOKIE
from .browser import Answer
from .browser import BrowserRequest
from .browser import attempt_cookie_name
from .browser import clear_cookie
from .browser import redirect
from .browser import refusal
from .browser import set_cookie
from .config import Config
from .errors import ProviderError
from .login import new_secret
from .provider import ProviderConnection
from .provider import ProviderMetadata
from .store import Identity
from .store import LoginAttempt
from .store import Session
from .store import key_of

log = logging.getLogger(__name__)

# How far the API's clock may sit from the provider's when an ID token's times are checked.
CLOCK_SKEW = dt.timedelta(minutes=1)


def complete_login(
    config: Config, metadata: ProviderMetadata, connection: ProviderConnection, now: dt.datetime, request: BrowserRequest
) -> Answer:
    """Complete the login the provider's answer names, in the browser that started it.

    An answer whose state this browser holds no cookie for is refused before the
    attempt is read, so a forged callback leaves the attempt usable in the
    browser that started it. Once the cookie matches, the cookie is cleared and
    the attempt taken, so a reload after a later refusal cannot complete the
    login. The refusal page then links to the attempt's `return_to` path, or to
    / where no attempt was read. Where the store fails the take, the cookie
    stays, and the page asks for a reload instead.
    """
    query = request.query_params
    again = '/'

    state = query.get('state', '')
    if not state:
        log.warning('login refused: the callback carries no state')
        return refusal(400, "The login server's answer is incomplete.", again)
    name = attempt_cookie_name(state)
    if not hmac.compare_digest(request.cookies.get(name, '').encode(), state.encode()):
        log.warning('login refused: the browser holds no cookie for this state')
        minutes = int(ATTEMPT_LIFETIME.total_seconds() // 60)
        return refusal(400, f'This login was not started in this browser, or took longer than {minutes} minutes.', again)
    cleared = clear_cookie(name, 'Lax')

    try:
        attempt = config.store.take_login_attempt(key_of(state))
    except Exception:
        # The attempt may still be in the store, so the cookie stays and a
        # reload of this page tries the take again.
        log.exception('could not read a login attempt')
        return refusal(503, 'The login could not be completed just now. Reload this page to try again.', '')
    if attempt is None:
        log.warning('login refused: the attempt was already used or has expired')
        return refusal(400, 'This login was already completed or has expired.', again, cleared)
    again = attempt.return_to
    if now >= attempt.expires_at:
        log.warning('login refused: the attempt expired')
        return refusal(400, 'This login took too long.', again, cleared)

    # RFC 9207: an answer from a provider other than the one this attempt was
    # sent to is a mix-up attack, whatever else it carries.
    issuer = query.get('iss', '')
    if (issuer or metadata.issuer_parameter) and issuer != config.issuer:
        log.warning(f'login refused: the answer names another issuer, {issuer!r}')
        return refusal(400, "The answer did not come from this site's login server.", again, cleared)
    if error := query.get('error', ''):
        log.warning(f'login refused by the provider: {error} {query.get("error_description", "")}')
        status = 403 if error == 'access_denied' else 502
        return refusal(status, f'The login server refused the login ({error}).', again, cleared)
    code = query.get('code', '')
    if not code:
        log.warning('login refused: the callback carries no code')
        return refusal(400, "The login server's answer is incomplete.", again, cleared)

    try:
        identity = redeem(config, metadata, connection, code, attempt)
    except ProviderError as error:
        log.error(f'login refused: {error}')
        return refusal(502, 'The login could not be completed with the login server.', again, cleared)

    # Where the provider shares this site, the browser also sends the session
    # it held. A login replaces it.
    if held := request.cookies.get(SESSION_COOKIE, ''):
        try:
            config.store.delete_session(key_of(held))
        except Exception as error:
            log.warning(f'could not delete the session a login replaced: {error!r}')
    # A new secret, so a cookie planted before the login names nothing after it.
    secret = new_secret()
    session = Session(identity=identity, created_at=now, seen_at=now, expires_at=config.session_expires_at(now, now))
    try:
        config.store.save_session(key_of(secret), session)
    except Exception:
        log.exception('could not record a session')
        return refusal(503, 'The login could not be completed.', again, cleared)
    return redirect(
        attempt.return_to,
        cleared,
        set_cookie(SESSION_COOKIE, secret, config.absolute_timeout, 'Strict'),
        # The callback's URL carries the code, which no later request needs to
        # name as its referrer.
        ('Referrer-Policy', 'no-referrer'),
    )


def redeem(config: Config, metadata: ProviderMetadata, connection: ProviderConnection, code: str, attempt: LoginAttempt) -> Identity:
    """Exchange the code for tokens, and return who they say logged in. No token outlives this call."""
    token = connection.post_form(
        metadata.token_endpoint,
        {'grant_type': 'authorization_code', 'code': code, 'redirect_uri': config.redirect_url, 'code_verifier': attempt.code_verifier},
    )
    raw = token.get('id_token')
    if not isinstance(raw, str) or not raw:
        raise ProviderError('the token response carries no ID token')
    claims = verified_claims(config, metadata, connection, raw)
    if not hmac.compare_digest(str(claims.get('nonce', '')).encode(), attempt.nonce.encode()):
        raise ProviderError("the ID token carries another login's nonce")
    subject = claims.get('sub')
    if not isinstance(subject, str) or not subject:
        raise ProviderError('the ID token names no subject')

    stated = dict(claims)
    if metadata.userinfo_endpoint:
        access_token = token.get('access_token')
        if not isinstance(access_token, str) or not access_token:
            raise ProviderError('the token response carries no access token for userinfo')
        info = connection.read_json(metadata.userinfo_endpoint, access_token=access_token)
        # OIDC Core § 5.3.4: a userinfo response for another subject is someone
        # else's, and none of it may be used.
        if info.get('sub') != subject:
            raise ProviderError(f'userinfo names subject {info.get("sub")!r} where the ID token names {subject!r}')
        stated.update(info)

    scope = token.get('scope')
    return Identity(
        subject=subject,
        username=text_claim(stated, 'preferred_username'),
        name=text_claim(stated, 'name'),
        groups=texts_claim(stated, 'groups'),
        scopes=tuple(scope.split()) if isinstance(scope, str) else (),
    )


def verified_claims(config: Config, metadata: ProviderMetadata, connection: ProviderConnection, raw: str) -> dict[str, Any]:
    """The ID token's claims, once its signature, issuer, audience and expiry check out.

    The provider's keys are read on each login rather than held. A login is
    rare, and a key the provider rotated in is then never missed.
    """
    try:
        header = jwt.get_unverified_header(raw)
        algorithm = header.get('alg')
        if algorithm not in metadata.signing_algorithms:
            raise ProviderError(f'the ID token is signed with {algorithm!r}, which the provider does not advertise')
        keys = jwt.PyJWKSet.from_dict(connection.read_json(metadata.jwks_uri)).keys
        kid = header.get('kid')
        matching = [key for key in keys if key.key_id == kid] if kid else keys
        if len(matching) != 1:
            raise ProviderError(f'the provider publishes {len(matching)} keys for the ID token, kid {kid!r}')
        return jwt.decode(
            raw,
            matching[0].key,
            algorithms=[algorithm],
            audience=config.client_id,
            issuer=config.issuer,
            leeway=CLOCK_SKEW,
            options={'require': ['exp', 'iat', 'iss', 'aud', 'sub']},
        )
    except jwt.PyJWTError as error:
        raise ProviderError(f'the ID token does not verify: {error}') from error


def text_claim(claims: Mapping[str, Any], name: str) -> str:
    """A claim the identity keeps as text. A claim the provider shapes otherwise is dropped, rather than failing the login."""
    value = claims.get(name)
    return value if isinstance(value, str) else ''


def texts_claim(claims: Mapping[str, Any], name: str) -> tuple[str, ...]:
    """A claim the identity keeps as a list of text, shaped as `text_claim` keeps one."""
    value = claims.get(name)
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, str))
