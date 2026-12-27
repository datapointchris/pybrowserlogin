"""An OIDC provider inside the test process, for an application's tests of its login.

It answers through an `httpx2.MockTransport`, so no socket opens, and refuses
what a strict production provider refuses:

- a token or pushed request without this client's secret, sent as HTTP Basic
- an authorization request without a PKCE S256 challenge, or one the token
  request's verifier does not prove
- a browser carrying the whole authorization request, where the provider takes
  pushed ones
- a code redeemed twice, or with another redirect URI
- a request naming no User-Agent, or only its HTTP library's, as a bot filter
  in front of a provider does

    from fastapi.testclient import TestClient
    from pybrowserlogin import Sessions
    from pybrowserlogin.testing import Provider

    provider = Provider()
    sessions = Sessions.new(provider.config(store))
    browser = TestClient(app, base_url='https://app.example', follow_redirects=False)

    to_provider = browser.get('/api/auth/login').headers['location']
    browser.get(provider.approve(to_provider))  # the callback sets the session cookie

The browser's base URL is https, because the session cookie is Secure.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import secrets
import threading
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl
from urllib.parse import unquote_plus
from urllib.parse import urlencode
from urllib.parse import urlsplit

import httpx2
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from .config import Config
from .store import Store

ISSUER = 'https://provider.test'
CLIENT_ID = 'app-web'
# The slash and plus are form-encoded inside Basic auth, which a client
# skipping RFC 6749 § 2.3.1's encoding gets wrong.
CLIENT_SECRET = 's3cret/with+chars'
REDIRECT_URL = 'https://app.example/api/auth/callback'
SIGNING_KEY_ID = 'test'


class Refused(AssertionError):
    """The provider refused the browser's authorization request, where a real one would show its error page."""


@functools.cache
def signing_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class Provider:
    """An OIDC provider for one confidential client, answering through `http_client()`.

    `push` makes it advertise and require pushed authorization requests.
    `granted_scope` is the scope its token response lists, and None leaves the
    parameter out, as RFC 6749 § 5.1 allows where the grant is the request.
    `claims` is what its userinfo endpoint answers beside the subject.
    """

    issuer = ISSUER

    def __init__(
        self,
        *,
        client_id: str = CLIENT_ID,
        client_secret: str = CLIENT_SECRET,
        redirect_url: str = REDIRECT_URL,
        push: bool = True,
        subject: str = 'user-1',
        claims: Mapping[str, Any] | None = None,
        granted_scope: str | None = 'openid profile groups',
    ) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_url = redirect_url
        self.push = push
        self.subject = subject
        self.claims = dict(claims if claims is not None else {'preferred_username': 'alice', 'name': 'Alice', 'groups': ['admins']})
        self.granted_scope = granted_scope
        self.mutex = threading.Lock()
        self.pushed: dict[str, dict[str, str]] = {}
        self.grants: dict[str, dict[str, str]] = {}
        self.access_tokens: set[str] = set()

    def http_client(self) -> httpx2.Client:
        """A client whose every request reaches this provider."""
        return httpx2.Client(transport=httpx2.MockTransport(self.respond))

    def config(self, store: Store, **fields: Any) -> Config:
        """A `Config` for this provider's client, keeping `store`. `fields` replace any other field."""
        values: dict[str, Any] = {
            'issuer': self.issuer,
            'client_id': self.client_id,
            'client_secret': self.client_secret,
            'redirect_url': self.redirect_url,
            'scopes': ('openid', 'profile', 'groups'),
            'store': store,
            'http_client': self.http_client(),
            **fields,
        }
        return Config(**values)

    def approve(self, location: str, issuer: str | None = ISSUER) -> str:
        """Play the provider's login page: read the request the browser was sent with, and return the callback URL it is sent back to.

        `issuer` is the `iss` parameter the answer names, and None leaves it
        out. Raises `Refused` for a request this provider would not show its
        login page for.
        """
        parts = urlsplit(location)
        if f'{parts.scheme}://{parts.netloc}{parts.path}' != f'{self.issuer}/authorize':
            raise Refused(f'the browser was sent to {location}, which is not this provider')
        request = dict(parse_qsl(parts.query))
        with self.mutex:
            if reference := request.get('request_uri'):
                if (pushed := self.pushed.pop(reference, None)) is None:
                    raise Refused(f'the browser carries request_uri {reference!r}, which was never pushed or was used already')
                if request.get('client_id') != self.client_id:
                    raise Refused('the browser names another client than the one that pushed the request')
                request = pushed
            elif self.push:
                raise Refused('the browser carries the whole authorization request, where this provider requires pushed ones')
            if refusal := self.refusal(request):
                raise Refused(refusal)
            code = secrets.token_urlsafe(16)
            self.grants[code] = request
        answer = {'code': code, 'state': request.get('state', '')}
        if issuer is not None:
            answer['iss'] = issuer
        return f'{request["redirect_uri"]}?{urlencode(answer)}'

    def refusal(self, request: Mapping[str, str]) -> str:
        """Why this provider refuses an authorization request, or '' where it accepts it."""
        if request.get('client_id') != self.client_id or request.get('redirect_uri') != self.redirect_url:
            return f'the request names client {request.get("client_id")!r} and redirect URI {request.get("redirect_uri")!r}'
        if request.get('response_type') != 'code':
            return f'response_type {request.get("response_type")!r} is not code'
        if request.get('code_challenge_method') != 'S256' or not request.get('code_challenge'):
            return 'the request carries no PKCE S256 challenge'
        if 'openid' not in request.get('scope', '').split():
            return 'the request does not ask for openid'
        return ''

    def respond(self, request: httpx2.Request) -> httpx2.Response:
        agent = request.headers.get('User-Agent', '')
        if not agent or agent.startswith('python-httpx'):
            return httpx2.Response(403, text='refused by the bot filter')
        route = (request.method, request.url.path)
        if route == ('GET', '/.well-known/openid-configuration'):
            return httpx2.Response(200, json=self.discovery())
        if route == ('GET', '/jwks'):
            jwk = jwt.algorithms.RSAAlgorithm.to_jwk(signing_key().public_key(), as_dict=True)
            return httpx2.Response(200, json={'keys': [{**jwk, 'kid': SIGNING_KEY_ID, 'use': 'sig', 'alg': 'RS256'}]})
        if route == ('POST', '/par') and self.push:
            return self.take_pushed_request(request)
        if route == ('POST', '/token'):
            return self.token(request)
        if route == ('GET', '/userinfo'):
            return self.userinfo(request)
        return httpx2.Response(404, json={'error': 'not_found'})

    def discovery(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            'issuer': self.issuer,
            'authorization_endpoint': f'{self.issuer}/authorize',
            'token_endpoint': f'{self.issuer}/token',
            'userinfo_endpoint': f'{self.issuer}/userinfo',
            'jwks_uri': f'{self.issuer}/jwks',
            'response_types_supported': ['code'],
            'id_token_signing_alg_values_supported': ['RS256'],
            'token_endpoint_auth_methods_supported': ['client_secret_basic'],
            'code_challenge_methods_supported': ['S256'],
            'authorization_response_iss_parameter_supported': True,
        }
        if self.push:
            document['pushed_authorization_request_endpoint'] = f'{self.issuer}/par'
            document['require_pushed_authorization_requests'] = True
        return document

    def authenticated(self, request: httpx2.Request) -> bool:
        """Whether the request carries this client's Basic credentials, each half form-decoded as RFC 6749 § 2.3.1 has them encoded."""
        scheme, _, encoded = request.headers.get('Authorization', '').partition(' ')
        if scheme != 'Basic':
            return False
        try:
            client_id, _, client_secret = base64.b64decode(encoded).decode().partition(':')
        except ValueError:
            return False
        return unquote_plus(client_id) == self.client_id and unquote_plus(client_secret) == self.client_secret

    def take_pushed_request(self, request: httpx2.Request) -> httpx2.Response:
        if not self.authenticated(request):
            return httpx2.Response(401, json={'error': 'invalid_client'})
        form = dict(parse_qsl(request.content.decode()))
        if refusal := self.refusal(form):
            return httpx2.Response(400, json={'error': 'invalid_request', 'error_description': refusal})
        reference = f'urn:ietf:params:oauth:request_uri:{secrets.token_urlsafe(16)}'
        with self.mutex:
            self.pushed[reference] = form
        return httpx2.Response(201, json={'request_uri': reference, 'expires_in': 60})

    def token(self, request: httpx2.Request) -> httpx2.Response:
        if not self.authenticated(request):
            return httpx2.Response(401, json={'error': 'invalid_client'})
        form = dict(parse_qsl(request.content.decode()))
        with self.mutex:
            grant = self.grants.pop(form.get('code', ''), None)
        if grant is None or form.get('grant_type') != 'authorization_code' or form.get('redirect_uri') != grant['redirect_uri']:
            return httpx2.Response(400, json={'error': 'invalid_grant'})
        digest = hashlib.sha256(form.get('code_verifier', '').encode()).digest()
        if base64.urlsafe_b64encode(digest).rstrip(b'=').decode() != grant['code_challenge']:
            return httpx2.Response(400, json={'error': 'invalid_grant', 'error_description': 'PKCE verifier'})

        now = int(time.time())
        claims = {
            'iss': self.issuer,
            'sub': self.subject,
            'aud': self.client_id,
            'exp': now + 300,
            'iat': now,
            'nonce': grant.get('nonce', ''),
        }
        id_token = jwt.encode(claims, signing_key(), algorithm='RS256', headers={'kid': SIGNING_KEY_ID})
        access_token = secrets.token_urlsafe(16)
        with self.mutex:
            self.access_tokens.add(access_token)
        body: dict[str, Any] = {'access_token': access_token, 'token_type': 'Bearer', 'expires_in': 300, 'id_token': id_token}
        if self.granted_scope is not None:
            body['scope'] = self.granted_scope
        return httpx2.Response(200, json=body)

    def userinfo(self, request: httpx2.Request) -> httpx2.Response:
        scheme, _, token = request.headers.get('Authorization', '').partition(' ')
        with self.mutex:
            known = scheme == 'Bearer' and token in self.access_tokens
        if not known:
            return httpx2.Response(401, json={'error': 'invalid_token'})
        return httpx2.Response(200, json={**self.claims, 'sub': self.subject})
