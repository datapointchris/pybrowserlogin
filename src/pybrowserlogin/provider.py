"""Every request this library makes to the provider, and what its discovery document says.

`ProviderConnection` carries each request. It sets the timeout, the User-Agent
and the refusal to follow a redirect on the request itself, so a client the
caller passes carries them too. A redirect is not followed because a token or a
key read from wherever it points was never configured.
"""

from __future__ import annotations

import base64
import http.cookiejar
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote_plus

import httpx2

from .errors import ProviderError

DISCOVERY_PATH = '/.well-known/openid-configuration'
PROVIDER_TIMEOUT_SECONDS = 10.0

# A bot filter in front of a provider can refuse a client that names only its
# HTTP library.
USER_AGENT = 'pybrowserlogin (+https://github.com/datapointchris/pybrowserlogin)'

# The asymmetric algorithms an ID token may be signed with. A symmetric one
# would verify against the client secret, and none verifies nothing.
ASYMMETRIC_ALGORITHMS = frozenset({'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'})


class ProviderUnavailable(ProviderError):
    """The provider could not be reached, answered an error status, or answered no JSON object.

    A retry may mend it, as when a provider is restarting behind a proxy that
    answers 502 or 404 meanwhile. So `Connecting.run` logs it at WARNING, and
    every other failure at ERROR.
    """


@dataclass(frozen=True)
class ProviderMetadata:
    """What the discovery document says, as far as a login reads it."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str

    userinfo_endpoint: str
    """Empty where the provider advertises none, and the identity then comes from the ID token alone."""

    push_endpoint: str
    """RFC 9126's pushed authorization request endpoint. A login uses it wherever it is advertised."""

    issuer_parameter: bool
    """RFC 9207's promise that every authorization response names its issuer. Where it is made, a response naming none is refused."""

    signing_algorithms: frozenset[str]
    """The algorithms an ID token from this provider may be signed with."""


def default_client() -> httpx2.Client:
    """A client that keeps no cookies, so nothing one provider response sets reaches another login's request."""
    refuse_every_cookie = http.cookiejar.DefaultCookiePolicy(allowed_domains=[])
    return httpx2.Client(cookies=http.cookiejar.CookieJar(policy=refuse_every_cookie))


class ProviderConnection:
    """One client's requests to the provider, authenticated as the client where the endpoint takes it."""

    def __init__(self, client: httpx2.Client, client_id: str, client_secret: str) -> None:
        self.client = client
        # RFC 6749 § 2.3.1 form-encodes both halves before Basic encodes them.
        pair = f'{quote_plus(client_id)}:{quote_plus(client_secret)}'
        self.basic = 'Basic ' + base64.b64encode(pair.encode()).decode()

    def read_json(self, url: str, *, access_token: str = '') -> dict[str, Any]:
        """The JSON object the provider serves at `url`, sending `access_token` as a bearer where one is given."""
        headers = {'Authorization': f'Bearer {access_token}'} if access_token else {}
        return self.send('GET', url, headers=headers)

    def post_form(self, url: str, form: Mapping[str, str]) -> dict[str, Any]:
        """The JSON object the provider answers a form posted to `url`, authenticated with the client secret."""
        return self.send('POST', url, headers={'Authorization': self.basic}, form=form)

    def send(self, method: str, url: str, *, headers: Mapping[str, str], form: Mapping[str, str] | None = None) -> dict[str, Any]:
        try:
            response = self.client.request(
                method,
                url,
                headers={'User-Agent': USER_AGENT, 'Accept': 'application/json', **headers},
                data=form,
                timeout=PROVIDER_TIMEOUT_SECONDS,
                follow_redirects=False,
            )
        except httpx2.InvalidURL as error:
            raise ProviderError(f'{method} {url} failed: {error}') from error
        except httpx2.HTTPError as error:
            raise ProviderUnavailable(f'{method} {url} failed: {error}') from error
        try:
            document = response.json()
        except ValueError:
            document = None
        if not response.is_success:
            if isinstance(document, dict) and document.get('error'):
                described = f'{document["error"]} {document.get("error_description", "")}'.strip()
                raise ProviderError(f'{method} {url} was refused with {response.status_code}: {described}')
            raise ProviderUnavailable(f'{method} {url} was refused with {response.status_code}')
        if not isinstance(document, dict):
            raise ProviderUnavailable(f'{method} {url} answered no JSON object')
        return document


def discover(connection: ProviderConnection, issuer: str) -> ProviderMetadata:
    """The provider's metadata, from a discovery document that names `issuer` exactly.

    A document naming another issuer is a misrouted request or a misconfigured
    proxy, and its keys would verify tokens this API was never told to trust.
    A provider whose token endpoint refuses `client_secret_basic` cannot
    redeem this client's codes, so it is refused here rather than at the first
    login.
    """
    document = connection.read_json(issuer.rstrip('/') + DISCOVERY_PATH)
    if document.get('issuer') != issuer:
        raise ProviderError(f'{issuer} advertises itself as {document.get("issuer")!r}')
    required = {name: document.get(name) for name in ('authorization_endpoint', 'token_endpoint', 'jwks_uri')}
    if missing := [name for name, value in required.items() if not isinstance(value, str) or not value]:
        raise ProviderError(f'{issuer} advertises no {", ".join(missing)}')
    methods = document.get('token_endpoint_auth_methods_supported') or ['client_secret_basic']
    if 'client_secret_basic' not in methods:
        raise ProviderError(f'{issuer} does not accept client_secret_basic at its token endpoint, only {methods}')
    algorithms = ASYMMETRIC_ALGORITHMS.intersection(document.get('id_token_signing_alg_values_supported') or ['RS256'])
    if not algorithms:
        raise ProviderError(f'{issuer} signs ID tokens with no asymmetric algorithm')
    return ProviderMetadata(
        issuer=issuer,
        authorization_endpoint=document['authorization_endpoint'],
        token_endpoint=document['token_endpoint'],
        jwks_uri=document['jwks_uri'],
        userinfo_endpoint=text_field(document, 'userinfo_endpoint'),
        push_endpoint=text_field(document, 'pushed_authorization_request_endpoint'),
        issuer_parameter=document.get('authorization_response_iss_parameter_supported') is True,
        signing_algorithms=frozenset(algorithms),
    )


def text_field(document: Mapping[str, Any], name: str) -> str:
    value = document.get(name)
    return value if isinstance(value, str) else ''
