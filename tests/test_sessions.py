"""A browser logs in and out through the FastAPI routes, against the in-process provider and a SQLite store."""

from __future__ import annotations

import datetime as dt
import logging
from dataclasses import dataclass
from dataclasses import field
from typing import NoReturn
from urllib.parse import urlencode

import httpx2
import pytest
from fastapi import FastAPI
from fastapi import HTTPException
from fastapi import Request
from fastapi.testclient import TestClient

from pybrowserlogin import CSRF_HEADER
from pybrowserlogin import DEFAULT_ABSOLUTE_TIMEOUT
from pybrowserlogin import Connecting
from pybrowserlogin import NoCSRFHeader
from pybrowserlogin import NoSession
from pybrowserlogin import ProviderError
from pybrowserlogin import Sessions
from pybrowserlogin import connecting
from pybrowserlogin.fastapi_routes import router
from pybrowserlogin.login import s256_challenge
from pybrowserlogin.provider import ProviderConnection
from pybrowserlogin.testing import CLIENT_ID
from pybrowserlogin.testing import CLIENT_SECRET
from pybrowserlogin.testing import REDIRECT_URL
from pybrowserlogin.testing import Provider
from pybrowserlogin.testing import Refused

SESSION_COOKIE = '__Host-Http-session'
WITH_CSRF = {CSRF_HEADER: '1'}


def app_for(sessions: Sessions | Connecting) -> FastAPI:
    """An API serving the login routes and one route its front end's script reads."""
    app = FastAPI()
    app.include_router(router(sessions))

    @app.get('/api/me')
    def me(request: Request) -> dict:
        try:
            identity = sessions.authenticate(request)
        except NoSession:
            raise HTTPException(401) from None
        except NoCSRFHeader:
            raise HTTPException(403) from None
        return {
            'subject': identity.subject,
            'username': identity.username,
            'groups': list(identity.groups),
            'scopes': list(identity.scopes),
        }

    return app


def browser(app: FastAPI) -> TestClient:
    """A browser on the API's site. https, because the session cookie is Secure."""
    return TestClient(app, base_url='https://app.example', follow_redirects=False)


def start_login(browser: TestClient, return_to: str = '/') -> str:
    """Go to the login route and return where the browser is sent to log in."""
    response = browser.get('/api/auth/login', params={'return_to': return_to})
    assert response.status_code == 303, response.text
    return response.headers['location']


@pytest.mark.parametrize(
    ('push', 'granted_scope', 'scopes'),
    [(True, 'openid profile', ['openid', 'profile']), (False, None, [])],
    ids=['pushed request, granted less than asked', 'request in the URL, no scope listed'],
)
def test_a_browser_logs_in_logs_out_and_a_forged_callback_takes_no_attempt(database, push, granted_scope, scopes) -> None:
    provider = Provider(push=push, granted_scope=granted_scope)
    app = app_for(Sessions.new(provider.config(database.store())))
    attacker, victim = browser(app), browser(app)

    # Login CSRF: the attacker starts a login, and sends the victim's browser
    # to the callback with the attacker's code.
    forged = provider.approve(start_login(attacker, '/trips/5?view=map'))
    refused = victim.get(forged)
    assert refused.status_code == 400
    assert not victim.cookies
    assert '<a href="/">Start again</a>' in refused.text, 'the victim read no attempt, so the attacker’s path is not its to follow'

    # The forged callback took no attempt, so the browser that started it still completes it.
    landed = attacker.get(forged)
    assert (landed.status_code, landed.headers['location']) == (303, '/trips/5?view=map')
    [session_cookie] = [line for line in landed.headers.get_list('set-cookie') if line.startswith(f'{SESSION_COOKIE}=')]
    assert {'Path=/', 'Secure', 'HttpOnly', 'SameSite=Strict'} <= set(session_cookie.split('; '))
    assert 'Domain' not in session_cookie
    assert list(attacker.cookies.keys()) == [SESSION_COOKIE], 'the login attempt’s cookie should be gone'

    assert attacker.get('/api/me', headers=WITH_CSRF).json() == {
        'subject': 'user-1',
        'username': 'alice',
        'groups': ['admins'],
        'scopes': scopes,
    }
    assert attacker.get('/api/me').status_code == 403

    held = attacker.cookies[SESSION_COOKIE]
    assert attacker.post('/api/auth/logout').status_code == 403
    assert attacker.get('/api/me', headers=WITH_CSRF).status_code == 200, 'a logout without the header ended the session'
    assert attacker.post('/api/auth/logout', headers=WITH_CSRF).status_code == 204
    assert not attacker.cookies

    copy = browser(app)
    copy.cookies.set(SESSION_COOKIE, held, domain='app.example')
    assert copy.get('/api/me', headers=WITH_CSRF).status_code == 401, 'a copy of the cookie taken before logout names nothing after it'


def test_an_api_serving_its_routes_under_api_v1_logs_a_browser_in_and_out(database) -> None:
    provider = Provider(redirect_url='https://app.example/api/v1/auth/callback')
    app = FastAPI()
    app.include_router(
        router(Sessions.new(provider.config(database.store())), login_path='/api/v1/auth/login', logout_path='/api/v1/auth/logout')
    )
    tab = browser(app)

    to_provider = tab.get('/api/v1/auth/login', params={'return_to': '/trips'}).headers['location']
    assert tab.get(provider.approve(to_provider)).headers['location'] == '/trips'
    assert tab.post('/api/v1/auth/logout', headers=WITH_CSRF).status_code == 204


def test_two_tabs_logging_in_at_once_stay_apart(database) -> None:
    provider = Provider()
    tabs = browser(app_for(Sessions.new(provider.config(database.store()))))
    first = provider.approve(start_login(tabs, '/first'))
    second = provider.approve(start_login(tabs, '/second'))

    assert tabs.get(second).headers['location'] == '/second'
    assert tabs.get(first).headers['location'] == '/first'


def test_a_code_completes_one_login(database) -> None:
    provider = Provider()
    app = app_for(Sessions.new(provider.config(database.store())))
    first = browser(app)
    location = start_login(first)
    attempt_cookies = dict(first.cookies)
    callback = provider.approve(location)
    assert first.get(callback).status_code == 303

    replay = browser(app)
    for name, value in attempt_cookies.items():
        replay.cookies.set(name, value, domain='app.example')
    assert replay.get(callback).status_code == 400


@pytest.mark.parametrize('issuer', ['https://elsewhere.example', None], ids=['another issuer', 'no issuer'])
def test_an_answer_not_naming_this_issuer_is_refused(database, issuer) -> None:
    provider = Provider()
    tab = browser(app_for(Sessions.new(provider.config(database.store()))))
    refused = tab.get(provider.approve(start_login(tab, '/trips/5'), issuer=issuer))

    assert refused.status_code == 400
    assert '<a href="/trips/5">Start again</a>' in refused.text, 'the refusal links to the page the login started from'
    assert tab.get('/api/me', headers=WITH_CSRF).status_code == 401


def test_a_return_to_off_this_site_is_refused(database) -> None:
    tab = browser(app_for(Sessions.new(Provider().config(database.store()))))
    for return_to in ['https://evil.example/', '///evil.example/', '/\\evil.example/', 'evil.example', '/\nSet-Cookie: x']:
        assert tab.get('/api/auth/login', params={'return_to': return_to}).status_code == 400, return_to


def test_a_session_ends_when_idle_or_old(database) -> None:
    provider = Provider()
    logged_in_at = dt.datetime.now(dt.UTC)
    now = [logged_in_at]
    app = app_for(Sessions.new(provider.config(database.store()), clock=lambda: now[0]))
    busy, idle = browser(app), browser(app)
    for tab in (busy, idle):
        tab.get(provider.approve(start_login(tab)))

    while now[0] - logged_in_at < DEFAULT_ABSOLUTE_TIMEOUT - dt.timedelta(hours=1):
        now[0] += dt.timedelta(hours=1)
        assert busy.get('/api/me', headers=WITH_CSRF).status_code == 200, f'a session in use ended {now[0] - logged_in_at} after login'
    assert idle.get('/api/me', headers=WITH_CSRF).status_code == 401, 'a session unused past the idle timeout'

    now[0] = logged_in_at + DEFAULT_ABSOLUTE_TIMEOUT
    assert busy.get('/api/me', headers=WITH_CSRF).status_code == 401, 'a session in use hourly, at the absolute timeout'


@dataclass(frozen=True)
class PlainRequest:
    query_params: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)


class UnreadableStore:
    """A store every read and write of fails, so a step that reaches it shows."""

    def unreachable(self, *_: object) -> NoReturn:
        raise AssertionError('the store was reached')

    save_login_attempt = take_login_attempt = save_session = load_session = unreachable
    touch_session = delete_session = delete_expired = unreachable


def test_the_csrf_header_is_checked_before_the_store_is_read() -> None:
    sessions = Sessions.new(Provider().config(UnreadableStore()))
    forged = PlainRequest(cookies={SESSION_COOKIE: 'from-another-site'})

    with pytest.raises(NoCSRFHeader):
        sessions.authenticate(forged)
    with pytest.raises(NoCSRFHeader):
        sessions.logout(forged)
    with pytest.raises(NoSession):
        sessions.authenticate(PlainRequest(headers={'x-csrf': '1'}))


def test_a_logout_the_store_fails_to_delete_still_clears_the_cookie() -> None:
    sessions = Sessions.new(Provider().config(UnreadableStore()))
    answer = sessions.logout(PlainRequest(cookies={SESSION_COOKIE: 'held'}, headers=WITH_CSRF))

    assert answer.status == 503
    assert answer.header('Set-Cookie').startswith(f'{SESSION_COOKIE}=; Path=/; Max-Age=0; Secure')


def test_the_provider_refuses_a_whole_request_and_one_without_pkce() -> None:
    provider = Provider(push=True)
    request = {
        'response_type': 'code',
        'client_id': CLIENT_ID,
        'redirect_uri': REDIRECT_URL,
        'scope': 'openid',
        'state': 's',
        'code_challenge': s256_challenge('v' * 43),
        'code_challenge_method': 'S256',
    }
    with pytest.raises(Refused):
        provider.approve(f'{provider.issuer}/authorize?{urlencode(request)}')

    connection = ProviderConnection(provider.http_client(), CLIENT_ID, CLIENT_SECRET)
    without_pkce = {name: value for name, value in request.items() if not name.startswith('code_challenge')}
    with pytest.raises(ProviderError):
        connection.post_form(f'{provider.issuer}/par', without_pkce)


@pytest.mark.parametrize(
    'fields',
    [
        {'issuer': 'http://auth.example.com'},
        {'redirect_url': 'https://app.example/api/auth/callback#here'},
        {'scopes': ('profile',)},
        {'client_secret': ''},
    ],
    ids=['issuer not https', 'redirect_url with a fragment', 'no openid scope', 'no client secret'],
)
def test_a_config_that_cannot_work_is_refused(fields) -> None:
    with pytest.raises(ValueError):
        Provider().config(UnreadableStore(), **fields)


def test_an_api_restarted_while_its_provider_is_down_refuses_only_the_login(database) -> None:
    provider = Provider()
    before = browser(app_for(Sessions.new(provider.config(database.store()))))
    before.get(provider.approve(start_login(before)))

    restarted = browser(app_for(Connecting(provider.config(database.store()))))
    restarted.cookies.set(SESSION_COOKIE, before.cookies[SESSION_COOKIE], domain='app.example')

    refused = restarted.get('/api/auth/login')
    assert (refused.status_code, refused.headers['retry-after']) == (503, '30')
    assert restarted.get('/api/me', headers=WITH_CSRF).json()['username'] == 'alice', 'a session from before the restart was refused'
    assert restarted.post('/api/auth/logout', headers=WITH_CSRF).status_code == 204
    assert restarted.get('/api/me', headers=WITH_CSRF).status_code == 401, 'a request with no session is NoSession, as a bearer API needs'


def test_a_connecting_login_retries_until_the_provider_answers(database, monkeypatch, caplog) -> None:
    monkeypatch.setattr(connecting, 'FIRST_RETRY', dt.timedelta(milliseconds=1))
    monkeypatch.setattr(connecting, 'LAST_RETRY', dt.timedelta(milliseconds=2))
    provider = Provider()
    outage = iter(range(2))

    def through_an_outage(request: httpx2.Request) -> httpx2.Response:
        if next(outage, None) is not None:
            raise httpx2.ConnectError('[Errno 111] Connection refused', request=request)
        return provider.respond(request)

    login = Connecting(provider.config(database.store(), http_client=httpx2.Client(transport=httpx2.MockTransport(through_an_outage))))
    caplog.set_level(logging.INFO, logger='pybrowserlogin')
    login.run()

    assert [record.levelname for record in caplog.records if record.name.startswith('pybrowserlogin')] == ['WARNING', 'WARNING', 'INFO']
    tab = browser(app_for(login))
    assert tab.get(provider.approve(start_login(tab))).status_code == 303
    assert tab.get('/api/me', headers=WITH_CSRF).status_code == 200
