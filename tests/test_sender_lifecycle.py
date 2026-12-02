"""One sender's whole life, through the real routes (Task 3.3.10). Real PostgreSQL, Google mocked.

connect -> test connection (every failure state) -> send test email -> disconnect -> reconnect,
for both slots, checking after each step the stored status and that no secret leaks. Single-step
behaviour is in the per-feature files; this is the end-to-end pass.
"""
import logging
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
import sqlalchemy as sa
from flask_migrate import upgrade
from oauth_helpers import ACCESS, ADDRESS, CODE, GOOD, REFRESH, SECRETS, TOKEN_BODY, FakeResponse, add_project, callback, signed_in

from app.extensions import db
from app.gmail import REVOKE_ENDPOINT, SEND_ENDPOINT, USERINFO_ENDPOINT
from app.google_oauth import TOKEN_ENDPOINT
from app.models import EmailSender

PROFILE = {"sub": "1", "email": ADDRESS, "email_verified": True}


class Google:
    def __init__(self):
        self.token = FakeResponse(200, TOKEN_BODY)
        self.profile = FakeResponse(200, PROFILE)
        self.send = FakeResponse(200, {"id": "m1"})
        self.revoke = FakeResponse(200, {})
        self.calls = []

    def _answer(self, url, table):
        self.calls.append(url)
        result = table[url]
        if isinstance(result, Exception):
            raise result
        return result

    def post(self, url, **kwargs):
        return self._answer(url, {TOKEN_ENDPOINT: self.token, SEND_ENDPOINT: self.send, REVOKE_ENDPOINT: self.revoke})

    def get(self, url, **kwargs):
        return self._answer(url, {USERINFO_ENDPOINT: self.profile})

    def count(self, url):
        return self.calls.count(url)


@pytest.fixture
def google(monkeypatch):
    g = Google()
    monkeypatch.setattr(requests, "post", g.post)
    monkeypatch.setattr(requests, "get", g.get)
    return g


@pytest.fixture
def app(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, **GOOD)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def row(app, project_id, slot):
    with app.app_context():
        s = db.session.execute(
            db.select(EmailSender).where(EmailSender.project_id == project_id, EmailSender.slot == slot)
        ).scalar_one_or_none()
        return None if s is None else (s.status, s.last_error, s.encrypted_refresh_token, s.get_refresh_token())


def connect(client, pid, slot):
    resp = client.post(f"/projects/{pid}/senders/{slot}/connect")
    assert resp.status_code == 302
    state = parse_qs(urlsplit(resp.headers["Location"]).query)["state"][0]
    done = callback(client, state=state, code=CODE)
    assert done.status_code == 302
    return done


def act(client, pid, slot, action):
    resp = client.post(f"/projects/{pid}/senders/{slot}/{action}")
    assert resp.status_code == 302
    return client.get(resp.headers["Location"]).get_data(as_text=True)


@pytest.mark.parametrize("slot", ["primary", "backup"])
def test_whole_life_of_a_sender(app, google, slot, caplog):
    caplog.set_level(logging.DEBUG)
    client = signed_in(app)
    pid = add_project(app)
    assert row(app, pid, slot) is None

    connect(client, pid, slot)
    status, error, cipher, token = row(app, pid, slot)
    assert (status, error, token) == ("connected", None, REFRESH) and REFRESH not in cipher

    assert "The connection works." in act(client, pid, slot, "test")
    assert "Test email sent" in act(client, pid, slot, "send-test")
    assert row(app, pid, slot)[:2] == ("connected", None)

    google.revoke = FakeResponse(200, {})
    page = act(client, pid, slot, "disconnect")
    assert "disconnected" in page.lower() and row(app, pid, slot) is None
    assert google.count(REVOKE_ENDPOINT) == 1

    connect(client, pid, slot)  # reconnect after disconnect
    assert row(app, pid, slot)[0] == "connected"
    for name in ("password_resets", "email_senders", "oauth_states"):
        with app.app_context():
            dump = " ".join(str(r) for r in db.session.execute(sa.text(f"SELECT * FROM {name}")).all())
        for secret in (REFRESH, ACCESS, CODE):
            assert secret not in dump
    for secret in SECRETS:
        assert secret not in caplog.text


@pytest.mark.parametrize("kind, token, profile, expected", [
    ("revoked", FakeResponse(400, {"error": "invalid_grant"}), None, "needs_reconnect"),
    ("setup", FakeResponse(401, {"error": "invalid_client"}), None, "error"),
    ("temporary", FakeResponse(503, {}), None, "connected"),
    ("quota", FakeResponse(429, {}), None, "connected"),
    ("wrong account", None, FakeResponse(200, {**PROFILE, "email": "other@gmail.com"}), "needs_reconnect"),
    ("profile revoked", None, FakeResponse(401, {}), "needs_reconnect"),
    ("no send scope", FakeResponse(200, {**TOKEN_BODY, "scope": "openid email"}), None, "needs_reconnect"),
])
def test_test_connection_failure_states_then_reconnect_heals(app, google, kind, token, profile, expected):
    client = signed_in(app)
    pid = add_project(app)
    connect(client, pid, "primary")
    if token is not None:
        google.token = token
    if profile is not None:
        google.profile = profile
    page = act(client, pid, "primary", "test")
    status, error, _, _ = row(app, pid, "primary")
    assert status == expected and error and error in page
    for secret in (REFRESH, ACCESS, ADDRESS, "other@gmail.com", "invalid_grant"):
        assert secret not in error
    google.token, google.profile = FakeResponse(200, TOKEN_BODY), FakeResponse(200, PROFILE)
    if expected == "needs_reconnect":
        assert "Reconnect Gmail" in client.get(f"/projects/{pid}?tab=senders").get_data(as_text=True)
        connect(client, pid, "primary")
        assert row(app, pid, "primary")[:2] == ("connected", None)
    else:
        assert "The connection works." in act(client, pid, "primary", "test")
        assert row(app, pid, "primary")[:2] == ("connected", None)


def test_disconnect_still_works_when_google_fails(app, google):
    client = signed_in(app)
    pid = add_project(app)
    connect(client, pid, "primary")
    google.revoke = requests.ConnectionError("down " + REFRESH)
    page = act(client, pid, "primary", "disconnect")
    assert row(app, pid, "primary") is None and "not removed" in page and REFRESH not in page
