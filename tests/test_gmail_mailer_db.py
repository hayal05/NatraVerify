"""Password reset through the Gmail system sender (Task 3.3.9). Real PostgreSQL, Google mocked.

The flow: an admin has connected the system sender (a ``system_senders`` row), a customer asks
for a reset, the reset email leaves through Gmail, and the link in it works. Failures never
change the customer-facing answer and flag the sender as Task 3.3.4 does for project senders.
"""
import base64
import email
import logging
import re

import pytest
import requests
import sqlalchemy as sa
from flask_migrate import upgrade
from oauth_helpers import ACCESS, ADDRESS, GOOD, REFRESH, FakeResponse, signed_in

from app.extensions import db
from app.gmail import SEND_ENDPOINT
from app.google_oauth import TOKEN_ENDPOINT
from app.mailer import GmailMailer
from app.models import SystemSender
from app.password_reset import REQUEST_ACCEPTED

BASE_URL = "https://evaas.example"
TOKEN_OK = {"access_token": ACCESS, "expires_in": 3599, "token_type": "Bearer",
            "scope": "openid https://www.googleapis.com/auth/gmail.send email"}
NEW_PASSWORD = "a brand new passphrase"


class Google:
    def __init__(self):
        self.token = FakeResponse(200, TOKEN_OK)
        self.send = FakeResponse(200, {"id": "m1"})
        self.calls = []
        self.on_token = None  # optional callback run while the token call is "in flight"

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if url == TOKEN_ENDPOINT and self.on_token:
            self.on_token()
        result = self.send if url == SEND_ENDPOINT else self.token
        if isinstance(result, Exception):
            raise result
        return result

    def sent(self):
        return [kw for url, kw in self.calls if url == SEND_ENDPOINT]


@pytest.fixture
def google(monkeypatch):
    g = Google()
    monkeypatch.setattr(requests, "post", g)
    return g


@pytest.fixture
def app(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, SYSTEM_MAIL_BACKEND="gmail", APP_BASE_URL=BASE_URL, **GOOD)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def connect_system_sender(app, refresh=REFRESH, address=ADDRESS, status="connected"):
    with app.app_context():
        sender = SystemSender(gmail_address=address, status=status)
        sender.set_refresh_token(refresh)
        db.session.add(sender)
        db.session.commit()


def sender_state(app):
    with app.app_context():
        s = db.session.execute(db.select(SystemSender)).scalar_one()
        return s.status, s.last_error, s.encrypted_refresh_token


def make_user(app, email_="alice@example.com"):
    signed_in(app, email_)


def request_reset(app, email_="alice@example.com"):
    return app.test_client().post("/forgot-password", data={"email": email_})


def reset_count(app):
    with app.app_context():
        return db.session.execute(sa.text("SELECT count(*) FROM password_resets")).scalar()


def message_of(call):
    return email.message_from_bytes(base64.urlsafe_b64decode(call["json"]["raw"] + "=="))


def token_of(call):
    body = message_of(call).get_payload(decode=True).decode()
    return re.search(r"/reset-password/([A-Za-z0-9_-]+)", body).group(1)


def test_reset_email_leaves_through_gmail_and_its_link_works(app, google):
    connect_system_sender(app)
    make_user(app)
    resp = request_reset(app)
    assert resp.status_code == 302
    (call,) = google.sent()
    message = message_of(call)
    assert message["To"] == "alice@example.com" and ADDRESS in message["From"]
    assert message["Subject"] == "Reset your EVaaS password"
    token = token_of(call)
    client = app.test_client()
    done = client.post(f"/reset-password/{token}", data={"password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD})
    assert done.status_code == 302
    assert client.post("/login", data={"email": "alice@example.com", "password": NEW_PASSWORD}).status_code == 302
    assert sender_state(app)[:2] == ("connected", None)


def test_customer_answer_is_the_same_for_every_outcome(app, google):
    make_user(app)
    make_user(app, "bob@example.com")
    connect_system_sender(app)
    ok = request_reset(app)
    google.token = FakeResponse(400, {"error": "invalid_grant"})
    failed = request_reset(app, "bob@example.com")
    unknown = request_reset(app, "nobody@example.com")
    assert ok.status_code == failed.status_code == unknown.status_code == 302
    assert ok.headers["Location"] == failed.headers["Location"] == unknown.headers["Location"]
    for email_ in ("alice@example.com", "bob@example.com", "nobody@example.com"):
        client = app.test_client()
        client.post("/forgot-password", data={"email": email_})
        assert REQUEST_ACCEPTED in client.get("/login").get_data(as_text=True)


def test_no_sender_connected_keeps_the_response_and_the_reset_row(app, google):
    make_user(app)
    resp = request_reset(app)
    assert resp.status_code == 302
    assert google.calls == []
    assert reset_count(app) == 1  # the link exists; it simply was not delivered


def test_revoked_system_sender_is_flagged_and_not_tried_again(app, google, caplog):
    connect_system_sender(app)
    make_user(app)
    google.token = FakeResponse(400, {"error": "invalid_grant", "error_description": "Token has been revoked"})
    assert request_reset(app).status_code == 302
    status, error, _ = sender_state(app)
    assert status == "needs_reconnect" and error
    assert "Token has been revoked" not in error  # nothing from Google is stored
    calls_after_first = len(google.calls)
    assert request_reset(app).status_code == 302
    assert len(google.calls) == calls_after_first  # a flagged sender is left alone


def test_permanent_failure_sets_error_and_temporary_leaves_the_status(app, google):
    connect_system_sender(app)
    make_user(app)
    google.token = FakeResponse(503, {})
    request_reset(app)
    status, error, _ = sender_state(app)
    assert status == "connected" and error
    google.token = FakeResponse(401, {"error": "invalid_client"})
    request_reset(app)
    assert sender_state(app)[0] == "error"


def test_a_later_success_restores_connected_and_clears_the_error(app, google):
    connect_system_sender(app)
    make_user(app)
    google.token = FakeResponse(503, {})
    request_reset(app)
    assert sender_state(app)[1]
    google.token = FakeResponse(200, TOKEN_OK)
    request_reset(app)
    assert sender_state(app)[:2] == ("connected", None)


def test_reconnecting_an_admin_makes_sending_work_again(app, google):
    connect_system_sender(app, status="needs_reconnect")
    make_user(app)
    request_reset(app)
    assert google.calls == []
    with app.app_context():
        s = db.session.execute(db.select(SystemSender)).scalar_one()
        s.set_refresh_token("1//0g-new-token")
        s.status, s.last_error = "connected", None
        db.session.commit()
    request_reset(app)
    (call,) = google.sent()
    assert message_of(call)["To"] == "alice@example.com"


def test_a_reconnect_during_a_send_is_not_overwritten_by_the_old_result(app, google):
    connect_system_sender(app)
    make_user(app)

    def reconnect():
        with app.app_context():
            s = db.session.execute(db.select(SystemSender)).scalar_one()
            s.set_refresh_token("1//0g-reconnected")
            db.session.commit()

    google.on_token = reconnect
    google.token = FakeResponse(400, {"error": "invalid_grant"})
    request_reset(app)
    status, error, _ = sender_state(app)
    assert status == "connected" and error is None


def test_no_database_connection_is_held_while_google_is_called(app, google):
    connect_system_sender(app)
    make_user(app)
    seen = []

    def probe():
        with app.app_context():
            seen.append(db.session.execute(sa.text(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                "AND state = 'idle in transaction'")).scalar())

    google.on_token = probe
    request_reset(app)
    assert seen == [0]


def test_secrets_never_reach_logs_pages_or_the_database(app, google, caplog):
    caplog.set_level(logging.DEBUG)
    connect_system_sender(app)
    make_user(app)
    google.send = FakeResponse(500, {"error": {"message": f"leaked {REFRESH}"}})
    resp = request_reset(app)
    page = app.test_client().get("/login").get_data(as_text=True) + resp.get_data(as_text=True)
    with app.app_context():
        rows = " ".join(str(r) for t in ("system_senders", "password_resets")
                        for r in db.session.execute(sa.text(f"SELECT * FROM {t}")).all())
    haystack = caplog.text + page + rows
    for secret in (REFRESH, ACCESS, GOOD["GOOGLE_CLIENT_SECRET"]):
        assert secret not in haystack


def test_mailer_seams_read_and_write_the_real_row(app):
    with app.app_context():
        assert GmailMailer._load_sender() is None
    connect_system_sender(app)
    with app.app_context():
        row = GmailMailer._load_sender()
        assert row["address"] == ADDRESS and row["status"] == "connected" and row["last_error"] is None
        GmailMailer._record(row, "error", "A fixed text")
        GmailMailer._record({**row, "encrypted_token": "someone-elses-token"}, "connected", None)  # no match: ignored
    assert sender_state(app)[:2] == ("error", "A fixed text")
