"""The ``gmail`` system mail backend (Task 3.3.9), without a database.

The two database seams (``GmailMailer._load_sender`` and ``_record``) are replaced, and Google is
mocked at ``requests.post``. The real-database flow (password reset end to end) is in
``tests/test_gmail_mailer_db.py``.
"""
import base64
import email
import json
import logging

import pytest
import requests
from cryptography.fernet import Fernet

from app.crypto import encrypt_token
from app.gmail import SEND_ENDPOINT
from app.google_oauth import GMAIL_SEND_SCOPE, TOKEN_ENDPOINT
from app.mailer import GmailMailer, SystemMailError, build_mailer, send_system_email

ACCESS = "ya29.access-token-value"
REFRESH = "1//0g-refresh-token-value"
SECRET = "GOCSPX-super-secret-value"
ADDRESS = "platform@gmail.com"
USER = "alice@example.com"
SUBJECT = "Reset your EVaaS password"
BODY = "Open https://evaas.example/reset-password/SECRETRESETTOKEN to choose a new password."
CONFIG = {
    "TOKEN_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "GOOGLE_CLIENT_ID": "1234-abc.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": SECRET,
    "GOOGLE_REDIRECT_URI": "https://evaas.onrender.com/oauth/google/callback",
    "SYSTEM_MAIL_BACKEND": "gmail",
}
TOKEN_OK = {"access_token": ACCESS, "expires_in": 3599, "token_type": "Bearer",
            "scope": f"openid {GMAIL_SEND_SCOPE} email"}


class Resp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self.content = json.dumps(body if body is not None else {}).encode()

    def json(self):
        return json.loads(self.content)


@pytest.fixture
def app(make_app):
    return make_app(**CONFIG)


@pytest.fixture
def world(app, monkeypatch):
    """A fake database row for the system sender, a Google mock and a record of what was saved."""

    class World:
        row = None
        posts = []
        records = []
        token = Resp(200, TOKEN_OK)
        send = Resp(200, {"id": "18c3f0a1b2"})

    w = World()
    w.posts, w.records = [], []
    with app.app_context():
        w.row = {"encrypted_token": encrypt_token(REFRESH), "address": ADDRESS,
                 "status": "connected", "last_error": None}

    def fake_post(url, **kwargs):
        w.posts.append((url, kwargs))
        result = w.send if url == SEND_ENDPOINT else w.token
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(requests, "post", fake_post)
    monkeypatch.setattr(GmailMailer, "_load_sender", staticmethod(lambda: w.row))
    monkeypatch.setattr(GmailMailer, "_record",
                        staticmethod(lambda sender, status, error: w.records.append((status, error))))
    return w


def send(app, to=USER, subject=SUBJECT, body=BODY):
    with app.app_context():
        send_system_email(to, subject, body)


def sent_message(world):
    (_url, kwargs), = [c for c in world.posts if c[0] == SEND_ENDPOINT]
    raw = base64.urlsafe_b64decode(kwargs["json"]["raw"] + "==")
    return email.message_from_bytes(raw), kwargs


def test_backend_name_builds_the_gmail_mailer():
    assert isinstance(build_mailer("gmail"), GmailMailer)


def test_a_message_goes_out_from_the_system_sender(app, world):
    send(app)
    message, kwargs = sent_message(world)
    assert message["From"] == f"EVaaS <{ADDRESS}>"
    assert message["To"] == USER
    assert message["Subject"] == SUBJECT
    assert "SECRETRESETTOKEN" in message.get_payload(decode=True).decode()
    assert kwargs["headers"]["Authorization"] == f"Bearer {ACCESS}"
    urls = [u for u, _ in world.posts]
    assert urls == [TOKEN_ENDPOINT, SEND_ENDPOINT]


def test_the_refresh_token_sent_to_google_is_the_decrypted_one(app, world):
    send(app)
    (_url, kwargs), _ = world.posts
    assert kwargs["data"]["refresh_token"] == REFRESH


def test_a_clean_sender_is_not_written_on_success(app, world):
    send(app)
    assert world.records == []


@pytest.mark.parametrize("status, error", [("error", "Something failed"), ("connected", "Old quota note")])
def test_a_success_clears_a_stale_error(app, world, status, error):
    world.row.update(status=status, last_error=error)
    send(app)
    assert world.records == [("connected", None)]


def test_no_sender_connected(app, world):
    world.row = None
    with pytest.raises(SystemMailError) as caught:
        send(app)
    assert caught.value.reason == "no_sender"
    assert world.posts == []


def test_a_sender_needing_reconnect_is_not_tried(app, world):
    world.row["status"] = "needs_reconnect"
    with pytest.raises(SystemMailError) as caught:
        send(app)
    assert caught.value.reason == "needs_reconnect"
    assert world.posts == [] and world.records == []


@pytest.mark.parametrize("missing", ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"])
def test_google_not_configured(make_app, world, missing):
    app = make_app(**{**CONFIG, missing: ""})
    with pytest.raises(SystemMailError) as caught:
        send(app)
    assert caught.value.reason == "not_configured"
    assert world.posts == []


def test_an_unreadable_token_flags_the_sender_and_calls_nobody(app, world):
    world.row["encrypted_token"] = "not-a-fernet-token"
    with pytest.raises(SystemMailError) as caught:
        send(app)
    assert caught.value.reason == "unreadable"
    assert world.posts == []
    assert world.records == [("needs_reconnect", "The saved Google access could not be read. Reconnect this sender.")]


def test_a_missing_encryption_key_is_a_setup_problem(make_app, world):
    app = make_app(**{**CONFIG, "TOKEN_ENCRYPTION_KEY": None})
    with pytest.raises(SystemMailError) as caught:
        send(app)
    assert caught.value.reason == "not_configured"
    assert world.posts == [] and world.records == []


@pytest.mark.parametrize("token_resp, send_resp, reason, status", [
    (Resp(400, {"error": "invalid_grant"}), None, "revoked", "needs_reconnect"),
    (Resp(401, {"error": "invalid_client"}), None, "permanent", "error"),
    (Resp(503, {}), None, "temporary", None),
    (Resp(429, {}), None, "quota", None),
    (None, Resp(401, {"error": {"status": "UNAUTHENTICATED"}}), "revoked", "needs_reconnect"),
    (None, Resp(403, {"error": {"errors": [{"reason": "dailyLimitExceeded"}]}}), "quota", None),
    (None, Resp(500, {}), "temporary", None),
    (None, Resp(400, {"error": {"message": "Invalid To header"}}), "permanent", "error"),
    (Resp(200, {**TOKEN_OK, "scope": "openid email"}), None, "no_send_permission", "needs_reconnect"),
    (requests.ConnectionError("boom " + REFRESH), None, "temporary", None),
    (requests.Timeout("slow"), None, "temporary", None),
])
def test_failures_are_sorted_flagged_and_raised(app, world, token_resp, send_resp, reason, status):
    if token_resp is not None:
        world.token = token_resp
    if send_resp is not None:
        world.send = send_resp
    with pytest.raises(SystemMailError) as caught:
        send(app)
    assert caught.value.reason == reason
    (recorded_status, recorded_error), = world.records
    assert recorded_status == status
    assert recorded_error and len(recorded_error) < 200
    for secret in (REFRESH, ACCESS, SECRET, ADDRESS, "SECRETRESETTOKEN", "Invalid To header", "boom"):
        assert secret not in recorded_error and secret not in str(caught.value)


@pytest.mark.parametrize("to, subject", [
    ("not-an-address", SUBJECT), ("a@example.com\r\nBcc: x@y.com", SUBJECT), ("", SUBJECT),
    (USER, "Reset\r\nBcc: evil@example.com"), (USER, "bad\x00subject"),
])
def test_an_unsafe_message_is_refused_before_sending_and_does_not_flag_the_sender(app, world, to, subject):
    with pytest.raises(SystemMailError) as caught:
        send(app, to=to, subject=subject)
    assert caught.value.reason == "bad_recipient"
    assert not [c for c in world.posts if c[0] == SEND_ENDPOINT]
    assert world.records == []


def test_nothing_secret_is_logged_or_raised(app, world, caplog):
    caplog.set_level(logging.DEBUG)
    world.send = Resp(500, {"error": {"message": f"leaked {REFRESH} {ADDRESS}"}})
    with pytest.raises(SystemMailError) as caught:
        send(app)
    send_ok = None  # noqa: F841 - a second, successful call is also logged
    world.send = Resp(200, {"id": "1"})
    send(app)
    text = caplog.text + str(caught.value) + repr(caught.value)
    for secret in (REFRESH, ACCESS, SECRET, ADDRESS, USER, "SECRETRESETTOKEN", SUBJECT):
        assert secret not in text


def test_the_exception_has_no_cause_carrying_text(app, world):
    world.row["encrypted_token"] = "junk"
    with pytest.raises(SystemMailError) as caught:
        send(app)
    assert caught.value.__cause__ is None


def test_google_calls_use_timeouts_and_no_redirects(app, world):
    send(app)
    for _url, kwargs in world.posts:
        assert kwargs["timeout"][0] == 5 and kwargs["timeout"][1] > 0
        assert kwargs.get("allow_redirects") is False


def test_the_configured_timeout_is_used(make_app, world):
    app = make_app(**CONFIG, GOOGLE_HTTP_TIMEOUT_SECONDS=3)
    send(app)
    assert all(kwargs["timeout"] == (5, 3) for _u, kwargs in world.posts)


def test_other_backends_are_unchanged():
    from app.mailer import ConsoleMailer, DisabledMailer, MemoryMailer
    assert isinstance(build_mailer("disabled"), DisabledMailer)
    assert isinstance(build_mailer("console"), ConsoleMailer)
    assert isinstance(build_mailer("memory"), MemoryMailer)
    with pytest.raises(RuntimeError):
        build_mailer("carrier-pigeon")
