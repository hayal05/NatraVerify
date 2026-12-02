"""Tasks 4.1.6 and 4.1.7: the OTP is mailed through the project's primary sender.

The row is ``sent`` only after Gmail accepted the message, otherwise ``failed``. The first
group needs no database; the rest run on real PostgreSQL with Google mocked (``otp_helpers.Google``).
"""
import logging

import pytest
import requests
import sqlalchemy as sa
from oauth_helpers import ACCESS, ADDRESS, GOOD, REFRESH, FakeResponse
from otp_helpers import TOKEN_OK, Google, body_text_of, connect_sender, make_otp_app, message_of, setup_project
from sqlalchemy.exc import OperationalError

import app.api as api_module
from api_helpers import bearer, code_of
from app import otp_delivery, verifications
from app.api_errors import ERROR_CODES
from app.crypto import TokenCryptoNotConfigured
from app.extensions import db
from app.gmail import build_message
from app.google_config import GoogleOAuthSettings
from app.models import EmailSender, Verification
from app.otp_delivery import SUBJECT, otp_message_text
from app.sender_check import BAD_RECIPIENT, NO_SEND_PERMISSION, SENT, send_project_message

URL = "/api/v1/otp/send"
KNOWN_CODE = "424242"
SETTINGS = GoogleOAuthSettings(GOOD["GOOGLE_CLIENT_ID"], GOOD["GOOGLE_CLIENT_SECRET"], GOOD["GOOGLE_REDIRECT_URI"])
GENERIC_MESSAGE = ERROR_CODES["delivery_failed"][1]
NO_SENDER_MESSAGE = ERROR_CODES["no_sender_connected"][1]
# What must never appear in an API answer ...
SECRET_VALUES = (REFRESH, ACCESS, GOOD["GOOGLE_CLIENT_SECRET"], ADDRESS, KNOWN_CODE, "leaked", "secret-host")
# ... and in the logs. The sender's address is left out here: with caplog at DEBUG, SQLAlchemy's
# own statement and row logging (not ours) legitimately shows it.
LOG_SECRETS = tuple(v for v in SECRET_VALUES if v != ADDRESS)


# ---- No database --------------------------------------------------------------------------


def test_delivery_failed_is_a_502_with_a_fixed_message():
    status, message = ERROR_CODES["delivery_failed"]
    assert status == 502 and message and KNOWN_CODE not in message


def test_no_sender_connected_is_a_409_that_tells_the_customer_what_to_do():
    status, message = ERROR_CODES["no_sender_connected"]
    assert status == 409 and "connect" in message.lower() and "dashboard" in message.lower()


@pytest.mark.parametrize("reason, missing", [
    ("no_sender", True), ("needs_reconnect", True), ("not_configured", False), ("unreadable", False),
    ("revoked", False), ("temporary", False), ("database", False), ("sent", False),
])
def test_only_a_missing_or_flagged_sender_counts_as_sender_missing(reason, missing):
    assert otp_delivery.DeliveryResult(False, reason).sender_missing is missing


@pytest.mark.parametrize("minutes, phrase", [(1, "1 minute."), (2, "2 minutes."), (10, "10 minutes."), (60, "60 minutes.")])
def test_message_text_has_the_code_and_the_expiry(minutes, phrase):
    text = otp_message_text(KNOWN_CODE, minutes)
    assert text.startswith(f"Your verification code is {KNOWN_CODE}.")
    assert phrase in text and text.endswith("\n")
    assert "1 minutes" not in text


def test_message_text_is_a_safe_plain_body():
    """Builds through the same safe builder Gmail sending uses; one text part, no HTML."""
    message = build_message(ADDRESS, "user@example.com", SUBJECT, otp_message_text(KNOWN_CODE, 10))
    assert not message.is_multipart() and message.get_content_type() == "text/plain"
    assert message["Subject"] == SUBJECT and KNOWN_CODE in message.get_content()


def test_the_subject_never_holds_the_code_or_free_text():
    assert KNOWN_CODE not in SUBJECT and "{" not in SUBJECT and SUBJECT == "Your verification code"


class TestSendProjectMessage:
    """The Gmail step on its own (``requests.post`` mocked)."""

    @pytest.fixture
    def google(self, monkeypatch):
        g = Google()
        monkeypatch.setattr(requests, "post", g)
        return g

    def call(self, to="user@example.com", subject=SUBJECT, text="Body\n"):
        return send_project_message(SETTINGS, REFRESH, ADDRESS, to, subject, text, timeout=3)

    def test_success_sends_one_message_with_the_senders_own_address(self, google):
        assert self.call() is SENT
        (call,) = google.sent()
        message = message_of(call)
        assert message["From"] == ADDRESS  # no display name
        assert message["To"] == "user@example.com" and message["Subject"] == SUBJECT
        assert call["headers"]["Authorization"] == f"Bearer {ACCESS}"

    @pytest.mark.parametrize("to", ["", "not an address", "a@b.co\r\nBcc: x@y.co", "a@b.co, c@d.co", "Name <a@b.co>"])
    def test_an_unsafe_recipient_sends_nothing(self, google, to):
        assert self.call(to=to) is BAD_RECIPIENT
        assert google.sent() == []

    def test_a_subject_with_a_line_break_sends_nothing(self, google):
        assert self.call(subject="Hi\r\nBcc: x@y.co") is BAD_RECIPIENT
        assert google.sent() == []

    def test_without_the_send_permission_nothing_is_sent(self, google):
        google.token = FakeResponse(200, {**TOKEN_OK, "scope": "openid email"})
        assert self.call() is NO_SEND_PERMISSION
        assert google.sent() == []

    @pytest.mark.parametrize("token, send, reason, status", [
        (FakeResponse(400, {"error": "invalid_grant"}), None, "revoked", "needs_reconnect"),
        (FakeResponse(503, {}), None, "temporary", None),
        (None, FakeResponse(429, {"error": {"errors": [{"reason": "rateLimitExceeded"}]}}), "quota", None),
        (None, FakeResponse(500, {}), "temporary", None),
        (None, FakeResponse(400, {"error": {"errors": [{"reason": "badRequest"}]}}), "permanent", "error"),
        (requests.exceptions.ConnectTimeout("secret-host"), None, "temporary", None),
        (None, requests.exceptions.ReadTimeout("secret-host"), "temporary", None),
    ])
    def test_failures_are_sorted_and_never_raise(self, google, token, send, reason, status):
        if token is not None:
            google.token = token
        if send is not None:
            google.send = send
        result = self.call()
        assert not result.ok and result.reason == reason and result.status == status
        for secret in SECRET_VALUES:
            assert secret not in repr(result) and secret not in result.message
        assert len(google.tokens()) == 1  # no retry here
        assert len(google.sent()) <= 1


# ---- Real database ------------------------------------------------------------------------


@pytest.fixture
def google(monkeypatch):
    g = Google()
    monkeypatch.setattr(requests, "post", g)
    return g


@pytest.fixture
def app(make_app, clean_db_url, google):
    app = make_otp_app(make_app, clean_db_url)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def known_code(monkeypatch):
    monkeypatch.setattr(verifications, "generate_otp", lambda: KNOWN_CODE)
    return KNOWN_CODE


def send(app, key, body=None):
    return app.test_client().post(URL, json={"email": "user@example.com"} if body is None else body,
                                  headers=bearer(key))


def rows(app):
    with app.app_context():
        return db.session.execute(sa.select(Verification).order_by(Verification.created_at)).scalars().all()


def only_row(app):
    (row,) = rows(app)
    return row


def sender_row(app, project_id, slot="primary"):
    with app.app_context():
        return db.session.execute(
            sa.select(EmailSender).where(EmailSender.project_id == project_id, EmailSender.slot == slot)
        ).scalar_one()


def row_status_elsewhere(app):
    """The row's status as a separate connection sees it, i.e. what is really committed."""
    other = sa.create_engine(app.config["DATABASE_URL"])
    try:
        with other.connect() as conn:
            return conn.execute(sa.text("select status from verifications")).scalar_one()
    finally:
        other.dispose()


def set_status_elsewhere(app, status):
    other = sa.create_engine(app.config["DATABASE_URL"])
    try:
        with other.begin() as conn:
            conn.execute(sa.text("update verifications set status = :s"), {"s": status})
    finally:
        other.dispose()


def assert_delivery_failed_answer(resp):
    assert resp.status_code == 502 and code_of(resp) == "delivery_failed"
    assert resp.get_json() == {"error": {"code": "delivery_failed", "message": GENERIC_MESSAGE}}
    text = resp.get_data(as_text=True) + str(dict(resp.headers))
    for secret in SECRET_VALUES:
        assert secret not in text


# -- success ----


def test_one_plain_email_leaves_from_the_primary_sender_and_the_row_becomes_sent(app, google, known_code):
    pid, key = setup_project(app)
    resp = send(app, key, {"email": "User@Example.com", "purpose": "signup"})
    assert resp.status_code == 201
    assert resp.get_json()["status"] == "sent"
    row = only_row(app)
    assert (row.status, row.sender_slot_used) == ("sent", "primary")
    assert row.last_sent_at is not None and row.verified_at is None and row.attempts == 0
    (token_call,) = google.tokens()
    assert token_call["data"]["refresh_token"] == REFRESH  # the stored token, decrypted
    (call,) = google.sent()
    assert call["headers"]["Authorization"] == f"Bearer {ACCESS}"
    message = message_of(call)
    assert message["To"] == "user@example.com" and message["From"] == ADDRESS
    assert message["Subject"] == SUBJECT
    assert not message.is_multipart() and message.get_content_type() == "text/plain"
    assert message["Cc"] is None and message["Bcc"] is None and message["Reply-To"] is None
    body = body_text_of(call)
    assert body == otp_message_text(KNOWN_CODE, 10)  # the default project setting is 10 minutes
    assert "signup" not in body and row.id not in body  # free text and ids stay out of the mail


def test_the_message_says_the_projects_own_expiry(app, google):
    _, key = setup_project(app, otp_expiry_minutes=3)
    assert send(app, key).status_code == 201
    assert "3 minutes" in body_text_of(google.sent()[0])


def test_the_row_is_committed_as_pending_before_gmail_is_called(app, google):
    _, key = setup_project(app)
    seen = []
    google.on_token = lambda: seen.append(("token", row_status_elsewhere(app)))
    google.on_send = lambda: seen.append(("send", row_status_elsewhere(app)))
    assert send(app, key).status_code == 201
    assert seen == [("token", "pending"), ("send", "pending")]
    assert row_status_elsewhere(app) == "sent"


def test_no_database_connection_is_held_while_google_is_called(app, google):
    _, key = setup_project(app)
    seen = []

    def probe():
        with app.app_context():
            seen.append(db.session.execute(sa.text(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                "AND state = 'idle in transaction'")).scalar())

    google.on_token = probe
    google.on_send = probe
    assert send(app, key).status_code == 201
    assert seen == [0, 0]


def test_a_sender_in_error_status_is_still_tried(app, google):
    """Only ``needs_reconnect`` is known to be unusable; ``error`` may have been a passing problem."""
    pid, key = setup_project(app, sender=False)
    connect_sender(app, pid, status="error")
    assert send(app, key).status_code == 201
    assert len(google.sent()) == 1


def test_each_project_sends_with_its_own_sender(app, google):
    a_id, a_key = setup_project(app, email="a@example.com", sender=False)
    b_id, b_key = setup_project(app, email="b@example.com", sender=False)
    connect_sender(app, a_id, refresh="1//refresh-of-a", address="a-sender@gmail.com")
    connect_sender(app, b_id, refresh="1//refresh-of-b", address="b-sender@gmail.com")
    assert send(app, b_key).status_code == 201
    assert send(app, a_key).status_code == 201
    assert [t["data"]["refresh_token"] for t in google.tokens()] == ["1//refresh-of-b", "1//refresh-of-a"]
    assert [message_of(c)["From"] for c in google.sent()] == ["b-sender@gmail.com", "a-sender@gmail.com"]


def test_a_successful_send_leaves_the_sender_row_alone(app, google):
    pid, key = setup_project(app)
    before = sender_row(app, pid)
    send(app, key)
    after = sender_row(app, pid)
    assert (after.status, after.last_error, after.last_tested_at, after.encrypted_refresh_token) == (
        before.status, before.last_error, before.last_tested_at, before.encrypted_refresh_token)


# -- Gmail refuses ----

REFUSALS = {
    "token_revoked": ("token", FakeResponse(400, {"error": "invalid_grant", "error_description": "leaked"})),
    "token_5xx": ("token", FakeResponse(503, {"error": {"message": "leaked " + REFRESH}})),
    "token_timeout": ("token", requests.exceptions.ConnectTimeout("secret-host")),
    "token_without_send_scope": ("token", FakeResponse(200, {**TOKEN_OK, "scope": "openid email"})),
    "send_quota": ("send", FakeResponse(429, {"error": {"errors": [{"reason": "rateLimitExceeded"}]}})),
    "send_5xx": ("send", FakeResponse(500, {"error": {"message": "leaked " + ACCESS}})),
    "send_refused": ("send", FakeResponse(403, {"error": {"errors": [{"reason": "forbidden"}], "message": "leaked"}})),
    "send_permission_gone": ("send", FakeResponse(403, {"error": {"errors": [{"reason": "insufficientPermissions"}]}})),
    "send_timeout": ("send", requests.exceptions.ReadTimeout("leaked " + ACCESS)),
    "send_connection": ("send", requests.exceptions.ConnectionError("secret-host")),
}


@pytest.mark.parametrize("name", sorted(REFUSALS))
def test_a_refused_send_marks_the_row_failed_and_answers_502(app, google, known_code, caplog, capsys, name):
    caplog.set_level(logging.DEBUG)
    _, key = setup_project(app)
    where, result = REFUSALS[name]
    setattr(google, where, result)
    resp = send(app, key)
    assert_delivery_failed_answer(resp)
    row = only_row(app)
    assert row.status == "failed"
    assert row.last_sent_at is None and row.sender_slot_used is None
    assert len(google.tokens()) == 1  # one try: no retry loop, no backup (Task 5.1)
    assert len(google.sent()) == (1 if where == "send" else 0)
    out = capsys.readouterr()
    for secret in LOG_SECRETS:
        assert secret not in caplog.text and secret not in out.out + out.err, secret
    assert "Verification email not sent for project" in caplog.text


@pytest.mark.parametrize("name", ["token_revoked", "send_5xx", "send_refused"])
def test_a_failed_send_does_not_change_the_senders_status(app, google, name):
    """Flagging the sender after a failure is Task 5.1.4; 4.1.6 leaves the row as it was."""
    pid, key = setup_project(app)
    before = sender_row(app, pid)
    where, result = REFUSALS[name]
    setattr(google, where, result)
    assert send(app, key).status_code == 502
    after = sender_row(app, pid)
    assert (after.status, after.last_error, after.last_tested_at, after.encrypted_refresh_token) == (
        before.status, before.last_error, before.last_tested_at, before.encrypted_refresh_token)


def test_a_failed_request_can_be_repeated_and_each_try_is_its_own_row(app, google):
    _, key = setup_project(app)
    google.send = FakeResponse(500, {})
    assert send(app, key).status_code == 502
    google.send = FakeResponse(200, {"id": "m2"})
    assert send(app, key).status_code == 201
    assert sorted(r.status for r in rows(app)) == ["failed", "sent"]


# -- no usable primary sender (Task 4.1.7): 409, nothing saved, nothing sent ----


def _no_sender(app, pid):
    pass


def _backup_only(app, pid):
    connect_sender(app, pid, slot="backup")  # the backup is not used by 4.1.6 or 4.1.7


def _needs_reconnect(app, pid):
    connect_sender(app, pid, status="needs_reconnect")


@pytest.mark.parametrize("prepare", [_no_sender, _backup_only, _needs_reconnect],
                         ids=lambda f: f.__name__.removeprefix("_"))
def test_no_usable_primary_sender_is_a_409_and_creates_nothing(app, google, caplog, prepare):
    caplog.set_level(logging.DEBUG)
    pid, key = setup_project(app, sender=False)
    prepare(app, pid)
    resp = send(app, key)
    assert resp.status_code == 409 and code_of(resp) == "no_sender_connected"
    assert resp.get_json() == {"error": {"code": "no_sender_connected", "message": NO_SENDER_MESSAGE}}
    assert rows(app) == [] and google.calls == []
    assert "Verification email not sent" not in caplog.text  # nothing was attempted


def test_the_409_is_the_same_for_every_kind_of_missing_sender(app, google):
    a_id, a_key = setup_project(app, email="a@example.com", sender=False)
    b_id, b_key = setup_project(app, email="b@example.com", sender=False)
    connect_sender(app, b_id, status="needs_reconnect")
    first, second = send(app, a_key), send(app, b_key)
    assert first.status_code == second.status_code == 409
    assert first.get_json() == second.get_json()


def test_connecting_a_sender_makes_the_same_key_work(app, google):
    pid, key = setup_project(app, sender=False)
    assert send(app, key).status_code == 409
    connect_sender(app, pid)
    assert send(app, key).status_code == 201
    assert [r.status for r in rows(app)] == ["sent"]


def test_reconnecting_a_flagged_sender_makes_the_same_key_work(app, google):
    pid, key = setup_project(app, sender=False)
    connect_sender(app, pid, status="needs_reconnect")
    assert send(app, key).status_code == 409
    with app.app_context():
        db.session.execute(sa.update(EmailSender).values(status="connected"))
        db.session.commit()
    assert send(app, key).status_code == 201


def test_a_bad_request_is_a_400_before_the_sender_is_looked_at(app, google):
    _, key = setup_project(app, sender=False)
    resp = send(app, key, {"email": "nope"})
    assert resp.status_code == 400 and code_of(resp) == "validation_error"


def test_a_bad_key_is_a_401_before_the_sender_is_looked_at(app, google):
    setup_project(app, sender=False)
    resp = app.test_client().post(URL, json={"email": "user@example.com"})
    assert resp.status_code == 401 and code_of(resp) == "missing_api_key"


def test_a_sender_removed_between_the_check_and_the_send_is_the_same_409(app, google, monkeypatch):
    """The check passed, then the customer disconnected: a failed row is kept, the answer is still 409."""
    _, key = setup_project(app)
    real_create = api_module.create_otp_verification

    def create_then_disconnect(*args, **kwargs):
        created = real_create(*args, **kwargs)
        other = sa.create_engine(app.config["DATABASE_URL"])
        try:
            with other.begin() as conn:
                conn.execute(sa.text("delete from email_senders"))
        finally:
            other.dispose()
        return created

    monkeypatch.setattr(api_module, "create_otp_verification", create_then_disconnect)
    resp = send(app, key)
    assert resp.status_code == 409 and code_of(resp) == "no_sender_connected"
    assert only_row(app).status == "failed" and google.calls == []


def test_a_database_error_in_the_sender_check_is_a_500_and_creates_nothing(app, google, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    _, key = setup_project(app)
    armed = {"on": False}
    real_check = api_module.primary_sender_problem

    def check_then_fail(project_id):
        armed["on"] = True  # the next statement is the sender read
        try:
            return real_check(project_id)
        finally:
            armed["on"] = False

    real_execute = db.session.execute

    def flaky_execute(*args, **kwargs):
        if armed["on"]:
            raise OperationalError("SELECT secret-sql", {}, Exception("password=hunter2"))
        return real_execute(*args, **kwargs)

    monkeypatch.setattr(api_module, "primary_sender_problem", check_then_fail)
    monkeypatch.setattr(db.session, "execute", flaky_execute)
    resp = send(app, key)
    monkeypatch.setattr(db.session, "execute", real_execute)
    assert resp.status_code == 500 and code_of(resp) == "internal_error"
    assert rows(app) == [] and google.calls == []
    assert "OperationalError" in caplog.text
    for leak in ("secret-sql", "hunter2"):
        assert leak not in caplog.text + resp.get_data(as_text=True)


# -- the sender cannot be used (no call to Google at all) ----


def _unusable_google_unset(app, pid):
    connect_sender(app, pid)
    app.config["GOOGLE_CLIENT_ID"] = ""  # checked on every request


def _unusable_unreadable_token(app, pid):
    connect_sender(app, pid)
    with app.app_context():
        db.session.execute(sa.update(EmailSender).values(encrypted_refresh_token="not-a-fernet-token"))
        db.session.commit()


@pytest.mark.parametrize("prepare", [
    _unusable_google_unset, _unusable_unreadable_token,
], ids=lambda f: f.__name__.removeprefix("_unusable_"))
def test_an_unusable_primary_sender_fails_without_calling_google(app, google, caplog, prepare):
    caplog.set_level(logging.DEBUG)
    pid, key = setup_project(app, sender=False)
    prepare(app, pid)
    assert_delivery_failed_answer(send(app, key))
    assert google.calls == []
    row = only_row(app)
    assert row.status == "failed" and row.sender_slot_used is None
    assert "Verification email not sent for project" in caplog.text


def test_a_missing_encryption_key_fails_without_calling_google(app, google, monkeypatch):
    _, key = setup_project(app)

    def no_key(_value):
        raise TokenCryptoNotConfigured()

    monkeypatch.setattr(otp_delivery, "decrypt_token", no_key)
    assert_delivery_failed_answer(send(app, key))
    assert google.calls == [] and only_row(app).status == "failed"


# -- our own faults ----


def test_a_bug_while_sending_leaves_a_failed_row_and_a_clean_500(app, google, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    _, key = setup_project(app)

    def boom(*args, **kwargs):
        raise RuntimeError("boom " + REFRESH + " " + KNOWN_CODE)

    monkeypatch.setattr(otp_delivery, "send_project_message", boom)
    resp = send(app, key)
    assert resp.status_code == 500 and code_of(resp) == "internal_error"
    assert only_row(app).status == "failed"
    assert "RuntimeError" in caplog.text
    for secret in (REFRESH, KNOWN_CODE, "boom"):
        assert secret not in caplog.text and secret not in resp.get_data(as_text=True)


def test_if_the_result_cannot_be_saved_after_gmail_accepted_the_client_gets_a_500(app, google, monkeypatch, caplog):
    """The mail left but the row cannot say ``sent``: the code could not be verified, so no success."""
    caplog.set_level(logging.DEBUG)
    _, key = setup_project(app)
    armed = {"on": False}
    google.on_send = lambda: armed.update(on=True)
    real_commit = db.session.commit

    def flaky():
        if armed["on"]:
            raise OperationalError("UPDATE secret-sql", {"p": 1}, Exception("password=hunter2"))
        return real_commit()

    monkeypatch.setattr(db.session, "commit", flaky)
    resp = send(app, key)
    monkeypatch.setattr(db.session, "commit", real_commit)
    assert resp.status_code == 500 and code_of(resp) == "internal_error"
    assert len(google.sent()) == 1
    assert only_row(app).status == "pending"  # honest: nothing was recorded
    text = caplog.text + resp.get_data(as_text=True)
    assert "OperationalError" in caplog.text
    for leak in ("secret-sql", "hunter2"):
        assert leak not in text
    armed["on"] = False
    assert send(app, key).status_code == 201  # the session recovered


def test_a_row_changed_meanwhile_is_not_overwritten_and_is_not_reported_as_sent(app, google):
    _, key = setup_project(app)
    google.on_send = lambda: set_status_elsewhere(app, "expired")
    resp = send(app, key)
    assert resp.status_code == 500 and code_of(resp) == "internal_error"
    assert only_row(app).status == "expired"


def test_a_failed_result_that_cannot_be_saved_still_answers_502(app, google, monkeypatch):
    _, key = setup_project(app)
    google.token = FakeResponse(400, {"error": "invalid_grant"})
    armed = {"on": False}
    google.on_token = lambda: armed.update(on=True)
    real_commit = db.session.commit

    def flaky():
        if armed["on"]:
            raise OperationalError("UPDATE", {}, Exception("down"))
        return real_commit()

    monkeypatch.setattr(db.session, "commit", flaky)
    resp = send(app, key)
    monkeypatch.setattr(db.session, "commit", real_commit)
    assert_delivery_failed_answer(resp)
    assert only_row(app).status == "pending"  # it expires; nothing was mailed


def test_a_database_error_reading_the_sender_is_a_500_and_a_failed_row(app, google, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    _, key = setup_project(app)
    armed = {"on": False}
    real_create = api_module.create_otp_verification

    def create_then_arm(*args, **kwargs):
        created = real_create(*args, **kwargs)
        armed["on"] = True
        return created

    real_execute = db.session.execute

    def flaky_execute(*args, **kwargs):
        if armed["on"]:
            armed["on"] = False  # only the first statement after the row was saved (the sender read)
            raise OperationalError("SELECT secret-sql", {}, Exception("password=hunter2"))
        return real_execute(*args, **kwargs)

    monkeypatch.setattr(api_module, "create_otp_verification", create_then_arm)
    monkeypatch.setattr(db.session, "execute", flaky_execute)
    resp = send(app, key)
    monkeypatch.setattr(db.session, "execute", real_execute)
    assert resp.status_code == 500 and code_of(resp) == "internal_error"
    assert google.calls == []
    assert only_row(app).status == "failed"
    assert "OperationalError" in caplog.text
    for leak in ("secret-sql", "hunter2"):
        assert leak not in caplog.text + resp.get_data(as_text=True)


# -- nothing sensitive anywhere ----


def test_the_code_and_tokens_are_only_in_the_mail_itself(app, google, known_code, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    pid, key = setup_project(app)
    resp = send(app, key)
    out = capsys.readouterr()
    assert resp.status_code == 201
    visible = resp.get_data(as_text=True) + str(dict(resp.headers)) + caplog.text + out.out + out.err
    for secret in (KNOWN_CODE, REFRESH, ACCESS, GOOD["GOOGLE_CLIENT_SECRET"]):
        assert secret not in visible, secret
    assert KNOWN_CODE in body_text_of(google.sent()[0])  # ...and there it must be
    with app.app_context():
        for record in db.session.execute(sa.text("select * from verifications")).all():
            for value in record:
                if isinstance(value, str) and len(value) == 64:
                    continue  # the keyed code hash: hex that may by chance hold six digits
                assert KNOWN_CODE not in str(value)
    assert REFRESH not in str(sender_row(app, pid).encrypted_refresh_token)


def test_invalid_requests_never_reach_google(app, google):
    _, key = setup_project(app)
    for body in ({}, {"email": "nope"}, {"email": "a@b.co", "code": "123456"}):
        assert send(app, key, body).status_code == 400
    assert google.calls == [] and rows(app) == []


def test_a_disabled_project_cannot_send_mail(app, google):
    pid, key = setup_project(app, status="disabled")
    resp = send(app, key)
    assert resp.status_code == 403 and code_of(resp) == "project_disabled"
    assert google.calls == [] and rows(app) == []
