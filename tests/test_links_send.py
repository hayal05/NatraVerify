"""Task 4.4.3: ``POST /api/v1/links/send``. Real PostgreSQL, Gmail mocked.

The same flow as ``/otp/send`` with a link instead of a code: row saved as ``pending`` before the
mail, ``sent`` only after Gmail accepted, ``failed`` otherwise; only the token's SHA-256 is stored;
the link is built from ``APP_BASE_URL``; ``Idempotency-Key`` works and is tied to this endpoint.
(The verify side, 4.4.4 onward, has its own tests; 4.4.8 is the full link test task.)
"""
import hashlib
import re

import pytest
import sqlalchemy as sa

from api_helpers import bearer, code_of
from oauth_helpers import FakeResponse
from otp_helpers import Google, body_text_of, make_otp_app, message_of, setup_project
from app.extensions import db
from app.models import Project

URL = "/api/v1/links/send"
BASE = "https://evaas.example.com"
LINK_RE = re.compile(re.escape(BASE) + r"/api/v1/links/verify/([A-Za-z0-9_-]{43})")


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="test-only", APP_BASE_URL=BASE)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def google(monkeypatch):
    fake = Google()
    monkeypatch.setattr("requests.post", fake)
    return fake


def send(app, key, body=None, **kw):
    body = {"email": "user@example.com"} if body is None else body
    return app.test_client().post(URL, json=body, headers=bearer(key), **kw)


def rows(app):
    with app.app_context():
        return [dict(r) for r in db.session.execute(
            sa.text("SELECT * FROM verifications ORDER BY created_at")).mappings()]


def token_in(call):
    return LINK_RE.search(body_text_of(call)).group(1)


# ---- the answer and the row ------------------------------------------------------------------


def test_a_link_is_mailed_and_the_answer_has_no_token(api_app, google):
    _, key = setup_project(api_app)
    resp = send(api_app, key, {"email": "User@Example.com", "purpose": "signup"})
    assert resp.status_code == 201 and resp.headers["Cache-Control"] == "no-store"
    body = resp.get_json()
    assert set(body) == {"verification_id", "status", "expires_at"} and body["status"] == "sent"
    token = token_in(google.sent()[0])
    assert token not in resp.get_data(as_text=True) and "/links/verify" not in resp.get_data(as_text=True)
    assert message_of(google.sent()[0])["To"] == "user@example.com"


def test_only_the_hash_of_the_token_is_stored(api_app, google):
    _, key = setup_project(api_app)
    send(api_app, key)
    (row,) = rows(api_app)
    token = token_in(google.sent()[0])
    assert row["token_hash"] == hashlib.sha256(token.encode()).hexdigest()
    assert token not in str(row.values())
    assert (row["type"], row["status"], row["code_hash"], row["recipient"], row["purpose"]) == (
        "link", "sent", None, "user@example.com", "verification")
    assert row["sender_slot_used"] == "primary" and row["last_sent_at"] is not None


def test_every_link_is_different(api_app, google):
    _, key = setup_project(api_app)
    send(api_app, key)
    send(api_app, key)
    first, second = (token_in(c) for c in google.sent())
    assert first != second and len({r["token_hash"] for r in rows(api_app)}) == 2


def test_the_expiry_is_the_projects_link_expiry(api_app, google):
    pid, key = setup_project(api_app, link_expiry_minutes=45)
    send(api_app, key)
    (row,) = rows(api_app)
    assert 44 * 60 < (row["expires_at"] - row["created_at"]).total_seconds() <= 45 * 60 + 5


def test_the_link_comes_from_app_base_url_not_the_host_header(api_app, google):
    _, key = setup_project(api_app)
    send(api_app, key, headers={"Host": "attacker.example"})
    assert LINK_RE.search(body_text_of(google.sent()[0]))
    assert "attacker.example" not in body_text_of(google.sent()[0])


def test_the_mail_text_is_fixed_and_has_no_purpose(api_app, google):
    _, key = setup_project(api_app)
    send(api_app, key, {"email": "user@example.com", "purpose": "secret-flow"})
    text = body_text_of(google.sent()[0])
    assert "secret-flow" not in text and "expires in" in text
    assert message_of(google.sent()[0])["Subject"] == "Verify your email address"


def test_the_row_is_saved_pending_before_the_mail_leaves(api_app, google):
    _, key = setup_project(api_app)
    seen = []
    google.on_send = lambda: seen.append([(r["status"], r["type"]) for r in rows(api_app)])
    assert send(api_app, key).status_code == 201
    assert seen == [[("pending", "link")]] and rows(api_app)[0]["status"] == "sent"


# ---- refusals change nothing -------------------------------------------------------------------


@pytest.mark.parametrize("body", [{}, {"email": "nope"}, {"email": "a@example.com", "x": 1},
                                  {"email": "a@example.com", "purpose": "BAD"}])
def test_an_invalid_body_saves_and_sends_nothing(api_app, google, body):
    _, key = setup_project(api_app)
    assert send(api_app, key, body).status_code == 400
    assert rows(api_app) == [] and google.calls == []


def test_a_redirect_url_is_refused_until_it_is_supported(api_app, google):
    _, key = setup_project(api_app)
    resp = send(api_app, key, {"email": "a@example.com", "redirect_url": "https://app.example.com/done"})
    assert (resp.status_code, code_of(resp)) == (400, "validation_error")
    assert "redirect_url" in resp.get_json()["error"]["message"] and "app.example.com" not in resp.get_data(as_text=True)
    assert rows(api_app) == [] and google.calls == []


def test_a_bad_redirect_url_is_a_validation_error_too(api_app, google):
    _, key = setup_project(api_app)
    assert send(api_app, key, {"email": "a@example.com", "redirect_url": "http://x.example/"}).status_code == 400


def test_the_key_is_required(api_app, google):
    resp = api_app.test_client().post(URL, json={"email": "a@example.com"})
    assert resp.status_code == 401 and rows(api_app) == [] and google.calls == []


def test_no_sender_is_a_409_and_nothing_is_saved(api_app, google):
    _, key = setup_project(api_app, sender=False)
    resp = send(api_app, key)
    assert (resp.status_code, code_of(resp)) == (409, "no_sender_connected")
    assert rows(api_app) == [] and google.calls == []


def test_a_missing_app_base_url_is_a_500_with_nothing_saved_or_sent(make_app, clean_db_url, monkeypatch, caplog):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="test-only", APP_BASE_URL="")
    fake = Google()
    monkeypatch.setattr("requests.post", fake)
    _, key = setup_project(app)
    resp = send(app, key, headers={"Host": "attacker.example"})
    assert (resp.status_code, code_of(resp)) == (500, "internal_error")
    assert rows(app) == [] and fake.calls == []
    assert "attacker.example" not in caplog.text and "APP_BASE_URL" in caplog.text
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_a_missing_app_base_url_gives_the_idempotency_key_back(make_app, clean_db_url, monkeypatch):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="test-only", APP_BASE_URL="")
    monkeypatch.setattr("requests.post", Google())
    _, key = setup_project(app)
    assert send(app, key, headers={"Idempotency-Key": "k1"}).status_code == 500
    assert send(app, key, headers={"Idempotency-Key": "k1"}).status_code == 500   # not "in progress"
    with app.app_context():
        assert db.session.execute(sa.text("SELECT count(*) FROM idempotency_keys")).scalar_one() == 0
        db.session.remove()
        db.engine.dispose()


def test_a_refused_mail_is_a_502_and_the_row_is_failed(api_app, google):
    _, key = setup_project(api_app)
    google.send = FakeResponse(500, {})
    resp = send(api_app, key)
    assert (resp.status_code, code_of(resp)) == (502, "delivery_failed")
    (row,) = rows(api_app)
    assert row["status"] == "failed" and row["last_sent_at"] is None
    assert "verify/" not in resp.get_data(as_text=True)


# ---- idempotency -------------------------------------------------------------------------------


def test_the_same_key_and_request_mails_one_link(api_app, google):
    _, key = setup_project(api_app)
    first = send(api_app, key, headers={"Idempotency-Key": "abc"})
    again = send(api_app, key, headers={"Idempotency-Key": "abc"})
    assert first.status_code == again.status_code == 201
    assert again.get_json() == first.get_json() and again.headers["Idempotent-Replayed"] == "true"
    assert len(google.sent()) == 1 and len(rows(api_app)) == 1


def test_the_same_key_with_another_address_conflicts(api_app, google):
    _, key = setup_project(api_app)
    send(api_app, key, headers={"Idempotency-Key": "abc"})
    resp = send(api_app, key, {"email": "other@example.com"}, headers={"Idempotency-Key": "abc"})
    assert (resp.status_code, code_of(resp)) == (409, "idempotency_conflict")
    assert len(google.sent()) == 1


def test_a_key_used_for_an_otp_conflicts_on_the_link_endpoint_and_back(api_app, google):
    _, key = setup_project(api_app)
    otp = api_app.test_client().post("/api/v1/otp/send", json={"email": "user@example.com"},
                                     headers={**bearer(key), "Idempotency-Key": "shared"})
    assert otp.status_code == 201
    resp = send(api_app, key, headers={"Idempotency-Key": "shared"})
    assert (resp.status_code, code_of(resp)) == (409, "idempotency_conflict")
    assert len(google.sent()) == 1


def test_a_failed_send_gives_the_key_back_so_a_retry_works(api_app, google):
    _, key = setup_project(api_app)
    google.send = FakeResponse(500, {})
    assert send(api_app, key, headers={"Idempotency-Key": "r"}).status_code == 502
    google.send = FakeResponse(200, {"id": "m"})
    assert send(api_app, key, headers={"Idempotency-Key": "r"}).status_code == 201


# ---- the OTP endpoint is untouched -------------------------------------------------------------


def test_otp_send_still_mails_a_code_with_the_original_subject(api_app, google):
    _, key = setup_project(api_app)
    resp = api_app.test_client().post("/api/v1/otp/send", json={"email": "user@example.com"}, headers=bearer(key))
    assert resp.status_code == 201
    assert message_of(google.sent()[0])["Subject"] == "Your verification code"
    assert "verification code is" in body_text_of(google.sent()[0])


def test_no_secret_is_logged(api_app, google, caplog):
    import logging
    _, key = setup_project(api_app)
    with caplog.at_level(logging.DEBUG):
        send(api_app, key)
        google.send = FakeResponse(500, {})
        send(api_app, key)
    token = token_in(google.sent()[0])
    assert token not in caplog.text and "user@example.com" not in caplog.text and "/links/verify" not in caplog.text
