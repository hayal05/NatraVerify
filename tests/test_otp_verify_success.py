"""Task 4.2.7: the right code marks the verification ``verified`` once, and spends the code."""
import logging
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from api_helpers import code_of
from otp_helpers import make_otp_app, setup_project
from app import verifications
from app.extensions import db
from test_otp_verify_lookup import add_verification, verify
from test_otp_verify_state import stored


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="test-only")
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def seed(app, **extra):
    pid, key = setup_project(app, sender=False)
    return key, add_verification(app, pid, status="sent", **extra)


def call(app, key, vid, code="123456"):
    return verify(app, key, {"verification_id": vid, "code": code})


def test_success_answer_and_stored_row(api_app):
    key, vid = seed(api_app, attempts=1)
    before = datetime.now(timezone.utc).replace(microsecond=0)
    resp = call(api_app, key, vid)
    assert resp.status_code == 200 and resp.headers["Cache-Control"] == "no-store"
    body = resp.get_json()
    assert set(body) == {"verification_id", "status", "verified_at"}
    assert body["verification_id"] == vid and body["status"] == "verified"
    assert body["verified_at"].endswith("Z") and "123456" not in resp.get_data(as_text=True)
    row = stored(api_app, vid)
    assert row.status == "verified" and row.attempts == 1
    assert row.verified_at >= before and row.verified_at <= datetime.now(timezone.utc)
    assert row.code_hash is None  # the code is spent


def test_the_same_code_cannot_succeed_twice(api_app):
    key, vid = seed(api_app)
    assert call(api_app, key, vid).status_code == 200
    again = call(api_app, key, vid)
    assert (again.status_code, code_of(again)) == (409, "already_verified")
    first_time = stored(api_app, vid).verified_at
    call(api_app, key, vid)
    assert stored(api_app, vid).verified_at == first_time


def test_wrong_code_does_not_verify(api_app):
    key, vid = seed(api_app)
    assert call(api_app, key, vid, "000000").status_code == 400
    row = stored(api_app, vid)
    assert row.status == "sent" and row.verified_at is None and row.code_hash is not None


def test_expired_or_locked_or_unsent_never_verify_with_the_right_code(api_app):
    pid, key = setup_project(api_app, sender=False)
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    cases = [dict(status="sent", expires_at=past), dict(status="locked"),
             dict(status="pending"), dict(status="failed"), dict(status="expired")]
    for extra in cases:
        vid = add_verification(api_app, pid, **extra)
        assert call(api_app, key, vid).status_code != 200, extra
        assert stored(api_app, vid).status != "verified" and stored(api_app, vid).verified_at is None


def test_another_projects_key_cannot_verify(api_app):
    key, vid = seed(api_app)
    _, other_key = setup_project(api_app, email="b@example.com", sender=False)
    assert call(api_app, other_key, vid).status_code == 404
    assert stored(api_app, vid).status == "sent"


def test_a_failed_write_is_a_500_and_the_code_stays_usable(api_app, monkeypatch):
    key, vid = seed(api_app)
    real = db.session.commit

    def boom():
        raise sa.exc.OperationalError("COMMIT", {}, Exception("secret detail"))

    monkeypatch.setattr(verifications.db.session, "commit", boom)
    resp = call(api_app, key, vid)
    monkeypatch.setattr(verifications.db.session, "commit", real)
    assert (resp.status_code, code_of(resp)) == (500, "internal_error")
    assert "secret detail" not in resp.get_data(as_text=True)
    row = stored(api_app, vid)
    assert row.status == "sent" and row.verified_at is None and row.code_hash is not None
    assert call(api_app, key, vid).status_code == 200  # nothing was lost


def test_the_code_is_never_logged(api_app, caplog):
    key, vid = seed(api_app, code="424242")
    with caplog.at_level(logging.DEBUG):
        call(api_app, key, vid, "424242")
    assert "424242" not in caplog.text


def test_verifying_one_row_leaves_the_others_alone(api_app):
    pid, key = setup_project(api_app, sender=False)
    a = add_verification(api_app, pid, status="sent")
    b = add_verification(api_app, pid, status="sent")
    call(api_app, key, a)
    assert stored(api_app, b).status == "sent" and stored(api_app, b).code_hash is not None
