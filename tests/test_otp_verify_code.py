"""Task 4.2.5: the code is compared in constant time; a miss is counted, committed and reported.

The right code verifies (4.2.7, own tests); these tests use right codes only where it matters. Lock-out at
``max_attempts`` is 4.2.6; here only the guard that keeps ``attempts <= max_attempts`` is tested.
"""
import inspect
from datetime import timedelta
from unittest import mock

import pytest

from api_helpers import code_of
from otp_helpers import make_otp_app, setup_project
from app import api, otp, verifications
from app.api_errors import ERROR_CODES
from app.extensions import db
from test_otp_verify_lookup import add_verification, verify
from test_otp_verify_state import stored

SECRET = "test-only"
VID = "ver_" + "a1b2c3d4e5f6g7h8i9j0k1l2"


# ---- No database -----------------------------------------------------------------------------


def test_otp_matches_right_wrong_and_missing_hash():
    h = otp.hash_otp(SECRET, VID, "123456")
    assert otp.otp_matches(SECRET, VID, "123456", h)
    assert not otp.otp_matches(SECRET, VID, "123457", h)
    assert not otp.otp_matches(SECRET, VID, "123456", None)
    assert not otp.otp_matches(SECRET, VID, "123456", "")
    assert not otp.otp_matches("other-secret", VID, "123456", h)
    assert not otp.otp_matches(SECRET, "ver_" + "b" * 24, "123456", h)  # bound to the row
    assert not otp.otp_matches(SECRET, VID, "123456", "é" * 64)          # non-ASCII stored value: no crash


def test_comparison_uses_compare_digest():
    assert "hmac.compare_digest" in inspect.getsource(otp.otp_matches)
    h = otp.hash_otp(SECRET, VID, "123456")
    with mock.patch.object(otp.hmac, "compare_digest", wraps=otp.hmac.compare_digest) as spy:
        otp.otp_matches(SECRET, VID, "000000", h)
    assert spy.call_count == 1


def test_invalid_code_is_registered_and_carries_details():
    assert ERROR_CODES["invalid_code"][0] == 400
    err = api.ApiError("invalid_code", details={"attempts_remaining": 3})
    assert err.details == {"attempts_remaining": 3}


# ---- Real database ---------------------------------------------------------------------------


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY=SECRET)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def seed(app, **extra):
    pid, key = setup_project(app, sender=False)
    return key, add_verification(app, pid, status="sent", **extra)


def call(app, key, vid, code):
    return verify(app, key, {"verification_id": vid, "code": code})


def test_wrong_code_counts_commits_and_reports_remaining(api_app):
    key, vid = seed(api_app, max_attempts=5)
    resp = call(api_app, key, vid, "000000")
    assert (resp.status_code, code_of(resp)) == (400, "invalid_code")
    err = resp.get_json()["error"]
    assert err["attempts_remaining"] == 4 and set(err) == {"code", "message", "attempts_remaining"}
    assert stored(api_app, vid).attempts == 1 and stored(api_app, vid).status == "sent"
    assert call(api_app, key, vid, "000001").get_json()["error"]["attempts_remaining"] == 3
    assert stored(api_app, vid).attempts == 2


def test_right_code_verifies_and_does_not_count_an_attempt(api_app):
    key, vid = seed(api_app, attempts=2)
    resp = call(api_app, key, vid, "123456")
    assert resp.status_code == 200
    after = stored(api_app, vid)
    assert after.attempts == 2 and after.status == "verified"


def test_a_miss_after_a_hit_is_already_verified_and_not_counted(api_app):
    key, vid = seed(api_app)
    call(api_app, key, vid, "123456")
    assert code_of(call(api_app, key, vid, "111111")) == "already_verified"
    assert stored(api_app, vid).attempts == 0


def test_code_is_not_echoed_or_stored(api_app):
    key, vid = seed(api_app)
    resp = call(api_app, key, vid, "654321")
    assert "654321" not in resp.get_data(as_text=True)
    assert stored(api_app, vid).code_hash == otp.hash_otp(SECRET, vid, "123456")


def test_leading_zero_codes_compare_correctly(api_app):
    key, vid = seed(api_app, code="004200")
    assert code_of(call(api_app, key, vid, "004201")) == "invalid_code"
    assert call(api_app, key, vid, "004200").status_code == 200


def test_a_spent_hash_never_matches(api_app):
    key, vid = seed(api_app)
    with api_app.app_context():
        db.session.execute(db.text("UPDATE verifications SET code_hash = NULL WHERE id = :i"), {"i": vid})
        db.session.commit()
    resp = call(api_app, key, vid, "123456")
    assert code_of(resp) == "invalid_code"


def test_row_at_max_attempts_is_not_compared_or_counted(api_app):
    key, vid = seed(api_app, attempts=5, max_attempts=5)
    for c in ("123456", "000000"):
        resp = call(api_app, key, vid, c)
        assert (resp.status_code, code_of(resp)) == (429, "too_many_attempts")
    after = stored(api_app, vid)
    assert after.attempts == 5 and after.status == "locked"  # repaired, never compared


def test_last_attempt_reports_zero_remaining_and_locks(api_app):
    key, vid = seed(api_app, attempts=4, max_attempts=5)
    resp = call(api_app, key, vid, "000000")
    assert (resp.status_code, code_of(resp)) == (400, "invalid_code")
    assert resp.get_json()["error"]["attempts_remaining"] == 0
    after = stored(api_app, vid)
    assert after.attempts == 5 and after.status == "locked"


def test_state_checks_still_come_first(api_app):
    pid, key = setup_project(api_app, email="c@example.com", sender=False)
    vid = add_verification(api_app, pid, status="failed", attempts=1)
    assert code_of(call(api_app, key, vid, "000000")) == "not_sent"
    assert stored(api_app, vid).attempts == 1


def test_count_write_failure_is_a_500_and_nothing_is_counted(api_app, monkeypatch):
    import sqlalchemy as sa
    key, vid = seed(api_app)
    real = db.session.commit

    def boom():
        raise sa.exc.OperationalError("COMMIT", {}, Exception("secret detail"))

    monkeypatch.setattr(verifications.db.session, "commit", boom)
    resp = call(api_app, key, vid, "000000")
    monkeypatch.setattr(verifications.db.session, "commit", real)
    assert (resp.status_code, code_of(resp)) == (500, "internal_error")
    assert "secret detail" not in resp.get_data(as_text=True)
    assert stored(api_app, vid).attempts == 0
