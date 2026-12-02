"""Task 4.2.6: the miss that reaches ``max_attempts`` locks the verification; later calls are 429.

A locked verification refuses even the right code, without comparing it and without changing
any column.
"""
import pytest

from api_helpers import code_of
from otp_helpers import make_otp_app, setup_project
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


def call(app, key, vid, code):
    return verify(app, key, {"verification_id": vid, "code": code})


def test_five_misses_lock_and_the_sixth_call_is_429(api_app):
    key, vid = seed(api_app, max_attempts=5)
    for n in range(5):
        resp = call(api_app, key, vid, "00000%d" % n)
        assert code_of(resp) == "invalid_code"
        assert resp.get_json()["error"]["attempts_remaining"] == 4 - n
        assert stored(api_app, vid).status == ("locked" if n == 4 else "sent")
    resp = call(api_app, key, vid, "000009")
    assert (resp.status_code, code_of(resp)) == (429, "too_many_attempts")


def test_the_right_code_is_refused_once_locked(api_app):
    key, vid = seed(api_app, max_attempts=2)
    call(api_app, key, vid, "000000")
    call(api_app, key, vid, "000001")
    resp = call(api_app, key, vid, "123456")
    assert (resp.status_code, code_of(resp)) == (429, "too_many_attempts")


def test_a_locked_row_is_not_touched_by_later_calls(api_app):
    key, vid = seed(api_app, max_attempts=1)
    call(api_app, key, vid, "000000")
    before = stored(api_app, vid)
    for c in ("123456", "000000", "999999"):
        assert code_of(call(api_app, key, vid, c)) == "too_many_attempts"
    assert stored(api_app, vid) == before
    assert before.status == "locked" and before.attempts == 1


def test_right_code_before_the_limit_does_not_lock_or_count(api_app):
    key, vid = seed(api_app, attempts=3, max_attempts=4)
    assert call(api_app, key, vid, "123456").status_code == 200
    after = stored(api_app, vid)
    assert after.attempts == 3 and after.status == "verified"


def test_one_attempt_projects_lock_on_the_first_miss(api_app):
    key, vid = seed(api_app, max_attempts=1)
    resp = call(api_app, key, vid, "000000")
    assert resp.get_json()["error"]["attempts_remaining"] == 0
    assert stored(api_app, vid).status == "locked"


def test_locking_one_verification_does_not_affect_another(api_app):
    pid, key = setup_project(api_app, sender=False)
    a = add_verification(api_app, pid, status="sent", max_attempts=1)
    b = add_verification(api_app, pid, status="sent", max_attempts=1)
    call(api_app, key, a, "000000")
    assert stored(api_app, a).status == "locked" and stored(api_app, b).status == "sent"
    assert call(api_app, key, b, "123456").status_code == 200
