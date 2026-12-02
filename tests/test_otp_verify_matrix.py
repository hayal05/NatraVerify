"""Task 4.2.9: the consolidated test for ``POST /api/v1/otp/verify``.

The task names six cases: correct, wrong, expired, too many attempts, already verified, wrong
project. Each was tested while its piece was built, on rows inserted directly. This file does
two jobs:

1. ``REQUIRED`` maps each case to those tests, and a test (no database) fails if one is renamed
   or deleted.
2. The gap: all six cases through the REAL flow. The code comes out of the mail that
   ``/otp/send`` sent (Gmail mocked), not from a row built by a helper, so the hash written by
   send and the hash read by verify are proved to agree.
"""
import ast
import pathlib
import re
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from api_helpers import bearer, code_of
from otp_helpers import Google, body_text_of, make_otp_app, setup_project
from app.extensions import db

TESTS = pathlib.Path(__file__).resolve().parent

REQUIRED = {
    "correct": [
        ("test_otp_verify_success.py", "test_success_answer_and_stored_row"),
        ("test_otp_verify_success.py", "test_the_same_code_cannot_succeed_twice"),
        ("test_otp_verify_code.py", "test_leading_zero_codes_compare_correctly"),
    ],
    "wrong": [
        ("test_otp_verify_code.py", "test_wrong_code_counts_commits_and_reports_remaining"),
        ("test_otp_verify_code.py", "test_count_write_failure_is_a_500_and_nothing_is_counted"),
        ("test_otp_verify_success.py", "test_wrong_code_does_not_verify"),
    ],
    "expired": [
        ("test_otp_verify_state.py", "test_a_sent_row_past_its_time_is_stored_as_expired"),
        ("test_otp_verify_state.py", "test_a_sent_row_expires_at_the_instant_not_after"),
        ("test_otp_verify_success.py", "test_expired_or_locked_or_unsent_never_verify_with_the_right_code"),
    ],
    "too many attempts": [
        ("test_otp_verify_lockout.py", "test_five_misses_lock_and_the_sixth_call_is_429"),
        ("test_otp_verify_lockout.py", "test_the_right_code_is_refused_once_locked"),
        ("test_otp_verify_lockout.py", "test_a_locked_row_is_not_touched_by_later_calls"),
    ],
    "already verified": [
        ("test_otp_verify_state.py", "test_each_state_answers_its_code"),
        ("test_otp_verify_state.py", "test_verified_beats_a_passed_expiry_and_stays_verified"),
        ("test_otp_verify_code.py", "test_a_miss_after_a_hit_is_already_verified_and_not_counted"),
    ],
    "wrong project": [
        ("test_otp_verify_lookup.py", "test_another_projects_id_is_not_found_and_identical_to_a_missing_one"),
        ("test_otp_verify_state.py", "test_another_projects_row_is_still_a_plain_404_in_every_state"),
        ("test_otp_verify_success.py", "test_another_projects_key_cannot_verify"),
    ],
}


def _test_names(filename):
    tree = ast.parse((TESTS / filename).read_text())
    return {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")}


@pytest.mark.parametrize("case", sorted(REQUIRED))
def test_every_case_still_has_its_tests(case):
    for filename, name in REQUIRED[case]:
        assert (TESTS / filename).exists(), filename
        assert name in _test_names(filename), f"{case}: {filename}::{name} is gone"


def test_the_matrix_covers_all_six_cases_of_the_task():
    assert set(REQUIRED) == {"correct", "wrong", "expired", "too many attempts",
                             "already verified", "wrong project"}


# ---- The six cases through the real send flow ------------------------------------------------

requests = pytest.importorskip("requests")


@pytest.fixture
def google(monkeypatch):
    g = Google()
    monkeypatch.setattr(requests, "post", g)
    return g


@pytest.fixture
def api_app(make_app, clean_db_url, google):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="flow-test-secret")
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def send_otp(app, key, google, email="user@example.com"):
    """Real ``/otp/send``; returns (verification_id, the code read from the mailed message)."""
    resp = app.test_client().post("/api/v1/otp/send", json={"email": email}, headers=bearer(key))
    assert resp.status_code == 201, resp.get_data(as_text=True)
    code = re.search(r"\b(\d{6})\b", body_text_of(google.sent()[-1])).group(1)
    return resp.get_json()["verification_id"], code


def verify_call(app, key, vid, code):
    return app.test_client().post("/api/v1/otp/verify",
                                  json={"verification_id": vid, "code": code}, headers=bearer(key))


def wrong_code(code):
    return "000000" if code != "000000" else "000001"


def row_of(app, vid):
    with app.app_context():
        r = db.session.execute(sa.text(
            "SELECT status, attempts, verified_at, code_hash FROM verifications WHERE id = :i"), {"i": vid}).one()
        return r


def test_correct_after_a_real_send(api_app, google):
    pid, key = setup_project(api_app)
    vid, code = send_otp(api_app, key, google)
    resp = verify_call(api_app, key, vid, code)
    assert resp.status_code == 200 and resp.get_json()["status"] == "verified"
    r = row_of(api_app, vid)
    assert r.status == "verified" and r.verified_at is not None and r.code_hash is None


def test_wrong_then_correct_after_a_real_send(api_app, google):
    pid, key = setup_project(api_app)
    vid, code = send_otp(api_app, key, google)
    miss = verify_call(api_app, key, vid, wrong_code(code))
    assert (miss.status_code, code_of(miss)) == (400, "invalid_code")
    assert miss.get_json()["error"]["attempts_remaining"] == 4
    assert verify_call(api_app, key, vid, code).status_code == 200
    assert row_of(api_app, vid).attempts == 1


def test_expired_after_a_real_send(api_app, google):
    pid, key = setup_project(api_app)
    vid, code = send_otp(api_app, key, google)
    with api_app.app_context():
        db.session.execute(sa.text("UPDATE verifications SET expires_at = :t WHERE id = :i"),
                           {"t": datetime.now(timezone.utc) - timedelta(seconds=1), "i": vid})
        db.session.commit()
    resp = verify_call(api_app, key, vid, code)
    assert (resp.status_code, code_of(resp)) == (410, "expired")
    assert row_of(api_app, vid).status == "expired"


def test_too_many_attempts_after_a_real_send(api_app, google):
    pid, key = setup_project(api_app, otp_max_attempts=3)
    vid, code = send_otp(api_app, key, google)
    for left in (2, 1, 0):
        miss = verify_call(api_app, key, vid, wrong_code(code))
        assert miss.get_json()["error"]["attempts_remaining"] == left
    refused = verify_call(api_app, key, vid, code)  # even the right code
    assert (refused.status_code, code_of(refused)) == (429, "too_many_attempts")
    assert row_of(api_app, vid).status == "locked"


def test_already_verified_after_a_real_send(api_app, google):
    pid, key = setup_project(api_app)
    vid, code = send_otp(api_app, key, google)
    assert verify_call(api_app, key, vid, code).status_code == 200
    again = verify_call(api_app, key, vid, code)
    assert (again.status_code, code_of(again)) == (409, "already_verified")


def test_wrong_project_after_a_real_send(api_app, google):
    pid, key = setup_project(api_app)
    _, other_key = setup_project(api_app, email="b@example.com")
    vid, code = send_otp(api_app, key, google)
    resp = verify_call(api_app, other_key, vid, code)
    assert (resp.status_code, code_of(resp)) == (404, "not_found")
    assert row_of(api_app, vid).status == "sent" and row_of(api_app, vid).attempts == 0
    assert verify_call(api_app, key, vid, code).status_code == 200  # still the owner's


def test_a_second_code_for_the_same_address_is_a_separate_verification(api_app, google):
    pid, key = setup_project(api_app)
    v1, c1 = send_otp(api_app, key, google)
    v2, c2 = send_otp(api_app, key, google)
    assert v1 != v2
    assert verify_call(api_app, key, v2, c2).status_code == 200
    assert row_of(api_app, v1).status == "sent"
