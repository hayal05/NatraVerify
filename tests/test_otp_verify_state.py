"""Task 4.2.4: ``POST /api/v1/otp/verify`` checks the verification's state before the code.

Order: already verified (409), locked (429), expired (410, a ``sent`` row past its time is stored
as ``expired``), not sent (409, ``pending`` and ``failed``). A row that passes still answers the
code check (4.2.5 to 4.2.7). Nothing here compares a code: the checks must hold even
for a correct one, and the wrong one must not be counted.
"""
import inspect
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import sqlalchemy as sa

from api_helpers import code_of
from otp_helpers import make_otp_app, setup_project
from app import api, verifications
from app.api_errors import ERROR_CODES
from app.extensions import db
from app.models import Verification
from app.verifications import (
    PROBLEM_ALREADY_VERIFIED,
    PROBLEM_EXPIRED,
    PROBLEM_LOCKED,
    PROBLEM_NOT_SENT,
    state_problem,
)
from test_otp_verify_lookup import add_verification, verify

NOW = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
ALL_STATUSES = ["pending", "sent", "verified", "failed", "expired", "locked"]


def row(status, expires_in=timedelta(minutes=5)):
    return SimpleNamespace(status=status, expires_at=NOW + expires_in)


# ---- No database: the decision table -------------------------------------------------------


def test_error_codes_are_registered_with_the_documented_statuses():
    assert ERROR_CODES["already_verified"][0] == 409
    assert ERROR_CODES["too_many_attempts"][0] == 429
    assert ERROR_CODES["expired"][0] == 410
    assert ERROR_CODES["not_sent"][0] == 409


@pytest.mark.parametrize("status, expected", [
    ("verified", PROBLEM_ALREADY_VERIFIED),
    ("locked", PROBLEM_LOCKED),
    ("expired", PROBLEM_EXPIRED),
    ("pending", PROBLEM_NOT_SENT),
    ("failed", PROBLEM_NOT_SENT),
    ("sent", None),
])
def test_each_status_in_time(status, expected):
    assert state_problem(row(status), NOW) == expected


def test_the_problem_names_are_api_error_codes():
    for name in (PROBLEM_ALREADY_VERIFIED, PROBLEM_LOCKED, PROBLEM_EXPIRED, PROBLEM_NOT_SENT):
        assert name in ERROR_CODES


def test_a_sent_row_expires_at_the_instant_not_after():
    assert state_problem(row("sent", timedelta(seconds=1)), NOW) is None
    assert state_problem(row("sent", timedelta(0)), NOW) == PROBLEM_EXPIRED       # boundary: already too late
    assert state_problem(row("sent", timedelta(seconds=-1)), NOW) == PROBLEM_EXPIRED


@pytest.mark.parametrize("status, expected", [
    ("verified", PROBLEM_ALREADY_VERIFIED),   # verified beats expired
    ("locked", PROBLEM_LOCKED),               # locked beats expired
    ("pending", PROBLEM_NOT_SENT),            # time never turns pending or failed into expired
    ("failed", PROBLEM_NOT_SENT),
])
def test_order_when_the_time_is_also_up(status, expected):
    assert state_problem(row(status, timedelta(hours=-1)), NOW) == expected


def test_an_unknown_status_is_never_accepted():
    assert state_problem(row("something-new"), NOW) == PROBLEM_NOT_SENT


def test_state_problem_changes_nothing():
    r = row("sent", timedelta(hours=-1))
    state_problem(r, NOW)
    assert r.status == "sent"


def test_the_route_checks_state_before_anything_else_and_marks_expiry():
    src = inspect.getsource(api.otp_verify)
    assert src.index("state_problem(") < src.index("check_code(") < src.index("mark_verified(")
    assert "mark_expired(" in src


# ---- Real database -------------------------------------------------------------------------


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def stored(app, vid):
    with app.app_context():
        r = db.session.get(Verification, vid)
        db.session.refresh(r)
        return SimpleNamespace(status=r.status, attempts=r.attempts, verified_at=r.verified_at,
                               code_hash=r.code_hash, expires_at=r.expires_at)


def call(app, key, vid, code="123456"):
    return verify(app, key, {"verification_id": vid, "code": code})


def seed(app, status, *, expires_in=timedelta(minutes=5), **extra):
    pid, key = setup_project(app, sender=False)
    if status == "verified":
        extra.setdefault("verified_at", datetime.now(timezone.utc))
    vid = add_verification(app, pid, status=status, expires_at=datetime.now(timezone.utc) + expires_in, **extra)
    return key, vid


@pytest.mark.parametrize("status, http, code", [
    ("verified", 409, "already_verified"),
    ("locked", 429, "too_many_attempts"),
    ("expired", 410, "expired"),
    ("pending", 409, "not_sent"),
    ("failed", 409, "not_sent"),
])
def test_each_state_answers_its_code(api_app, status, http, code):
    key, vid = seed(api_app, status)
    resp = call(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (http, code)


def test_a_sent_row_in_time_reaches_the_code_check(api_app):
    key, vid = seed(api_app, "sent")
    resp = call(api_app, key, vid)
    assert resp.status_code == 200 and resp.get_json()["status"] == "verified"


@pytest.mark.parametrize("status", [s for s in ALL_STATUSES if s != "sent"])
def test_the_answer_does_not_depend_on_the_code_sent(api_app, status):
    """Right, wrong and malformed-but-valid codes get the same answer for a refused state."""
    key, vid = seed(api_app, status, attempts=1)
    answers = {(call(api_app, key, vid, c).status_code) for c in ("123456", "000000", "999999")}
    assert len(answers) == 1


@pytest.mark.parametrize("status", ["verified", "locked", "expired", "pending", "failed"])
def test_a_refused_state_changes_nothing_and_does_not_count_an_attempt(api_app, status):
    key, vid = seed(api_app, status, attempts=2)
    before = stored(api_app, vid)
    call(api_app, key, vid, "000000")
    call(api_app, key, vid, "123456")
    assert stored(api_app, vid) == before


def test_a_sent_row_past_its_time_is_stored_as_expired(api_app):
    key, vid = seed(api_app, "sent", expires_in=timedelta(seconds=-1))
    resp = call(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (410, "expired")
    after = stored(api_app, vid)
    assert after.status == "expired" and after.attempts == 0
    again = call(api_app, key, vid)  # now it is the stored status that answers
    assert (again.status_code, code_of(again)) == (410, "expired")
    assert stored(api_app, vid).status == "expired"


@pytest.mark.parametrize("status", ["pending", "failed"])
def test_time_never_overwrites_pending_or_failed(api_app, status):
    key, vid = seed(api_app, status, expires_in=timedelta(hours=-1))
    resp = call(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (409, "not_sent")
    assert stored(api_app, vid).status == status


def test_verified_beats_a_passed_expiry_and_stays_verified(api_app):
    key, vid = seed(api_app, "verified", expires_in=timedelta(hours=-1))
    assert code_of(call(api_app, key, vid)) == "already_verified"
    assert stored(api_app, vid).status == "verified"


def test_locked_beats_a_passed_expiry_and_stays_locked(api_app):
    key, vid = seed(api_app, "locked", expires_in=timedelta(hours=-1))
    assert code_of(call(api_app, key, vid)) == "too_many_attempts"
    assert stored(api_app, vid).status == "locked"


def test_the_expiry_write_releases_the_lock(api_app):
    key, vid = seed(api_app, "sent", expires_in=timedelta(seconds=-1))
    call(api_app, key, vid)
    with api_app.app_context():
        with db.engine.connect() as other:
            got = other.execute(sa.text(
                "SELECT id FROM verifications WHERE id = :i FOR UPDATE NOWAIT"), {"i": vid}).scalar()
            assert got == vid


def test_another_projects_row_is_still_a_plain_404_in_every_state(api_app):
    _, key = setup_project(api_app, sender=False)
    other_pid, _ = setup_project(api_app, email="b@example.com", sender=False)
    for status in ALL_STATUSES:
        extra = {"verified_at": datetime.now(timezone.utc)} if status == "verified" else {}
        vid = add_verification(api_app, other_pid, status=status, **extra)
        resp = call(api_app, key, vid)
        assert (resp.status_code, code_of(resp)) == (404, "not_found"), status


def test_expiry_write_failure_is_a_500_with_nothing_changed(api_app, monkeypatch):
    key, vid = seed(api_app, "sent", expires_in=timedelta(seconds=-1))
    real_commit = db.session.commit

    def boom():
        raise sa.exc.OperationalError("COMMIT", {}, Exception("secret detail"))

    monkeypatch.setattr(verifications.db.session, "commit", boom)
    resp = call(api_app, key, vid)
    monkeypatch.setattr(verifications.db.session, "commit", real_commit)
    assert (resp.status_code, code_of(resp)) == (500, "internal_error")
    assert "secret detail" not in resp.get_data(as_text=True)
    assert stored(api_app, vid).status == "sent"
