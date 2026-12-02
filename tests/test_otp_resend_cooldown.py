"""Task 4.3.3: ``POST /api/v1/otp/resend`` enforces the resend limit and the cooldown. Real PostgreSQL.

The settings come from the project at request time (``otp_resend_cooldown_seconds``,
``otp_max_resends``). A refused resend changes nothing and sends nothing; one that passes both
checks is resent (Task 4.3.4).
"""
import logging
from datetime import datetime, timedelta, timezone

import pytest

from api_helpers import bearer, code_of
from otp_helpers import Google, make_otp_app, setup_project
from app.api_errors import ERROR_CODES
from app.extensions import db
from app.models import Project
from test_otp_resend_scope import is_resent, resend
from test_otp_verify_lookup import add_verification, snapshot


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="test-only")
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def google(monkeypatch):
    fake = Google()
    monkeypatch.setattr("requests.post", fake)
    return fake


def ago(**kw):
    return datetime.now(timezone.utc) - timedelta(**kw)


def seed(app, *, status="sent", resend_count=0, sent_ago=timedelta(hours=1), created_ago=timedelta(hours=2),
         **settings):
    pid, key = setup_project(app, **settings)
    now = datetime.now(timezone.utc)
    vid = add_verification(
        app, pid, status=status, resend_count=resend_count,
        created_at=now - created_ago, last_sent_at=None if sent_ago is None else now - sent_ago,
        expires_at=now + timedelta(minutes=30))
    return pid, key, vid


def retry_after(resp):
    return int(resp.headers["Retry-After"])


# ---- the limit --------------------------------------------------------------------------------


def test_below_the_limit_passes(api_app, google):
    _, key, vid = seed(api_app, resend_count=2)               # default limit is 3
    assert is_resent(resend(api_app, key, vid))


def test_at_the_limit_is_refused_with_a_409(api_app, google):
    _, key, vid = seed(api_app, resend_count=3)
    before = snapshot(api_app)
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (409, "resend_limit_reached")
    assert resp.get_json()["error"]["message"] == ERROR_CODES["resend_limit_reached"][1]
    assert "Retry-After" not in resp.headers and "retry_after_seconds" not in resp.get_json()["error"]
    assert snapshot(api_app) == before and google.calls == []


def test_above_the_limit_is_refused(api_app, google):
    _, key, vid = seed(api_app, resend_count=7)
    assert code_of(resend(api_app, key, vid)) == "resend_limit_reached"


def test_zero_turns_resend_off(api_app, google):
    _, key, vid = seed(api_app, otp_max_resends=0)
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (409, "resend_limit_reached")
    assert google.calls == []


def test_the_limit_is_read_from_the_project_now(api_app, google):
    pid, key, vid = seed(api_app, resend_count=3, otp_max_resends=3)
    assert code_of(resend(api_app, key, vid)) == "resend_limit_reached"
    with api_app.app_context():
        db.session.get(Project, pid).otp_max_resends = 5       # the owner raises it on the Settings tab
        db.session.commit()
    assert is_resent(resend(api_app, key, vid))          # applies to the code already in flight
    with api_app.app_context():
        db.session.get(Project, pid).otp_max_resends = 0
        db.session.commit()
    assert code_of(resend(api_app, key, vid)) == "resend_limit_reached"


def test_the_limit_is_per_verification_not_per_project(api_app, google):
    pid, key, used_up = seed(api_app, resend_count=3)
    fresh = add_verification(api_app, pid, status="sent", created_at=ago(hours=1), last_sent_at=ago(hours=1))
    assert code_of(resend(api_app, key, used_up)) == "resend_limit_reached"
    assert is_resent(resend(api_app, key, fresh))


def test_the_limit_is_per_project_setting(api_app, google):
    _, key_a, vid_a = seed(api_app, resend_count=1, otp_max_resends=1)
    pid_b, key_b = setup_project(api_app, email="b@example.com", otp_max_resends=2)
    vid_b = add_verification(api_app, pid_b, resend_count=1, created_at=ago(hours=1), last_sent_at=ago(hours=1))
    assert code_of(resend(api_app, key_a, vid_a)) == "resend_limit_reached"
    assert is_resent(resend(api_app, key_b, vid_b))


# ---- the cooldown -----------------------------------------------------------------------------


def test_inside_the_cooldown_is_refused_with_a_retry_after(api_app, google):
    _, key, vid = seed(api_app, sent_ago=timedelta(seconds=10))     # default cooldown 60 s
    before = snapshot(api_app)
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (429, "cooldown_active")
    seconds = retry_after(resp)
    assert 49 <= seconds <= 51
    assert resp.get_json()["error"]["retry_after_seconds"] == seconds
    assert resp.get_json()["error"]["message"] == ERROR_CODES["cooldown_active"][1]
    assert snapshot(api_app) == before and google.calls == []


def test_the_body_has_exactly_code_message_and_retry_after(api_app, google):
    _, key, vid = seed(api_app, sent_ago=timedelta(seconds=1))
    error = resend(api_app, key, vid).get_json()["error"]
    assert set(error) == {"code", "message", "retry_after_seconds"}


def test_after_the_cooldown_it_passes(api_app, google):
    _, key, vid = seed(api_app, sent_ago=timedelta(seconds=61))
    assert is_resent(resend(api_app, key, vid))


def test_the_cooldown_is_read_from_the_project(api_app, google):
    _, key, vid = seed(api_app, sent_ago=timedelta(seconds=30), otp_resend_cooldown_seconds=10)
    assert is_resent(resend(api_app, key, vid))
    _, key2, vid2 = seed_second(api_app, sent_ago=timedelta(seconds=30), otp_resend_cooldown_seconds=600)
    resp = resend(api_app, key2, vid2)
    assert code_of(resp) == "cooldown_active" and 569 <= retry_after(resp) <= 571


def seed_second(app, **kw):
    pid, key = setup_project(app, email="second@example.com", **{k: v for k, v in kw.items()
                                                                 if k.startswith("otp_")})
    sent_ago = kw.get("sent_ago", timedelta(hours=1))
    now = datetime.now(timezone.utc)
    vid = add_verification(app, pid, status="sent", created_at=now - timedelta(hours=2),
                           last_sent_at=now - sent_ago, expires_at=now + timedelta(minutes=30))
    return pid, key, vid


def test_a_pending_row_counts_from_creation(api_app, google):
    _, key, vid = seed(api_app, status="pending", sent_ago=None, created_ago=timedelta(seconds=5))
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (429, "cooldown_active")
    pid3, key3 = setup_project(api_app, email="third@example.com")
    old_pending = add_verification(api_app, pid3, status="pending", created_at=ago(minutes=3), last_sent_at=None,
                                   expires_at=datetime.now(timezone.utc) + timedelta(minutes=5))
    assert is_resent(resend(api_app, key3, old_pending))


def test_waiting_the_retry_after_is_enough(api_app, google):
    """Backdate the last mail by the advertised wait: the next call is allowed."""
    pid, key, vid = seed(api_app, sent_ago=timedelta(seconds=45))
    first = resend(api_app, key, vid)
    assert code_of(first) == "cooldown_active"
    wait = retry_after(first)
    with api_app.app_context():
        from app.models import Verification
        row = db.session.get(Verification, vid)
        row.last_sent_at = row.last_sent_at - timedelta(seconds=wait)
        db.session.commit()
    assert is_resent(resend(api_app, key, vid))


def test_a_refused_call_does_not_restart_the_cooldown(api_app, google):
    _, key, vid = seed(api_app, sent_ago=timedelta(seconds=30))
    first = retry_after(resend(api_app, key, vid))
    second = retry_after(resend(api_app, key, vid))
    assert second <= first                                        # polling never extends the wait


def test_the_limit_is_reported_before_the_cooldown(api_app, google):
    _, key, vid = seed(api_app, resend_count=3, sent_ago=timedelta(seconds=1))
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (409, "resend_limit_reached")


# ---- order with the earlier checks ------------------------------------------------------------


@pytest.mark.parametrize("status, http, code", [
    ("verified", 409, "already_verified"),
    ("locked", 429, "too_many_attempts"),
    ("failed", 409, "not_sent"),
    ("expired", 410, "expired"),
])
def test_a_refused_state_beats_the_limits(api_app, google, status, http, code):
    _, key, vid = seed(api_app, status=status, resend_count=9, sent_ago=timedelta(seconds=1))
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (http, code)


def test_a_missing_or_foreign_id_beats_the_limits(api_app, google):
    from app.models import new_verification_id
    _, key, _vid = seed(api_app, resend_count=9, sent_ago=timedelta(seconds=1))
    resp = resend(api_app, key, new_verification_id())
    assert (resp.status_code, code_of(resp)) == (404, "not_found")


def test_the_cooldown_and_the_lockout_are_both_429_but_told_apart_by_code(api_app, google):
    _, key, vid = seed(api_app, sent_ago=timedelta(seconds=1))
    _, key2, locked = seed_second(api_app)
    with api_app.app_context():
        db.session.execute(db.text("UPDATE verifications SET status = 'locked' WHERE id = :i"), {"i": locked})
        db.session.commit()
    cooldown, lockout = resend(api_app, key, vid), resend(api_app, key2, locked)
    assert (cooldown.status_code, code_of(cooldown)) == (429, "cooldown_active")
    assert (lockout.status_code, code_of(lockout)) == (429, "too_many_attempts")
    assert "Retry-After" in cooldown.headers and "Retry-After" not in lockout.headers


# ---- nothing else moves -----------------------------------------------------------------------


def test_refusals_write_nothing_and_leave_no_transaction_open(api_app, google):
    from sqlalchemy import text
    _, key, a = seed(api_app, sent_ago=timedelta(seconds=1))
    pid2, key2 = setup_project(api_app, email="x@example.com")
    b = add_verification(api_app, pid2, resend_count=3, created_at=ago(hours=1), last_sent_at=ago(hours=1))
    before = snapshot(api_app)
    for _ in range(3):
        resend(api_app, key, a)
        resend(api_app, key2, b)
    assert snapshot(api_app) == before
    with api_app.app_context():
        idle = db.session.execute(text(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND state = 'idle in transaction'")).scalar_one()
    assert idle == 0


def test_no_log_line_or_answer_has_the_address_or_a_hash(api_app, google, caplog):
    _, key, vid = seed(api_app, sent_ago=timedelta(seconds=1))
    with caplog.at_level(logging.DEBUG):
        text = resend(api_app, key, vid).get_data(as_text=True)
    assert "user@example.com" not in text + caplog.text and vid not in text
