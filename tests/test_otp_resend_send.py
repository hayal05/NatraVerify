"""Task 4.3.5: what a real ``POST /api/v1/otp/resend`` does (4.3.4), end to end with Gmail mocked.

Cooldown and limit enforced, the old code rejected after a resend, the new code works, a resend
after a failed one is allowed. Real PostgreSQL. Rows are seeded past the cooldown unless a test is
about the cooldown.
"""
import re
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from api_helpers import code_of
from oauth_helpers import FakeResponse
from otp_helpers import Google, body_text_of, make_otp_app, message_of, setup_project
from app.extensions import db
from app.models import Project
from test_otp_resend_scope import is_resent, resend
from test_otp_verify_lookup import add_verification, verify

OLD = "123456"  # the code add_verification stores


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


def seed(app, *, status="sent", **over):
    pid, key = setup_project(app)
    then = datetime.now(timezone.utc) - timedelta(hours=1)
    vid = add_verification(app, pid, status=status, created_at=then, last_sent_at=then,
                           expires_at=datetime.now(timezone.utc) + timedelta(minutes=2), **over)
    return pid, key, vid


def row(app, vid):
    with app.app_context():
        return dict(db.session.execute(
            sa.text("SELECT * FROM verifications WHERE id = :i"), {"i": vid}).mappings().one())


def mailed_code(call):
    return re.search(r"\b(\d{6})\b", body_text_of(call)).group(1)


def age_cooldown(app, vid):
    """Move the last send an hour back, as if the cooldown had run out."""
    with app.app_context():
        db.session.execute(sa.text("UPDATE verifications SET last_sent_at = now() - interval '1 hour' "
                                   "WHERE id = :i"), {"i": vid})
        db.session.commit()


# ---- a resend changes the row ------------------------------------------------------------------


def test_a_resend_mails_a_new_code_to_the_stored_recipient(api_app, google):
    _, key, vid = seed(api_app, recipient="stored@example.com")
    assert is_resent(resend(api_app, key, vid))
    assert len(google.sent()) == 1
    msg = google.sent()[0]
    assert message_of(msg)["To"] == "stored@example.com"
    assert re.fullmatch(r"\d{6}", mailed_code(msg))


def test_the_row_after_a_resend(api_app, google):
    _, key, vid = seed(api_app, attempts=3, resend_count=1)
    before = row(api_app, vid)
    resp = resend(api_app, key, vid)
    after = row(api_app, vid)
    assert is_resent(resp)
    assert (after["status"], after["attempts"], after["resend_count"]) == ("sent", 0, 2)
    assert after["code_hash"] != before["code_hash"] and re.fullmatch(r"[0-9a-f]{64}", after["code_hash"])
    assert after["last_sent_at"] > before["last_sent_at"]
    assert after["expires_at"] > before["expires_at"] + timedelta(minutes=5)   # default expiry is 10 min
    assert after["sender_slot_used"] == "primary"
    for kept in ("recipient", "purpose", "max_attempts", "project_id", "created_at", "type"):
        assert after[kept] == before[kept]
    assert resp.get_json()["expires_at"].endswith("Z")


def test_the_new_expiry_follows_the_project_setting_now(api_app, google):
    pid, key, vid = seed(api_app)
    with api_app.app_context():
        db.session.get(Project, pid).otp_expiry_minutes = 30
        db.session.commit()
    resend(api_app, key, vid)
    left = row(api_app, vid)["expires_at"] - datetime.now(timezone.utc)
    assert timedelta(minutes=29) < left <= timedelta(minutes=30)


def test_the_code_is_in_the_mail_only(api_app, google):
    _, key, vid = seed(api_app)
    resp = resend(api_app, key, vid)
    code = mailed_code(google.sent()[0])
    assert code not in resp.get_data(as_text=True)
    assert code not in str(row(api_app, vid).values())


# ---- old code dead, new code works -------------------------------------------------------------


def test_the_old_code_is_rejected_after_a_resend(api_app, google):
    _, key, vid = seed(api_app)
    assert is_resent(resend(api_app, key, vid))
    new = mailed_code(google.sent()[0])
    old = OLD if new != OLD else "654321"
    resp = verify(api_app, key, {"verification_id": vid, "code": old})
    assert (resp.status_code, code_of(resp)) == (400, "invalid_code")


def test_the_new_code_verifies_once(api_app, google):
    _, key, vid = seed(api_app)
    resend(api_app, key, vid)
    new = mailed_code(google.sent()[0])
    ok = verify(api_app, key, {"verification_id": vid, "code": new})
    assert ok.status_code == 200 and ok.get_json()["status"] == "verified"
    again = verify(api_app, key, {"verification_id": vid, "code": new})
    assert (again.status_code, code_of(again)) == (409, "already_verified")


def test_a_resend_gives_back_the_attempts_and_the_time(api_app, google):
    _, key, vid = seed(api_app, attempts=4)                    # one wrong code from a lock-out
    resend(api_app, key, vid)
    new = mailed_code(google.sent()[0])
    wrong = OLD if new != OLD else "654321"
    assert code_of(verify(api_app, key, {"verification_id": vid, "code": wrong})) == "invalid_code"
    assert verify(api_app, key, {"verification_id": vid, "code": new}).status_code == 200


def test_every_resend_makes_the_previous_code_dead(api_app, google):
    _, key, vid = seed(api_app)
    resend(api_app, key, vid)
    first = mailed_code(google.sent()[0])
    age_cooldown(api_app, vid)
    resend(api_app, key, vid)
    second = mailed_code(google.sent()[1])
    if first != second:
        assert code_of(verify(api_app, key, {"verification_id": vid, "code": first})) == "invalid_code"
    assert verify(api_app, key, {"verification_id": vid, "code": second}).status_code == 200


def test_an_unfinished_first_send_can_be_resent(api_app, google):
    _, key, vid = seed(api_app, status="pending")
    assert is_resent(resend(api_app, key, vid))
    new = mailed_code(google.sent()[0])
    assert verify(api_app, key, {"verification_id": vid, "code": new}).status_code == 200


# ---- cooldown and limit, with real resends -----------------------------------------------------


def test_a_second_resend_at_once_meets_the_cooldown(api_app, google):
    _, key, vid = seed(api_app)
    assert is_resent(resend(api_app, key, vid))
    second = resend(api_app, key, vid)
    assert (second.status_code, code_of(second)) == (429, "cooldown_active")
    assert 1 <= int(second.headers["Retry-After"]) <= 60
    assert len(google.sent()) == 1                             # the refused call mailed nothing


def test_after_the_cooldown_the_next_resend_works(api_app, google):
    _, key, vid = seed(api_app)
    resend(api_app, key, vid)
    age_cooldown(api_app, vid)
    assert is_resent(resend(api_app, key, vid))
    assert row(api_app, vid)["resend_count"] == 2


def test_the_limit_stops_the_resend_after_the_allowed_number(api_app, google):
    _, key, vid = seed(api_app, status="sent")                 # default: 3 resends
    for n in range(3):
        age_cooldown(api_app, vid)
        assert is_resent(resend(api_app, key, vid)), n
    age_cooldown(api_app, vid)
    blocked = resend(api_app, key, vid)
    assert (blocked.status_code, code_of(blocked)) == (409, "resend_limit_reached")
    assert len(google.sent()) == 3 and row(api_app, vid)["resend_count"] == 3


def test_a_refused_resend_changes_nothing(api_app, google):
    _, key, vid = seed(api_app)
    resend(api_app, key, vid)
    before = row(api_app, vid)
    assert code_of(resend(api_app, key, vid)) == "cooldown_active"
    assert row(api_app, vid) == before


# ---- failure and retry -------------------------------------------------------------------------


def test_a_failed_mail_is_a_502_and_the_row_is_failed(api_app, google):
    _, key, vid = seed(api_app)
    google.send = FakeResponse(500, {})
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (502, "delivery_failed")
    after = row(api_app, vid)
    assert after["status"] == "failed" and after["resend_count"] == 1
    # the old code is dead and the unmailed new one cannot be checked either
    assert code_of(verify(api_app, key, {"verification_id": vid, "code": OLD})) == "not_sent"


def test_a_resend_after_a_failed_resend_is_allowed(api_app, google):
    _, key, vid = seed(api_app)
    google.send = FakeResponse(500, {})
    assert code_of(resend(api_app, key, vid)) == "delivery_failed"
    google.send = FakeResponse(200, {"id": "m2"})
    early = resend(api_app, key, vid)                          # the failed try started the cooldown
    assert code_of(early) == "cooldown_active"
    age_cooldown(api_app, vid)
    assert is_resent(resend(api_app, key, vid))
    after = row(api_app, vid)
    assert (after["status"], after["resend_count"]) == ("sent", 2)
    new = mailed_code(google.sent()[-1])
    assert verify(api_app, key, {"verification_id": vid, "code": new}).status_code == 200


def test_a_failed_resend_still_uses_one_resend(api_app, google):
    _, key, vid = seed(api_app, resend_count=2)
    google.send = FakeResponse(500, {})
    resend(api_app, key, vid)
    age_cooldown(api_app, vid)
    assert code_of(resend(api_app, key, vid)) == "resend_limit_reached"


def test_no_sender_is_a_409_and_costs_nothing(api_app, google):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid, last_sent_at=datetime.now(timezone.utc) - timedelta(hours=1),
                           created_at=datetime.now(timezone.utc) - timedelta(hours=1))
    before = row(api_app, vid)
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (409, "no_sender_connected")
    assert row(api_app, vid) == before and google.calls == []


def test_a_resend_leaves_no_transaction_open_and_no_lock(api_app, google):
    _, key, vid = seed(api_app)
    resend(api_app, key, vid)
    with api_app.app_context():
        db.session.execute(sa.text("SELECT 1 FROM verifications WHERE id = :i FOR UPDATE NOWAIT"), {"i": vid})
        db.session.rollback()
        idle = db.session.execute(sa.text(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND state = 'idle in transaction'")).scalar_one()
        assert idle == 0
