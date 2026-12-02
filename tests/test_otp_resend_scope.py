"""Task 4.3.2: ``POST /api/v1/otp/resend`` finds the verification inside the calling project and
checks it may be resent. Real PostgreSQL.

What is tested here is the part that stays: validation first, ``404 not_found`` for every id the
calling project does not own, the state answers (the same codes as ``/otp/verify``), and that a
request which is refused or not yet finished changes nothing and sends nothing. A row that passes
every check is resent (Task 4.3.4: ``200``, a new code mailed). The new code, expiry and counters
are tested in ``test_otp_resend_send.py`` (4.3.5).
"""
import inspect
import logging
import re
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from api_helpers import bearer, code_of, make_key, make_project
from otp_helpers import Google, body_text_of, make_otp_app, setup_project
from app import api, verifications
from app.api_errors import ERROR_CODES
from app.extensions import db
from app.models import new_verification_id
from test_otp_verify_lookup import add_verification, snapshot

URL = "/api/v1/otp/resend"
GOOD_ID = "ver_" + "a1b2c3d4e5f6g7h8i9j0k1l2"
NOT_FOUND = ERROR_CODES["not_found"]


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="test-only")
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def google(monkeypatch):
    """Replaces ``requests.post``: a resend that is refused or unfinished must make NO call."""
    fake = Google()
    monkeypatch.setattr("requests.post", fake)
    return fake


def resend(app, key, vid=GOOD_ID, **kw):
    return app.test_client().post(URL, json={"verification_id": vid}, headers=bearer(key), **kw)


def long_ago():
    """Column values for a row whose last mail is well past any cooldown (the default is 60 s)."""
    then = datetime.now(timezone.utc) - timedelta(hours=1)
    return {"created_at": then, "last_sent_at": then}


def seed(app, status, *, expires_in=timedelta(minutes=5), **extra):
    extra = {**long_ago(), **extra}
    pid, key = setup_project(app, sender=True)
    if status == "verified":
        extra.setdefault("verified_at", datetime.now(timezone.utc))
    vid = add_verification(app, pid, status=status, expires_at=datetime.now(timezone.utc) + expires_in, **extra)
    return key, vid


def is_resent(resp):
    """The ``200`` of a resend that went through (Task 4.3.4): id, ``sent`` and the new expiry."""
    return (resp.status_code == 200 and resp.get_json().get("status") == "sent"
            and set(resp.get_json()) == {"verification_id", "status", "expires_at"})


# ---- Found, and eligible --------------------------------------------------------------------


@pytest.mark.parametrize("status", ["pending", "sent", "failed"])
def test_an_eligible_verification_of_the_calling_project_is_resent(api_app, google, status):
    key, vid = seed(api_app, status)
    resp = resend(api_app, key, vid)
    assert is_resent(resp)
    assert resp.get_json()["verification_id"] == vid
    assert resp.headers["Cache-Control"] == "no-store"
    assert len(google.sent()) == 1                # one mail, to the stored recipient


def test_the_answer_carries_no_code_or_address(api_app, google):
    key, vid = seed(api_app, "sent", recipient="private.person@example.com")
    text = resend(api_app, key, vid).get_data(as_text=True)
    code = re.search(r"\b(\d{6})\b", body_text_of(google.sent()[0])).group(1)
    assert "private.person" not in text and code not in text and "123456" not in text


# ---- Not found: scope -----------------------------------------------------------------------


def test_a_missing_id_is_not_found(api_app, google):
    pid, key = setup_project(api_app)
    add_verification(api_app, pid)
    resp = resend(api_app, key, new_verification_id())
    assert resp.status_code == 404 and code_of(resp) == "not_found"
    assert resp.get_json()["error"]["message"] == NOT_FOUND[1]


def test_another_projects_id_is_not_found_and_identical_to_a_missing_one(api_app, google):
    pid_a, key_a = setup_project(api_app, email="a@example.com")
    pid_b, key_b = setup_project(api_app, email="b@example.com")
    id_b = add_verification(api_app, pid_b, **long_ago())
    missing = resend(api_app, key_a, new_verification_id())
    foreign = resend(api_app, key_a, id_b)
    assert foreign.status_code == 404 and code_of(foreign) == "not_found"
    assert (foreign.status, foreign.get_data()) == (missing.status, missing.get_data())
    assert dict(foreign.headers).keys() == dict(missing.headers).keys()
    assert google.sent() == []                                 # A's two refused calls mailed nothing
    assert is_resent(resend(api_app, key_b, id_b))             # still B's own


def test_another_project_of_the_same_owner_is_not_found(api_app, google):
    with api_app.app_context():
        first = make_project(name="One")
        second = make_project(name="Two")
        _, _ = make_key(first)
        gen2, _ = make_key(second)
        first_id, key2 = first.id, gen2.plaintext
    vid = add_verification(api_app, first_id)
    resp = resend(api_app, key2, vid)
    assert resp.status_code == 404 and code_of(resp) == "not_found"


def test_a_link_verification_is_not_found(api_app, google):
    pid, key = setup_project(api_app)
    vid = add_verification(api_app, pid, type="link")
    resp = resend(api_app, key, vid)
    assert resp.status_code == 404 and code_of(resp) == "not_found"


def test_the_body_cannot_name_another_project(api_app, google):
    pid, key = setup_project(api_app)
    vid = add_verification(api_app, pid)
    resp = api_app.test_client().post(
        URL, json={"verification_id": vid, "project_id": pid + 1}, headers=bearer(key))
    assert resp.status_code == 400 and code_of(resp) == "validation_error"


def test_a_query_string_or_header_cannot_select_another_project(api_app, google):
    pid_a, key_a = setup_project(api_app, email="a@example.com")
    pid_b, _ = setup_project(api_app, email="b@example.com")
    id_b = add_verification(api_app, pid_b)
    resp = api_app.test_client().post(
        f"{URL}?project_id={pid_b}", json={"verification_id": id_b},
        headers={**bearer(key_a), "X-Project-Id": str(pid_b)})
    assert resp.status_code == 404 and code_of(resp) == "not_found"


# ---- The state answers: the same codes as /otp/verify ---------------------------------------


@pytest.mark.parametrize("status, http, code", [
    ("verified", 409, "already_verified"),
    ("locked", 429, "too_many_attempts"),
    ("expired", 410, "expired"),
])
def test_each_refused_state_answers_its_code(api_app, google, status, http, code):
    key, vid = seed(api_app, status)
    before = snapshot(api_app)
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (http, code)
    assert resp.get_json()["error"]["message"] == ERROR_CODES[code][1]
    assert snapshot(api_app) == before
    assert google.calls == []


@pytest.mark.parametrize("status", ["verified", "locked", "failed", "expired"])
def test_a_refused_state_stays_refused_with_the_time_also_up(api_app, google, status):
    """The time never changes which answer a verified, locked or expired row gets; a failed row
    past its time is expired (a resend does not revive it)."""
    key, vid = seed(api_app, status, expires_in=timedelta(hours=-1))
    expected = {"verified": "already_verified", "locked": "too_many_attempts",
                "failed": "expired", "expired": "expired"}[status]
    before = snapshot(api_app)
    assert code_of(resend(api_app, key, vid)) == expected
    assert snapshot(api_app) == before             # a failed row is NOT rewritten as expired
    assert google.calls == []


def test_a_sent_row_past_its_time_is_expired_and_stored_as_expired(api_app, google):
    key, vid = seed(api_app, "sent", expires_in=timedelta(seconds=-1))
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (410, "expired")
    with api_app.app_context():
        assert db.session.execute(
            sa.text("SELECT status FROM verifications WHERE id = :i"), {"i": vid}).scalar_one() == "expired"
    again = resend(api_app, key, vid)                # the stored and the timed case answer alike
    assert (again.status_code, code_of(again)) == (410, "expired")
    assert google.calls == []


def test_a_pending_row_past_its_time_is_still_resendable(api_app, google):
    """Before the resend (the clock does not expire a ``pending`` row); the resend itself then
    gives it a new expiry."""
    key, vid = seed(api_app, "pending", expires_in=timedelta(hours=-1))
    assert is_resent(resend(api_app, key, vid))


def test_a_sent_row_one_second_before_its_expiry_passes(api_app, google):
    key, vid = seed(api_app, "sent", expires_in=timedelta(seconds=30))
    assert is_resent(resend(api_app, key, vid))


def test_a_wrong_state_does_not_count_an_attempt_or_change_anything(api_app, google):
    key, vid = seed(api_app, "locked", attempts=5)
    before = snapshot(api_app)
    for _ in range(3):
        assert resend(api_app, key, vid).status_code == 429
    assert snapshot(api_app) == before


# ---- Validation comes first, and never reaches the database ---------------------------------


@pytest.mark.parametrize("body", [
    {}, {"verification_id": 7}, {"verification_id": "x"}, {"verification_id": GOOD_ID, "email": "a@b.co"},
    {"verification_id": GOOD_ID, "code": "123456"}, [], "text",
])
def test_an_invalid_body_is_a_400_and_reads_nothing(api_app, google, body, monkeypatch):
    key, _ = seed(api_app, "sent")

    def boom(*a, **k):
        raise AssertionError("the database was read for an invalid body")

    monkeypatch.setattr(api, "get_project_otp_verification", boom)
    resp = api_app.test_client().post(URL, json=body, headers=bearer(key))
    assert (resp.status_code, code_of(resp)) == (400, "validation_error")


def test_a_wrong_content_type_is_415_and_a_big_body_is_413(api_app, google):
    key, vid = seed(api_app, "sent")
    client = api_app.test_client()
    resp = client.post(URL, data=f"verification_id={vid}", content_type="application/x-www-form-urlencoded",
                       headers=bearer(key))
    assert (resp.status_code, code_of(resp)) == (415, "unsupported_media_type")
    resp = client.post(URL, json={"verification_id": vid, "x": "a" * 5000}, headers=bearer(key))
    assert (resp.status_code, code_of(resp)) == (413, "payload_too_large")


def test_authentication_failures_come_before_everything(api_app, google):
    _, vid = seed(api_app, "sent")
    client = api_app.test_client()
    assert code_of(client.post(URL, json={"verification_id": vid})) == "missing_api_key"
    assert code_of(client.post(URL, json={"verification_id": vid}, headers=bearer("evaas_live_nope"))) == "invalid_api_key"


def test_a_revoked_key_and_a_disabled_project_are_refused(api_app, google):
    with api_app.app_context():
        project = make_project(email="r@example.com")
        gen, key_row = make_key(project, status="revoked")
        revoked_key = gen.plaintext
        project2 = make_project(email="d@example.com", status="disabled")
        gen2, _ = make_key(project2)
        disabled_key = gen2.plaintext
    assert code_of(resend(api_app, revoked_key)) == "key_revoked"
    assert code_of(resend(api_app, disabled_key)) == "project_disabled"


# ---- The transaction and the lock -----------------------------------------------------------


def test_no_transaction_is_left_open_after_any_answer(api_app, google):
    pid, key = setup_project(api_app)
    ids = [add_verification(api_app, pid, status=s) for s in ("sent", "pending", "verified", "locked", "failed")]
    late = add_verification(api_app, pid, status="sent", expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    for vid in ids + [late, new_verification_id()]:
        resend(api_app, key, vid)
    resend(api_app, key, "bad")
    with api_app.app_context():
        idle = db.session.execute(sa.text(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
            "AND state = 'idle in transaction'")).scalar_one()
        assert idle == 0


def test_the_row_is_read_with_a_lock_that_is_released_afterwards(api_app, google):
    key, vid = seed(api_app, "sent")
    assert is_resent(resend(api_app, key, vid))
    with api_app.app_context():
        # NOWAIT fails if the request still held the lock.
        db.session.execute(sa.text("SELECT 1 FROM verifications WHERE id = :i FOR UPDATE NOWAIT"), {"i": vid})
        db.session.rollback()


def test_a_read_error_is_a_500_with_nothing_changed(api_app, google, monkeypatch, caplog):
    key, vid = seed(api_app, "sent")
    before = snapshot(api_app)
    real = db.session.execute

    def failing(statement, *a, **k):
        if "verifications" in str(statement) and "FOR UPDATE" in str(statement):
            raise sa.exc.OperationalError("SELECT secret", {}, Exception("secret-detail"))
        return real(statement, *a, **k)

    monkeypatch.setattr(db.session, "execute", failing)
    with caplog.at_level(logging.DEBUG):
        resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (500, "internal_error")
    assert "secret-detail" not in resp.get_data(as_text=True) and "secret-detail" not in caplog.text
    assert "SELECT secret" not in resp.get_data(as_text=True) and "SELECT secret" not in caplog.text
    monkeypatch.undo()
    assert snapshot(api_app) == before


def test_a_failing_expiry_write_is_a_500_and_leaves_the_row_sent(api_app, google, monkeypatch):
    key, vid = seed(api_app, "sent", expires_in=timedelta(seconds=-5))
    before = snapshot(api_app)

    def boom():
        raise sa.exc.OperationalError("UPDATE", {}, Exception("x"))

    monkeypatch.setattr(db.session, "commit", boom)
    resp = resend(api_app, key, vid)
    assert (resp.status_code, code_of(resp)) == (500, "internal_error")
    monkeypatch.undo()
    assert snapshot(api_app) == before


def test_a_resend_waits_for_a_request_that_holds_the_row_and_then_sees_its_result(api_app, google):
    """The lock is real: while another transaction holds the row, a resend waits, and afterwards it
    reads what that transaction wrote (here: the row became verified)."""
    key, vid = seed(api_app, "sent")
    with api_app.app_context():
        holder = db.engine.connect()
        holder.execute(sa.text("SELECT id FROM verifications WHERE id = :i FOR UPDATE"), {"i": vid})
    answers = []
    worker = threading.Thread(target=lambda: answers.append(resend(api_app, key, vid)))
    worker.start()
    time.sleep(0.5)
    assert worker.is_alive() and answers == []                    # blocked on the lock, not answered
    holder.execute(sa.text("UPDATE verifications SET status = 'verified', verified_at = now(), "
                           "code_hash = NULL WHERE id = :i"), {"i": vid})
    holder.commit()
    holder.close()
    worker.join(10)
    assert not worker.is_alive()
    assert (answers[0].status_code, code_of(answers[0])) == (409, "already_verified")
    assert google.calls == []


def test_a_resend_that_cannot_get_the_lock_fails_fast_and_changes_nothing(api_app, google, monkeypatch):
    key, vid = seed(api_app, "sent")
    monkeypatch.setattr(verifications, "LOCK_TIMEOUT_MS", 200)
    before = snapshot(api_app)
    with api_app.app_context():
        holder = db.engine.connect()
        holder.execute(sa.text("SELECT id FROM verifications WHERE id = :i FOR UPDATE"), {"i": vid})
        try:
            started = time.monotonic()
            resp = resend(api_app, key, vid)
            waited = time.monotonic() - started
        finally:
            holder.rollback()
            holder.close()
    assert (resp.status_code, code_of(resp)) == (500, "internal_error")
    assert 0.15 <= waited < 3
    assert snapshot(api_app) == before
    assert google.calls == []
    assert is_resent(resend(api_app, key, vid))            # and once the holder is gone it works


# ---- Nothing secret anywhere ----------------------------------------------------------------


def test_no_answer_or_log_line_contains_the_address_or_the_id_hash(api_app, google, caplog):
    pid, key = setup_project(api_app)
    ids = [add_verification(api_app, pid, status=s, recipient="victim.address@example.com")
           for s in ("sent", "pending", "failed", "locked", "verified")]
    with caplog.at_level(logging.DEBUG):
        texts = [resend(api_app, key, v).get_data(as_text=True) for v in ids]
        texts.append(resend(api_app, key, new_verification_id()).get_data(as_text=True))
    with api_app.app_context():
        hashes = [h for (h,) in db.session.execute(sa.text("SELECT code_hash FROM verifications")) if h]
    blob = "\n".join(texts) + caplog.text
    assert "victim.address" not in blob
    assert all(h not in blob for h in hashes)


def test_the_route_is_part_of_the_documented_api_surface():
    assert inspect.getdoc(api.otp_resend)
    assert "4.3.4" in inspect.getsource(api.otp_resend)
