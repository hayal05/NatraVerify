"""Task 4.4.4: ``GET /api/v1/links/verify/<token>`` on real PostgreSQL.

The address inside a mailed link. No API key: the token in the path is the only credential. What is
checked: a ``sent`` link in time is consumed exactly once (``verified``, ``verified_at``), a second
click, an expired link and a link whose mail never left are refused with the documented answers and
change nothing, every "unknown" case (malformed, no such hash, disabled project, deactivated owner)
gets the same answer, the row is read and changed under one row lock so parallel clicks cannot both
succeed, HEAD and other methods never use a link up, a database failure is a plain 500 that leaves the
link usable, and nothing about the token reaches an answer or a log.

(The pure rule and the route's control flow without a database are in
``tests/test_links_verify_rules.py``; 4.4.8 is the full link test task.)
"""
import logging
import re
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import OperationalError

from api_helpers import bearer
from otp_helpers import Google, body_text_of, make_otp_app, setup_project
from test_otp_verify_lock import row_is_locked
from test_otp_verify_lookup import add_verification, snapshot
from app import api, verifications
from app.extensions import db
from app.links import generate_link_token, hash_link_token
from app.models import Verification, new_verification_id

BASE = "https://evaas.example.com"
LINK_RE = re.compile(re.escape(BASE) + r"(/api/v1/links/verify/[A-Za-z0-9_-]{43})")
PRIVATE = ("Cache-Control", "Referrer-Policy")
N = 20


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="test-only", APP_BASE_URL=BASE)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def add_link(app, project_id, *, token=None, status="sent", **over):
    """Insert one link verification directly. Returns ``(id, token)``."""
    token = token or generate_link_token()
    vid = over.pop("id", None) or new_verification_id()
    cols = dict(id=vid, project_id=project_id, type="link", recipient="user@example.com", purpose="signup",
                token_hash=hash_link_token(token), expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
                status=status)
    if status == "verified":
        cols["verified_at"] = datetime.now(timezone.utc)
    cols.update(over)
    with app.app_context():
        db.session.add(Verification(**cols))
        db.session.commit()
    return vid, token


def add_otp_row(app, pid):
    return add_verification(app, pid, type="otp", status="sent")


def row(app, vid):
    with app.app_context():
        return dict(db.session.execute(sa.text("SELECT * FROM verifications WHERE id = :i"), {"i": vid}).mappings().one())


def sql(app, statement, **params):
    with app.app_context():
        db.session.execute(sa.text(statement), params)
        db.session.commit()


def click(app, token, **kw):
    return app.test_client().get(f"/api/v1/links/verify/{token}", **kw)


def shape(resp):
    """What a caller can observe of an answer: status, body and the headers that matter."""
    return (resp.status_code, resp.get_data(), resp.headers["Content-Type"], *(resp.headers[h] for h in PRIVATE))


def assert_private(resp):
    assert resp.headers["Cache-Control"] == "no-store" and resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers.getlist("Set-Cookie") == [] and "Vary" not in resp.headers


def error_code(resp):
    return resp.get_json()["error"]["code"]


def idle_in_transaction(app):
    with app.app_context():
        return db.session.scalar(sa.text("SELECT count(*) FROM pg_stat_activity "
                                         "WHERE state = 'idle in transaction' AND datname = current_database()"))


# ---- the success path --------------------------------------------------------------------------


def test_a_sent_link_is_verified_without_any_key(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    before = row(api_app, vid)
    resp = click(api_app, token)
    assert resp.status_code == 200
    body = resp.get_json()
    assert set(body) == {"status", "verified_at"} and body["status"] == "verified"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", body["verified_at"])
    assert_private(resp)
    after = row(api_app, vid)
    assert after["status"] == "verified" and after["verified_at"] is not None
    changed = {k for k in after if after[k] != before[k]}
    assert changed == {"status", "verified_at"}  # token hash, recipient, expiry, attempts: all as they were
    assert after["token_hash"] == hash_link_token(token) and after["code_hash"] is None
    with api_app.app_context():  # no key took part: nothing recorded as "used"
        assert db.session.scalar(sa.text("SELECT last_used_at FROM api_keys")) is None
    text = resp.get_data(as_text=True)
    assert vid not in text and "user@example.com" not in text and "signup" not in text and token not in text


def test_the_answer_time_matches_the_stored_time_to_the_second(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    body = click(api_app, token).get_json()
    stored = row(api_app, vid)["verified_at"].astimezone(timezone.utc)
    assert body["verified_at"] == stored.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_only_the_clicked_link_changes(api_app):
    pid, _ = setup_project(api_app, sender=False)
    first, token = add_link(api_app, pid)
    other, _ = add_link(api_app, pid)
    otp = add_otp_row(api_app, pid)
    before_others = {i: row(api_app, i) for i in (other, otp)}
    assert click(api_app, token).status_code == 200
    assert {i: row(api_app, i) for i in (other, otp)} == before_others
    assert row(api_app, first)["status"] == "verified"


def test_a_header_cookie_or_key_changes_nothing(api_app):
    pid_a, key_a = setup_project(api_app, email="a@example.com", sender=False)
    pid_b, _ = setup_project(api_app, email="b@example.com", sender=False)
    vid, token = add_link(api_app, pid_b)  # B's link, clicked with A's key and cookies
    client = api_app.test_client()
    client.set_cookie("session", "junk")
    client.set_cookie("api_key", key_a)
    resp = client.get(f"/api/v1/links/verify/{token}", headers={**bearer(key_a), "X-Project-Id": str(pid_a)})
    assert resp.status_code == 200 and row(api_app, vid)["status"] == "verified"
    assert resp.headers.getlist("Set-Cookie") == []
    vid2, token2 = add_link(api_app, pid_b)
    assert click(api_app, token2, headers={"Authorization": "Bearer junk"}).status_code == 200
    assert row(api_app, vid2)["status"] == "verified"


# ---- a link works once --------------------------------------------------------------------------


def test_a_second_click_is_409_and_changes_nothing(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    assert click(api_app, token).status_code == 200
    before = snapshot(api_app)
    for _ in range(3):
        resp = click(api_app, token)
        assert (resp.status_code, error_code(resp)) == (409, "already_verified")
        assert resp.get_json()["error"]["message"] == api.LINK_VERIFY_MESSAGES["already_verified"]
        assert_private(resp)
    assert snapshot(api_app) == before  # the first verified_at is kept


def test_a_used_link_stays_used_after_its_time_runs_out(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    assert click(api_app, token).status_code == 200
    sql(api_app, "UPDATE verifications SET expires_at = now() - interval '1 hour' WHERE id = :i", i=vid)
    resp = click(api_app, token)
    assert (resp.status_code, error_code(resp)) == (409, "already_verified")
    assert row(api_app, vid)["status"] == "verified"


# ---- expiry -------------------------------------------------------------------------------------


def test_a_sent_link_past_its_time_is_410_and_stored_expired(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    resp = click(api_app, token)
    assert (resp.status_code, error_code(resp)) == (410, "expired")
    assert resp.get_json()["error"]["message"] == api.LINK_VERIFY_MESSAGES["expired"]
    assert_private(resp)
    stored = row(api_app, vid)
    assert stored["status"] == "expired" and stored["verified_at"] is None
    again = click(api_app, token)  # a stored ``expired`` row answers the same, without another write
    assert (again.status_code, error_code(again)) == (410, "expired")


def test_the_expiry_instant_is_too_late_and_a_microsecond_earlier_is_not(api_app, monkeypatch):
    pid, _ = setup_project(api_app, sender=False)
    instant = datetime(2031, 5, 5, 12, 0, 0, tzinfo=timezone.utc)
    late_id, late = add_link(api_app, pid, expires_at=instant)
    ok_id, ok = add_link(api_app, pid, expires_at=instant + timedelta(microseconds=1))
    monkeypatch.setattr(api, "utcnow", lambda: instant)
    assert click(api_app, late).status_code == 410 and row(api_app, late_id)["status"] == "expired"
    assert click(api_app, ok).status_code == 200 and row(api_app, ok_id)["status"] == "verified"


def test_a_mailed_link_stops_working_after_its_expiry(api_app, monkeypatch):
    google = Google()
    monkeypatch.setattr("requests.post", google)
    pid, key = setup_project(api_app, link_expiry_minutes=5)
    assert api_app.test_client().post("/api/v1/links/send", json={"email": "u@example.com"},
                                      headers=bearer(key)).status_code == 201
    path = LINK_RE.search(body_text_of(google.sent()[0])).group(1)
    sql(api_app, "UPDATE verifications SET expires_at = now() - interval '1 second'")
    assert api_app.test_client().get(path).status_code == 410


# ---- a link whose mail never left ---------------------------------------------------------------


@pytest.mark.parametrize("status", ["pending", "failed"])
@pytest.mark.parametrize("hours", [1, -1])
def test_a_link_that_was_never_delivered_is_409_not_sent_and_untouched(api_app, status, hours):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid, status=status,
                          expires_at=datetime.now(timezone.utc) + timedelta(hours=hours))
    before = snapshot(api_app)
    resp = click(api_app, token)
    assert (resp.status_code, error_code(resp)) == (409, "not_sent")
    assert resp.get_json()["error"]["message"] == api.LINK_VERIFY_MESSAGES["not_sent"]
    assert_private(resp)
    assert snapshot(api_app) == before


# ---- unknown means unknown ----------------------------------------------------------------------


def test_every_unknown_case_gives_one_identical_answer_and_changes_nothing(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    pid2, _ = setup_project(api_app, email="b@example.com", sender=False)
    inactive_vid, inactive_token = add_link(api_app, pid2)
    sql(api_app, "UPDATE users SET is_active = false WHERE email = 'b@example.com'")
    pid3, _ = setup_project(api_app, email="c@example.com", sender=False)
    off_vid, off_token = add_link(api_app, pid3)
    sql(api_app, "UPDATE projects SET status = 'disabled' WHERE id = :i", i=pid3)
    before = snapshot(api_app)

    reference = click(api_app, generate_link_token())  # well-formed, no such hash
    assert (reference.status_code, error_code(reference)) == (404, "not_found")
    assert reference.get_json()["error"]["message"] == api.LINK_VERIFY_MESSAGES["not_found"]
    assert_private(reference)
    cases = [
        "A" * 42, "A" * 44, "A" * 42 + "!", "A" * 5000, "ver_" + "a" * 24, hash_link_token(token),  # malformed
        inactive_token,  # the owner's account is deactivated
        off_token,       # the project is disabled
    ]
    for case in cases:
        assert shape(click(api_app, case)) == shape(reference), case[:12]
    assert snapshot(api_app) == before


def test_re_enabling_the_project_makes_its_link_work_again(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    sql(api_app, "UPDATE projects SET status = 'disabled' WHERE id = :i", i=pid)
    assert click(api_app, token).status_code == 404
    sql(api_app, "UPDATE projects SET status = 'active' WHERE id = :i", i=pid)
    assert click(api_app, token).status_code == 200 and row(api_app, vid)["status"] == "verified"


def test_a_code_verification_can_never_be_opened_by_a_link(api_app):
    pid, _ = setup_project(api_app, sender=False)
    otp_id = add_otp_row(api_app, pid)
    before = snapshot(api_app)
    for guess in (otp_id, "ver_" + "a" * 24, generate_link_token()):
        assert click(api_app, guess).status_code == 404
    assert snapshot(api_app) == before


# ---- methods ------------------------------------------------------------------------------------


def test_head_and_other_methods_never_use_a_link_up(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    client = api_app.test_client()
    url = f"/api/v1/links/verify/{token}"
    before = snapshot(api_app)
    head = client.head(url)
    assert head.status_code == 405 and head.headers["Allow"] == "GET"
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert client.open(url, method=method).status_code == 405, method
    assert snapshot(api_app) == before
    assert client.get(url).status_code == 200  # the link was still usable


# ---- end to end with /links/send ----------------------------------------------------------------


def test_the_link_in_the_mail_opens_this_route_once(api_app, monkeypatch):
    google = Google()
    monkeypatch.setattr("requests.post", google)
    pid, key = setup_project(api_app)
    sent = api_app.test_client().post("/api/v1/links/send", json={"email": "user@example.com"}, headers=bearer(key))
    assert sent.status_code == 201
    vid = sent.get_json()["verification_id"]
    path = LINK_RE.search(body_text_of(google.sent()[0])).group(1)  # exactly what the recipient clicks
    assert row(api_app, vid)["status"] == "sent"
    resp = api_app.test_client().get(path)
    assert resp.status_code == 200 and resp.get_json()["status"] == "verified"
    stored = row(api_app, vid)
    assert stored["status"] == "verified" and stored["verified_at"] is not None
    again = api_app.test_client().get(path)
    assert (again.status_code, error_code(again)) == (409, "already_verified")


# ---- locking and parallel clicks ----------------------------------------------------------------


def test_the_lookup_holds_the_row_until_the_transaction_ends(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    other, other_token = add_link(api_app, pid)
    with api_app.app_context():
        assert not row_is_locked(vid)
        found = verifications.get_link_verification(token, lock=True)
        assert found is not None and found.id == vid
        assert row_is_locked(vid) and not row_is_locked(other)  # only this row
        db.session.rollback()
        assert not row_is_locked(vid)
        plain = verifications.get_link_verification(other_token)  # no lock requested, none taken
        assert plain is not None and not row_is_locked(other)
        db.session.rollback()


def test_a_disabled_project_lookup_returns_nothing_and_the_lock_is_released(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    sql(api_app, "UPDATE projects SET status = 'disabled' WHERE id = :i", i=pid)
    with api_app.app_context():
        assert verifications.get_link_verification(token, lock=True) is None
        db.session.rollback()
        assert not row_is_locked(vid)


def test_the_lock_and_the_transaction_are_gone_after_every_answer(api_app):
    pid, _ = setup_project(api_app, sender=False)
    ok_id, ok = add_link(api_app, pid)
    used_id, used = add_link(api_app, pid, status="verified")
    expired_id, expired = add_link(api_app, pid, expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    pending_id, pending = add_link(api_app, pid, status="pending")
    for token in (ok, used, expired, pending, generate_link_token(), "bad"):
        click(api_app, token)
        assert idle_in_transaction(api_app) == 0
    with api_app.app_context():
        assert not any(row_is_locked(i) for i in (ok_id, used_id, expired_id, pending_id))


def test_n_parallel_clicks_give_exactly_one_success(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    results, barrier = [None] * N, threading.Barrier(N)

    def call(i):
        client = api_app.test_client()
        barrier.wait()
        try:
            resp = client.get(f"/api/v1/links/verify/{token}")
            results[i] = (resp.status_code, resp.get_json().get("error", {}).get("code"))
        except BaseException as exc:  # shown in the failure message instead of a bare timeout
            results[i] = ("exception", type(exc).__name__)

    threads = [threading.Thread(target=call, args=(i,)) for i in range(N)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert all(r is not None for r in results), "a request did not finish (deadlock or timeout)"
    assert Counter(r[0] for r in results) == {200: 1, 409: N - 1}, results
    assert {r[1] for r in results if r[0] == 409} == {"already_verified"}
    stored = row(api_app, vid)
    assert stored["status"] == "verified" and stored["verified_at"] is not None


def test_parallel_clicks_on_different_links_do_not_wait_for_each_other(api_app):
    pid, _ = setup_project(api_app, sender=False)
    links = [add_link(api_app, pid) for _ in range(8)]
    results, barrier = [None] * len(links), threading.Barrier(len(links))

    def call(i, token):
        client = api_app.test_client()
        barrier.wait()
        results[i] = client.get(f"/api/v1/links/verify/{token}").status_code

    threads = [threading.Thread(target=call, args=(i, t)) for i, (_, t) in enumerate(links)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert results == [200] * len(links)
    assert all(row(api_app, v)["status"] == "verified" for v, _ in links)


# ---- failures -----------------------------------------------------------------------------------


def test_a_read_failure_is_a_plain_500_and_the_link_stays_usable(api_app, monkeypatch, caplog):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    real = db.session.execute

    def failing(statement, *a, **k):
        if "verifications" in str(statement):
            raise OperationalError("SELECT secret-sql", {"p": "secret-param"}, Exception("secret-driver-text"))
        return real(statement, *a, **k)

    with monkeypatch.context() as patched:
        patched.setattr(db.session, "execute", failing)
        with caplog.at_level(logging.DEBUG):
            resp = click(api_app, token)
    assert (resp.status_code, error_code(resp)) == (500, "internal_error")
    text = resp.get_data(as_text=True) + caplog.text
    assert "secret" not in text and token not in text and hash_link_token(token) not in text and vid not in text
    assert "OperationalError" in caplog.text  # the class name only
    assert_private(resp)
    assert row(api_app, vid)["status"] == "sent"
    assert click(api_app, token).status_code == 200


def _failing_commit_once(monkeypatch):
    real, state = db.session.commit, {"n": 0}

    def failing():
        state["n"] += 1
        if state["n"] == 1:
            raise OperationalError("UPDATE secret-sql", {"p": "secret-param"}, Exception("secret-driver-text"))
        return real()

    monkeypatch.setattr(db.session, "commit", failing)


def test_a_failed_consume_write_is_a_plain_500_and_the_same_link_works_on_retry(api_app, monkeypatch, caplog):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    _failing_commit_once(monkeypatch)
    with caplog.at_level(logging.DEBUG):
        resp = click(api_app, token)
    assert (resp.status_code, error_code(resp)) == (500, "internal_error")
    assert "secret" not in resp.get_data(as_text=True) + caplog.text and token not in caplog.text
    assert_private(resp)
    stored = row(api_app, vid)
    assert stored["status"] == "sent" and stored["verified_at"] is None  # nothing half-written
    retry = click(api_app, token)
    assert retry.status_code == 200 and row(api_app, vid)["status"] == "verified"


def test_a_failed_expiry_write_is_a_plain_500_and_the_row_stays_sent(api_app, monkeypatch):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid, expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    _failing_commit_once(monkeypatch)
    resp = click(api_app, token)
    assert (resp.status_code, error_code(resp)) == (500, "internal_error")
    assert row(api_app, vid)["status"] == "sent"
    assert error_code(click(api_app, token)) == "expired" and row(api_app, vid)["status"] == "expired"


def test_a_lock_that_cannot_be_had_is_a_fast_500_and_changes_nothing(api_app, monkeypatch):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    monkeypatch.setattr(verifications, "LOCK_TIMEOUT_MS", 200)
    with api_app.app_context(), db.engine.connect() as holder:
        holder.execute(sa.text("SELECT id FROM verifications WHERE id = :i FOR UPDATE"), {"i": vid})
        resp = click(api_app, token)  # waits 200 ms for the holder, then gives up
        holder.rollback()
    assert (resp.status_code, error_code(resp)) == (500, "internal_error")
    assert row(api_app, vid)["status"] == "sent"
    assert click(api_app, token).status_code == 200


def test_a_click_waits_for_a_lock_holder_and_then_sees_its_result(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    outcome = {}

    def clicker():
        outcome["resp"] = click(api_app, token)

    with api_app.app_context(), db.engine.connect() as holder:
        holder.execute(sa.text("SELECT id FROM verifications WHERE id = :i FOR UPDATE"), {"i": vid})
        thread = threading.Thread(target=clicker)
        thread.start()
        thread.join(0.5)
        assert thread.is_alive()  # blocked on the row lock
        holder.execute(sa.text("UPDATE verifications SET status = 'verified', verified_at = now() WHERE id = :i"),
                       {"i": vid})
        holder.commit()
    thread.join(30)
    assert (outcome["resp"].status_code, error_code(outcome["resp"])) == (409, "already_verified")


# ---- nothing leaks ------------------------------------------------------------------------------


def test_the_token_never_reaches_an_answer_a_log_or_a_cookie(api_app, caplog):
    pid, _ = setup_project(api_app, sender=False)
    ok_id, ok = add_link(api_app, pid)
    used_id, used = add_link(api_app, pid, status="verified")
    expired_id, expired = add_link(api_app, pid, expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    pending_id, pending = add_link(api_app, pid, status="pending")
    answers = []
    with caplog.at_level(logging.DEBUG):
        for token in (ok, used, expired, pending, generate_link_token(), "A" * 42):
            answers.append((token, click(api_app, token)))
    for token, resp in answers:
        assert token not in resp.get_data(as_text=True) and hash_link_token(token) not in resp.get_data(as_text=True)
        assert all(token not in value for value in resp.headers.values())
        assert resp.headers.getlist("Set-Cookie") == []
    seen_by_log = caplog.text
    for token in (ok, used, expired, pending):
        assert token not in seen_by_log and hash_link_token(token) not in seen_by_log
