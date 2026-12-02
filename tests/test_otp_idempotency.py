"""Task 4.1.8: ``Idempotency-Key`` on ``POST /api/v1/otp/send``.

The first group needs no database (key rules, request fingerprint, header parsing, error codes).
The rest runs on real PostgreSQL with Google mocked: replay, conflict, a request still in flight,
failed sends giving the key back, the 24 hour lifetime, abandoned claims, and parallel requests.
"""
import logging
import threading
import time

import pytest
import requests
import sqlalchemy as sa
from oauth_helpers import FakeResponse
from otp_helpers import Google, make_otp_app, setup_project
from sqlalchemy.exc import OperationalError

from api_helpers import bearer, code_of
from app import idempotency, verifications
from app.api_errors import ERROR_CODES, ApiError
from app.api import iso_utc
from app.api_validation import parse_idempotency_key
from app.extensions import db
from app.idempotency import (
    IN_PROGRESS_TIMEOUT,
    KEY_LIFETIME,
    OUTCOME_CONFLICT,
    OUTCOME_IN_PROGRESS,
    OUTCOME_OWNED,
    OUTCOME_REPLAY,
    InvalidIdempotencyKey,
    claim_key,
    finish_key,
    release_key,
    request_fingerprint,
    validate_key,
)
from app.models import IdempotencyKey, Project, Verification

URL = "/api/v1/otp/send"
KNOWN_CODE = "424242"
BODY = {"email": "user@example.com", "purpose": "signup"}
KEY = "order-1234"


# ---- No database --------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["a", "order-1234", "550e8400-e29b-41d4-a716-446655440000", "a.b_c:d/e=f+g~!", "x" * 255,
                                   "".join(chr(c) for c in range(0x21, 0x7F))])
def test_acceptable_keys(value):
    assert validate_key(value) == value


@pytest.mark.parametrize("value", ["", " ", "a b", " a", "a ", "a\tb", "a\nb", "a\n", "a\r\nb", "x" * 256, "é", "key\u00a0x",
                                   "key\u2028x", "a\x00b", "a\x7fb", None, 123, b"abc", ["a"]])
def test_unacceptable_keys(value):
    with pytest.raises(InvalidIdempotencyKey):
        validate_key(value)


def test_the_error_text_never_echoes_the_value():
    with pytest.raises(InvalidIdempotencyKey) as info:
        validate_key("secret value")
    assert "secret" not in str(info.value) and "Idempotency-Key" in str(info.value)


def test_fingerprint_is_sha256_hex_and_stable():
    first = request_fingerprint("otp.send", "a@b.co", "signup")
    assert len(first) == 64 and first == first.lower() and int(first, 16) >= 0
    assert first == request_fingerprint("otp.send", "a@b.co", "signup")


def test_fingerprint_changes_with_every_part():
    base = request_fingerprint("otp.send", "a@b.co", "signup")
    assert len({
        base,
        request_fingerprint("otp.send", "c@b.co", "signup"),
        request_fingerprint("otp.send", "a@b.co", "login"),
        request_fingerprint("links.send", "a@b.co", "signup"),
    }) == 4


def test_fingerprint_keeps_parts_apart():
    assert request_fingerprint("e", "ab", "c") != request_fingerprint("e", "a", "bc")
    assert request_fingerprint("e", "a", "b") != request_fingerprint("e", "a,b")
    assert request_fingerprint("e", "a", None) != request_fingerprint("e", "a", "null")


def test_fingerprint_handles_any_text():
    assert len(request_fingerprint("otp.send", "ünï@example.com", "x\u2028y")) == 64


def test_the_lifetimes():
    assert KEY_LIFETIME.total_seconds() == 24 * 3600
    assert IN_PROGRESS_TIMEOUT.total_seconds() > 60  # longer than the slowest real send (~30 s)


def test_claim_repr_hides_internals():
    assert "key" not in repr(idempotency.Claim(1, object(), 5)).lower()


def test_new_error_codes_are_409s_with_helpful_fixed_messages():
    for code in ("idempotency_conflict", "idempotency_in_progress"):
        status, message = ERROR_CODES[code]
        assert status == 409 and "Idempotency-Key" in message and KNOWN_CODE not in message
    assert ERROR_CODES["idempotency_conflict"][1] != ERROR_CODES["idempotency_in_progress"][1]


@pytest.fixture
def ctx(make_app):
    return make_app()


def test_header_absent_is_none(ctx):
    with ctx.test_request_context("/", method="POST"):
        assert parse_idempotency_key() is None


def test_header_present_is_returned_as_sent(ctx):
    with ctx.test_request_context("/", method="POST", headers={"Idempotency-Key": KEY}):
        assert parse_idempotency_key() == KEY


def test_header_name_is_case_insensitive(ctx):
    with ctx.test_request_context("/", method="POST", headers={"idempotency-key": KEY}):
        assert parse_idempotency_key() == KEY


@pytest.mark.parametrize("value", ["", "a b", "x" * 256, "é"])
def test_a_bad_header_is_a_validation_error_that_does_not_echo_it(ctx, value):
    with ctx.test_request_context("/", method="POST", headers={"Idempotency-Key": value}):
        with pytest.raises(ApiError) as info:
            parse_idempotency_key()
    assert info.value.code == "validation_error" and info.value.status == 400
    assert value not in info.value.message or value == ""


# ---- Real database ------------------------------------------------------------------------


@pytest.fixture
def google(monkeypatch):
    g = Google()
    monkeypatch.setattr(requests, "post", g)
    return g


@pytest.fixture
def api_app(make_app, clean_db_url, google):
    app = make_otp_app(make_app, clean_db_url)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def known_code(monkeypatch):
    monkeypatch.setattr(verifications, "generate_otp", lambda: KNOWN_CODE)
    return KNOWN_CODE


def send(app, api_key, body=None, key=KEY, **headers):
    hdrs = dict(bearer(api_key))
    if key is not None:
        hdrs["Idempotency-Key"] = key
    hdrs.update(headers)
    return app.test_client().post(URL, json=BODY if body is None else body, headers=hdrs)


def scalar(app, statement):
    with app.app_context():
        return db.session.scalar(statement)


def verification_count(app):
    return scalar(app, sa.select(sa.func.count()).select_from(Verification))


def claims(app):
    with app.app_context():
        return db.session.execute(sa.select(IdempotencyKey).order_by(IdempotencyKey.id)).scalars().all()


def sql(app, statement, **params):
    with app.app_context():
        db.session.execute(sa.text(statement), params)
        db.session.commit()


def age(app, seconds, key=KEY):
    """Pretend the claim was made ``seconds`` ago."""
    sql(app, "UPDATE idempotency_keys SET created_at = created_at - make_interval(secs => :s) WHERE key = :k",
        s=seconds, k=key)


# -- Replay ---------------------------------------------------------------------------------


def test_the_same_key_and_request_sends_one_email_and_repeats_the_answer(api_app, google):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key)
    second = send(api_app, api_key)
    third = send(api_app, api_key)
    assert first.status_code == second.status_code == third.status_code == 201
    assert first.get_json() == second.get_json() == third.get_json()
    assert len(google.sent()) == 1
    assert verification_count(api_app) == 1
    assert "Idempotent-Replayed" not in first.headers
    for replay in (second, third):
        assert replay.headers["Idempotent-Replayed"] == "true"
        assert replay.headers["Cache-Control"] == "no-store"
        assert replay.mimetype == "application/json"
    (claim,) = claims(api_app)
    assert claim.verification_id == first.get_json()["verification_id"]


def test_the_replay_never_carries_the_code(api_app, known_code):
    _, api_key = setup_project(api_app)
    send(api_app, api_key)
    replay = send(api_app, api_key)
    assert set(replay.get_json()) == {"verification_id", "status", "expires_at"}
    assert known_code not in replay.get_data(as_text=True)


def test_a_replay_is_still_the_first_answer_after_the_verification_moved_on(api_app):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key).get_json()
    sql(api_app, "UPDATE verifications SET status = 'locked', attempts = max_attempts")
    assert send(api_app, api_key).get_json() == first
    sql(api_app, "UPDATE verifications SET status = 'verified', verified_at = now(), attempts = 0")
    assert send(api_app, api_key).get_json() == first
    # ``expires_at`` is the row's current deadline (a resend, Task 4.3.4, moves it), so it follows the row;
    # ``verification_id`` and ``status`` stay what the first answer said.
    sql(api_app, "UPDATE verifications SET expires_at = expires_at + interval '1 hour'")
    moved = send(api_app, api_key).get_json()
    assert moved["verification_id"] == first["verification_id"] and moved["status"] == "sent"
    assert moved["expires_at"] != first["expires_at"]
    assert moved["expires_at"] == iso_utc(scalar(api_app, sa.select(Verification.expires_at)))


def test_the_same_request_written_differently_is_the_same_request(api_app, google):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key, {"email": "  User@Example.COM ", "purpose": "signup"})
    second = send(api_app, api_key, {"purpose": "signup", "email": "user@example.com"})
    assert second.get_json() == first.get_json() and len(google.sent()) == 1


def test_the_default_purpose_matches_an_explicit_one(api_app, google):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key, {"email": "user@example.com"})
    second = send(api_app, api_key, {"email": "user@example.com", "purpose": "verification"})
    assert second.get_json() == first.get_json() and len(google.sent()) == 1


def test_a_key_of_255_characters_works(api_app, google):
    _, api_key = setup_project(api_app)
    long_key = "k" * 255
    assert send(api_app, api_key, key=long_key).status_code == 201
    assert send(api_app, api_key, key=long_key).headers["Idempotent-Replayed"] == "true"
    assert len(google.sent()) == 1


def test_keys_are_case_sensitive(api_app, google):
    _, api_key = setup_project(api_app)
    send(api_app, api_key, key="Order-1")
    send(api_app, api_key, key="order-1")
    assert len(google.sent()) == 2


# -- Conflict -------------------------------------------------------------------------------


@pytest.mark.parametrize("other", [
    {"email": "other@example.com", "purpose": "signup"},
    {"email": "user@example.com", "purpose": "login"},
    {"email": "user@example.com"},
])
def test_the_same_key_with_a_different_request_is_a_409_and_sends_nothing(api_app, google, other):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key)
    resp = send(api_app, api_key, other)
    assert resp.status_code == 409 and code_of(resp) == "idempotency_conflict"
    assert resp.get_json()["error"]["message"] == ERROR_CODES["idempotency_conflict"][1]
    assert "Idempotent-Replayed" not in resp.headers
    assert len(google.sent()) == 1 and verification_count(api_app) == 1
    assert send(api_app, api_key).get_json() == first.get_json()  # the original still replays
    assert "other@example.com" not in resp.get_data(as_text=True)


# -- Without a key, with other keys, other projects -----------------------------------------


def test_without_a_key_every_request_is_new_and_nothing_is_stored(api_app, google):
    _, api_key = setup_project(api_app)
    ids = {send(api_app, api_key, key=None).get_json()["verification_id"] for _ in range(2)}
    assert len(ids) == 2 and len(google.sent()) == 2 and claims(api_app) == []


def test_different_keys_are_different_requests(api_app, google):
    _, api_key = setup_project(api_app)
    one, two = send(api_app, api_key, key="k1"), send(api_app, api_key, key="k2")
    assert one.get_json()["verification_id"] != two.get_json()["verification_id"]
    assert len(google.sent()) == 2


def test_two_projects_can_use_the_same_key_independently(api_app, google):
    _, key_a = setup_project(api_app, email="a@example.com")
    _, key_b = setup_project(api_app, email="b@example.com")
    one, two = send(api_app, key_a), send(api_app, key_b)
    assert one.status_code == two.status_code == 201
    assert one.get_json()["verification_id"] != two.get_json()["verification_id"]
    assert "Idempotent-Replayed" not in two.headers and len(google.sent()) == 2
    assert send(api_app, key_a).get_json() == one.get_json()
    assert send(api_app, key_b).get_json() == two.get_json()
    assert len(claims(api_app)) == 2


def test_another_projects_key_is_never_a_conflict_or_a_replay(api_app, google):
    _, key_a = setup_project(api_app, email="a@example.com")
    _, key_b = setup_project(api_app, email="b@example.com")
    send(api_app, key_a, {"email": "first@example.com"})
    resp = send(api_app, key_b, {"email": "second@example.com"})
    assert resp.status_code == 201 and "Idempotent-Replayed" not in resp.headers


# -- Header validation ----------------------------------------------------------------------


@pytest.mark.parametrize("value", ["", "a b", "x" * 256, "é", " "])
def test_a_bad_header_is_a_400_and_nothing_is_stored_or_sent(api_app, google, value):
    _, api_key = setup_project(api_app)
    resp = send(api_app, api_key, key=value)
    assert resp.status_code == 400 and code_of(resp) == "validation_error"
    assert google.calls == [] and verification_count(api_app) == 0 and claims(api_app) == []


def test_an_invalid_body_with_a_key_is_a_400_and_stores_no_claim(api_app, google):
    _, api_key = setup_project(api_app)
    for body in ({"email": "not-an-email"}, {"emial": "a@b.co"}, {}):
        resp = send(api_app, api_key, body)
        assert resp.status_code == 400
    assert claims(api_app) == [] and google.calls == []


def test_a_bad_api_key_is_a_401_before_the_header_matters(api_app, google):
    setup_project(api_app)
    resp = send(api_app, "evaas_live_wrongwron_" + "x" * 40, key="a b")
    assert resp.status_code == 401
    assert claims(api_app) == []


# -- Requests that sent nothing give the key back -------------------------------------------


@pytest.mark.parametrize("failure", [FakeResponse(500, {}), FakeResponse(400, {"error": {"status": "INVALID_ARGUMENT"}})])
def test_a_failed_send_releases_the_key_so_the_same_key_tries_again(api_app, google, failure):
    _, api_key = setup_project(api_app)
    google.send = failure
    resp = send(api_app, api_key)
    assert resp.status_code == 502 and code_of(resp) == "delivery_failed"
    assert claims(api_app) == []
    google.send = FakeResponse(200, {"id": "m2"})
    retry = send(api_app, api_key)
    assert retry.status_code == 201 and "Idempotent-Replayed" not in retry.headers
    (claim,) = claims(api_app)
    assert claim.verification_id == retry.get_json()["verification_id"]
    assert send(api_app, api_key).get_json() == retry.get_json()
    assert len(google.sent()) == 2  # the refused one and the accepted one; the replay sent nothing


def test_a_failed_send_does_not_block_a_different_request_with_the_same_key(api_app, google):
    _, api_key = setup_project(api_app)
    google.send = FakeResponse(500, {})
    send(api_app, api_key)
    google.send = FakeResponse(200, {"id": "m"})
    assert send(api_app, api_key, {"email": "other@example.com"}).status_code == 201


def test_no_sender_is_a_409_that_keeps_no_claim_and_connecting_one_fixes_the_same_key(api_app, google):
    pid, api_key = setup_project(api_app, sender=False)
    resp = send(api_app, api_key)
    assert resp.status_code == 409 and code_of(resp) == "no_sender_connected"
    assert claims(api_app) == [] and google.calls == [] and verification_count(api_app) == 0
    from otp_helpers import connect_sender

    connect_sender(api_app, pid)
    assert send(api_app, api_key).status_code == 201


def test_a_replay_still_works_after_the_sender_was_disconnected(api_app, google):
    pid, api_key = setup_project(api_app)
    first = send(api_app, api_key)
    sql(api_app, "DELETE FROM email_senders")
    replay = send(api_app, api_key)
    assert replay.status_code == 201 and replay.get_json() == first.get_json()
    assert send(api_app, api_key, key="fresh").status_code == 409  # but a new request has no sender


def test_a_bug_while_sending_releases_the_key(api_app, google, monkeypatch):
    _, api_key = setup_project(api_app)
    import app.otp_delivery as delivery

    def boom(*a, **k):
        raise RuntimeError("bug")

    with monkeypatch.context() as patch:
        patch.setattr(delivery, "send_project_message", boom)
        assert send(api_app, api_key).status_code == 500
    assert claims(api_app) == []
    assert send(api_app, api_key).status_code == 201


def test_a_database_error_creating_the_row_releases_the_key(api_app, google, monkeypatch):
    _, api_key = setup_project(api_app)

    def boom(*a, **k):
        raise verifications.VerificationStoreError()

    with monkeypatch.context() as patch:
        patch.setattr("app.api.create_otp_verification", boom)
        resp = send(api_app, api_key)
    assert resp.status_code == 500 and claims(api_app) == [] and google.calls == []
    assert send(api_app, api_key).status_code == 201


def test_a_result_that_could_not_be_saved_after_gmail_accepted_releases_the_key(api_app, google, monkeypatch):
    """Gmail accepted but the row was not marked ``sent``: the client got a 500, so a retry must try again."""
    _, api_key = setup_project(api_app)
    from app.otp_delivery import DeliveryResult

    with monkeypatch.context() as patch:
        patch.setattr("app.api.deliver_otp", lambda *a, **k: DeliveryResult(False, "not_recorded", True))
        assert send(api_app, api_key).status_code == 500
    assert claims(api_app) == []
    assert send(api_app, api_key).status_code == 201


# -- 24 hours -------------------------------------------------------------------------------


def test_a_key_is_still_remembered_just_under_24_hours(api_app, google):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key)
    age(api_app, 23 * 3600 + 59 * 60)
    replay = send(api_app, api_key)
    assert replay.headers["Idempotent-Replayed"] == "true" and replay.get_json() == first.get_json()
    assert len(google.sent()) == 1


def test_after_24_hours_the_key_is_free_again_even_for_another_request(api_app, google):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key)
    age(api_app, 24 * 3600 + 60)
    other = send(api_app, api_key, {"email": "other@example.com"})
    assert other.status_code == 201 and "Idempotent-Replayed" not in other.headers
    assert other.get_json()["verification_id"] != first.get_json()["verification_id"]
    assert len(google.sent()) == 2
    (claim,) = claims(api_app)  # the same row, taken over
    assert claim.verification_id == other.get_json()["verification_id"]
    assert send(api_app, api_key, {"email": "other@example.com"}).headers["Idempotent-Replayed"] == "true"
    assert send(api_app, api_key).status_code == 409  # the old request is now the conflicting one


def test_after_24_hours_the_same_request_sends_again(api_app, google):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key)
    age(api_app, 25 * 3600)
    again = send(api_app, api_key)
    assert again.status_code == 201 and again.get_json()["verification_id"] != first.get_json()["verification_id"]
    assert len(google.sent()) == 2


# -- In flight and abandoned ----------------------------------------------------------------


def test_a_second_request_while_the_first_is_being_sent_is_a_409_with_retry_after(api_app, google):
    _, api_key = setup_project(api_app)
    started, release = threading.Event(), threading.Event()
    outcome = {}

    def block():
        started.set()
        assert release.wait(20)

    google.on_send = block

    def first():
        outcome["resp"] = send(api_app, api_key)

    worker = threading.Thread(target=first)
    worker.start()
    try:
        assert started.wait(20)
        resp = send(api_app, api_key)
        assert resp.status_code == 409 and code_of(resp) == "idempotency_in_progress"
        assert resp.headers["Retry-After"] == str(idempotency.IN_PROGRESS_RETRY_AFTER_SECONDS)
        assert resp.get_json()["error"]["message"] == ERROR_CODES["idempotency_in_progress"][1]
        # A different request with the same key is a conflict even while the first runs.
        other = send(api_app, api_key, {"email": "other@example.com"})
        assert other.status_code == 409 and code_of(other) == "idempotency_conflict"
        # A different key is not held up.
        google.on_send = None
        assert send(api_app, api_key, key="other-key").status_code == 201
    finally:
        release.set()
        worker.join(30)
    assert outcome["resp"].status_code == 201
    replay = send(api_app, api_key)
    assert replay.get_json() == outcome["resp"].get_json() and replay.headers["Idempotent-Replayed"] == "true"
    assert len(google.sent()) == 2  # the first request and the other key


def test_if_the_first_request_fails_while_another_waits_the_retry_can_go_through(api_app, google):
    _, api_key = setup_project(api_app)
    started, release = threading.Event(), threading.Event()
    outcome = {}

    def block():
        started.set()
        assert release.wait(20)

    google.on_send = block
    google.send = FakeResponse(500, {})

    worker = threading.Thread(target=lambda: outcome.update(resp=send(api_app, api_key)))
    worker.start()
    try:
        assert started.wait(20)
        assert code_of(send(api_app, api_key)) == "idempotency_in_progress"
    finally:
        release.set()
        worker.join(30)
    assert outcome["resp"].status_code == 502 and claims(api_app) == []
    google.on_send = None
    google.send = FakeResponse(200, {"id": "m"})
    assert send(api_app, api_key).status_code == 201


def _insert_claim(app, pid, key=KEY, request_hash=None, verification_id=None):
    sql(app, "INSERT INTO idempotency_keys (project_id, key, request_hash, verification_id) VALUES (:p, :k, :h, :v)",
        p=pid, k=key, h=request_hash or request_fingerprint("otp.send", "user@example.com", "signup"), v=verification_id)


def test_a_recent_claim_without_a_result_is_in_progress(api_app, google):
    pid, api_key = setup_project(api_app)
    _insert_claim(api_app, pid)
    age(api_app, 10)
    resp = send(api_app, api_key)
    assert resp.status_code == 409 and code_of(resp) == "idempotency_in_progress"
    assert google.calls == []


def test_an_abandoned_claim_is_taken_over(api_app, google):
    """The worker that made the claim died: after the timeout the key is usable again."""
    pid, api_key = setup_project(api_app)
    _insert_claim(api_app, pid)
    age(api_app, IN_PROGRESS_TIMEOUT.total_seconds() + 5)
    resp = send(api_app, api_key)
    assert resp.status_code == 201 and len(google.sent()) == 1
    (claim,) = claims(api_app)
    assert claim.verification_id == resp.get_json()["verification_id"]


def test_an_abandoned_claim_of_another_request_is_taken_over_too(api_app, google):
    pid, api_key = setup_project(api_app)
    _insert_claim(api_app, pid, request_hash=request_fingerprint("otp.send", "dead@example.com", "signup"))
    age(api_app, IN_PROGRESS_TIMEOUT.total_seconds() + 5)
    assert send(api_app, api_key).status_code == 201


def test_a_claim_with_a_result_is_not_taken_over_by_the_short_timeout(api_app, google):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key)
    age(api_app, IN_PROGRESS_TIMEOUT.total_seconds() + 5)
    assert send(api_app, api_key).get_json() == first.get_json() and len(google.sent()) == 1


# -- Claim, finish and release as functions -------------------------------------------------


def hash_of(email="user@example.com"):
    return request_fingerprint("otp.send", email, "signup")


def test_claim_outcomes(api_app):
    pid, _ = setup_project(api_app)
    with api_app.app_context():
        first = claim_key(pid, KEY, hash_of())
        assert first.outcome == OUTCOME_OWNED and first.claim is not None and first.replay is None
        assert claim_key(pid, KEY, hash_of()).outcome == OUTCOME_IN_PROGRESS
        assert claim_key(pid, KEY, hash_of("x@example.com")).outcome == OUTCOME_CONFLICT
        assert claim_key(pid, "other", hash_of()).outcome == OUTCOME_OWNED
        assert not db.session().in_transaction()  # nothing is left open


def test_finish_then_replay(api_app):
    pid, api_key = setup_project(api_app)
    first = send(api_app, api_key, key="seed").get_json()
    with api_app.app_context():
        claim = claim_key(pid, KEY, hash_of()).claim
        assert finish_key(claim, first["verification_id"]) is True
        again = claim_key(pid, KEY, hash_of())
        assert again.outcome == OUTCOME_REPLAY and again.replay.verification_id == first["verification_id"]
        assert finish_key(claim, first["verification_id"]) is False  # already finished
        assert release_key(claim) is True
        assert claim_key(pid, KEY, hash_of()).outcome == OUTCOME_REPLAY  # a finished claim is never released
        assert not db.session().in_transaction()


def test_release_frees_the_key(api_app):
    pid, _ = setup_project(api_app)
    with api_app.app_context():
        claim = claim_key(pid, KEY, hash_of()).claim
        assert release_key(claim) is True and release_key(claim) is True  # twice is fine
        assert claim_key(pid, KEY, hash_of("x@example.com")).outcome == OUTCOME_OWNED


def test_an_old_request_cannot_finish_or_release_a_newer_owners_claim(api_app):
    pid, api_key = setup_project(api_app)
    done = send(api_app, api_key, key="seed").get_json()
    with api_app.app_context():
        old = claim_key(pid, KEY, hash_of()).claim
    age(api_app, IN_PROGRESS_TIMEOUT.total_seconds() + 5)
    with api_app.app_context():
        new = claim_key(pid, KEY, hash_of("x@example.com")).claim  # takes the stale row over
        assert new is not None and new.row_id == old.row_id and new.claimed_at != old.claimed_at
        assert finish_key(old, done["verification_id"]) is False
        assert release_key(old) is True  # reports no error, but deletes nothing
        assert claim_key(pid, KEY, hash_of("x@example.com")).outcome == OUTCOME_IN_PROGRESS  # still the new claim
        assert finish_key(new, done["verification_id"]) is True


def test_a_finish_that_loses_the_race_still_answers_201(api_app, google, monkeypatch):
    """The mail left; recording the key fails or finds the claim taken over. The client must still get its answer."""
    _, api_key = setup_project(api_app)
    monkeypatch.setattr("app.api.finish_key", lambda claim, vid: False)
    resp = send(api_app, api_key)
    assert resp.status_code == 201 and len(google.sent()) == 1


def test_a_database_error_while_finishing_is_logged_by_class_only(api_app, monkeypatch, caplog):
    pid, api_key = setup_project(api_app)
    seed = send(api_app, api_key, key="seed").get_json()
    with api_app.app_context():
        claim = claim_key(pid, KEY, hash_of()).claim
        real_commit = db.session.commit

        def boom():
            raise OperationalError("UPDATE secret-sql", {"p": KEY}, Exception("password=hunter2"))

        monkeypatch.setattr(db.session, "commit", boom)
        with caplog.at_level(logging.DEBUG, logger="app"):
            assert finish_key(claim, seed["verification_id"]) is False
            assert release_key(claim) is False
        monkeypatch.setattr(db.session, "commit", real_commit)
    assert "OperationalError" in caplog.text
    for leak in ("secret-sql", "hunter2", KEY):
        assert leak not in caplog.text
    assert claims(api_app)[-1].verification_id is None  # the unfinished claim is still there


def test_a_database_error_claiming_is_a_clean_500_and_sends_nothing(api_app, google, monkeypatch, caplog):
    _, api_key = setup_project(api_app)

    def boom(*a, **k):
        raise OperationalError("INSERT secret-sql", {"k": KEY}, Exception("password=hunter2"))

    with monkeypatch.context() as patch:
        patch.setattr(idempotency, "_insert_claim", boom)
        with caplog.at_level(logging.DEBUG, logger="app"):
            resp = send(api_app, api_key)
    assert resp.status_code == 500 and code_of(resp) == "internal_error"
    text = resp.get_data(as_text=True) + caplog.text
    for leak in ("secret-sql", "hunter2", KEY, "INSERT"):
        assert leak not in text
    assert "OperationalError" in caplog.text
    assert google.calls == [] and verification_count(api_app) == 0
    assert send(api_app, api_key).status_code == 201  # the session recovered


# -- Parallel requests ----------------------------------------------------------------------


def test_parallel_requests_with_one_key_send_exactly_one_email(api_app, google):
    _, api_key = setup_project(api_app)
    google.on_send = lambda: time.sleep(0.4)  # keep the first request in flight while the others arrive
    results, barrier = [], threading.Barrier(8)

    def call():
        barrier.wait()
        resp = send(api_app, api_key)
        results.append((resp.status_code, code_of(resp) if resp.status_code != 201 else None, resp.get_json()))

    threads = [threading.Thread(target=call) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert len(results) == 8
    assert len(google.sent()) == 1 and verification_count(api_app) == 1
    created = [body for status, _, body in results if status == 201]
    others = [(status, code) for status, code, _ in results if status != 201]
    assert len(created) >= 1 and all(o == (409, "idempotency_in_progress") for o in others)
    assert len({body["verification_id"] for body in created}) == 1
    final = send(api_app, api_key)
    assert final.headers["Idempotent-Replayed"] == "true" and final.get_json() in created
    assert len(claims(api_app)) == 1


def test_parallel_requests_with_one_key_and_different_bodies_send_exactly_one_email(api_app, google):
    _, api_key = setup_project(api_app)
    google.on_send = lambda: time.sleep(0.3)
    statuses, barrier = [], threading.Barrier(6)

    def call(n):
        barrier.wait()
        statuses.append(send(api_app, api_key, {"email": f"user{n}@example.com"}).status_code)

    threads = [threading.Thread(target=call, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert sorted(statuses) == [201] + [409] * 5
    assert len(google.sent()) == 1 and verification_count(api_app) == 1


def test_parallel_takeover_of_an_expired_key_sends_exactly_one_email(api_app, google):
    _, api_key = setup_project(api_app)
    send(api_app, api_key)
    age(api_app, 25 * 3600)
    google.calls.clear()
    google.on_send = lambda: time.sleep(0.3)
    statuses, barrier = [], threading.Barrier(6)

    def call():
        barrier.wait()
        statuses.append(send(api_app, api_key).status_code)

    threads = [threading.Thread(target=call) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert len(google.sent()) == 1 and statuses.count(201) >= 1 and set(statuses) <= {201, 409}


# -- Storage --------------------------------------------------------------------------------


def test_the_row_holds_hashes_and_ids_only(api_app, known_code):
    pid, api_key = setup_project(api_app)
    resp = send(api_app, api_key)
    (claim,) = claims(api_app)
    assert claim.project_id == pid and claim.key == KEY
    assert claim.request_hash == hash_of() and len(claim.request_hash) == 64
    dump = " ".join(str(v) for v in (claim.request_hash, claim.verification_id, claim.created_at))
    assert "user@example.com" not in dump and known_code not in dump
    assert resp.get_json()["verification_id"] == claim.verification_id
    assert KEY not in repr(claim)


def test_deleting_the_project_deletes_its_claims(api_app):
    pid, api_key = setup_project(api_app)
    send(api_app, api_key)
    send(api_app, api_key, key="second")
    assert len(claims(api_app)) == 2
    with api_app.app_context():
        db.session.delete(db.session.get(Project, pid))
        db.session.commit()
    assert claims(api_app) == []


def test_deleting_the_verification_deletes_its_claim_and_frees_the_key(api_app, google):
    _, api_key = setup_project(api_app)
    first = send(api_app, api_key)
    sql(api_app, "DELETE FROM verifications")
    assert claims(api_app) == []
    again = send(api_app, api_key)
    assert again.status_code == 201 and "Idempotent-Replayed" not in again.headers
    assert again.get_json()["verification_id"] != first.get_json()["verification_id"]


def test_nothing_secret_is_logged_or_printed(api_app, known_code, caplog, capsys):
    _, api_key = setup_project(api_app)
    with caplog.at_level(logging.DEBUG, logger="app"):
        for _ in range(2):
            send(api_app, api_key, key="very-private-key-123")
        send(api_app, api_key, {"email": "other@example.com"}, key="very-private-key-123")
    out = capsys.readouterr()
    text = caplog.text + out.out + out.err
    for leak in ("very-private-key-123", known_code, api_key):
        assert leak not in text


def test_a_disabled_project_cannot_use_a_key_to_get_a_replay(api_app, google):
    pid, api_key = setup_project(api_app)
    send(api_app, api_key)
    sql(api_app, "UPDATE projects SET status = 'disabled'")
    resp = send(api_app, api_key)
    assert resp.status_code == 403 and code_of(resp) == "project_disabled"
    assert len(google.sent()) == 1
