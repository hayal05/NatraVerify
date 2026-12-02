"""Task 4.1.10: the consolidated test for ``POST /api/v1/otp/send`` (Gmail mocked).

The task asks for five things. Most were already tested while the pieces were built, so this
file does two jobs instead of repeating them:

1. ``REQUIRED`` maps each requirement to the tests that prove it, and a test (no database)
   fails if any of those tests is renamed or deleted.
2. The one gap found while mapping: the row must be committed as ``pending`` before Gmail is
   called *whatever the outcome*, and its final status must match the answer. That was only
   checked on the success path; here it is checked for success and for every refusal.
"""
import ast
import pathlib

import pytest

TESTS = pathlib.Path(__file__).resolve().parent

REQUIRED = {
    "record saved before send": [
        ("test_otp_delivery.py", "test_the_row_is_committed_as_pending_before_gmail_is_called"),
        ("test_otp_send.py", "test_the_final_state_is_committed_before_the_response_is_built"),
        ("test_otp_send_matrix.py", "test_pending_is_committed_before_gmail_is_called_for_every_outcome"),
    ],
    "status transitions on success and failure": [
        ("test_otp_delivery.py", "test_one_plain_email_leaves_from_the_primary_sender_and_the_row_becomes_sent"),
        ("test_otp_delivery.py", "test_a_refused_send_marks_the_row_failed_and_answers_502"),
        ("test_otp_delivery.py", "test_a_failed_request_can_be_repeated_and_each_try_is_its_own_row"),
        ("test_otp_send_matrix.py", "test_pending_is_committed_before_gmail_is_called_for_every_outcome"),
    ],
    "idempotent retry sends one email": [
        ("test_otp_idempotency.py", "test_the_same_key_and_request_sends_one_email_and_repeats_the_answer"),
        ("test_otp_idempotency.py", "test_parallel_requests_with_one_key_send_exactly_one_email"),
        ("test_otp_idempotency.py", "test_a_failed_send_releases_the_key_so_the_same_key_tries_again"),
    ],
    "invalid input rejected": [
        ("test_otp_send.py", "test_invalid_bodies_create_nothing"),
        ("test_otp_send.py", "test_wrong_content_type_and_oversize_create_nothing"),
        ("test_otp_delivery.py", "test_invalid_requests_never_reach_google"),
        ("test_otp_idempotency.py", "test_a_bad_header_is_a_400_and_nothing_is_stored_or_sent"),
        ("test_api_validation.py", None),  # the whole file: 119 no-database cases
    ],
    "code never in response or database": [
        ("test_otp_send.py", "test_the_code_is_nowhere_but_in_memory"),
        ("test_otp_delivery.py", "test_the_code_and_tokens_are_only_in_the_mail_itself"),
        ("test_otp_idempotency.py", "test_the_replay_never_carries_the_code"),
        ("test_otp_idempotency.py", "test_the_row_holds_hashes_and_ids_only"),
        ("test_otp_response.py", "test_the_code_is_never_in_any_answer_or_log_whatever_the_outcome"),
        ("test_otp_response.py", "test_no_logging_call_can_receive_the_code_or_the_request"),
    ],
}


def _test_names(filename):
    tree = ast.parse((TESTS / filename).read_text())
    return {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")}


@pytest.mark.parametrize("requirement", sorted(REQUIRED))
def test_every_requirement_still_has_its_tests(requirement):
    for filename, name in REQUIRED[requirement]:
        assert (TESTS / filename).exists(), filename
        names = _test_names(filename)
        if name is None:
            assert names, filename
        else:
            assert name in names, f"{requirement}: {filename}::{name} is gone"


def test_the_matrix_covers_all_five_requirements_of_the_task():
    assert set(REQUIRED) == {
        "record saved before send", "status transitions on success and failure",
        "idempotent retry sends one email", "invalid input rejected", "code never in response or database",
    }


# ---- Real database ------------------------------------------------------------------------

sa = pytest.importorskip("sqlalchemy")
requests = pytest.importorskip("requests")

from oauth_helpers import FakeResponse  # noqa: E402
from otp_helpers import TOKEN_OK, Google, make_otp_app, setup_project  # noqa: E402

from api_helpers import bearer  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import Verification  # noqa: E402

URL = "/api/v1/otp/send"

# (where Gmail's side is changed, what it answers or raises, expected HTTP status, final row status)
OUTCOMES = {
    "accepted": (None, None, 201, "sent"),
    "send_5xx": ("send", FakeResponse(500, {}), 502, "failed"),
    "send_refused": ("send", FakeResponse(403, {"error": {"errors": [{"reason": "forbidden"}]}}), 502, "failed"),
    "send_quota": ("send", FakeResponse(429, {"error": {"errors": [{"reason": "rateLimitExceeded"}]}}), 502, "failed"),
    "send_timeout": ("send", requests.exceptions.ReadTimeout("slow"), 502, "failed"),
    "token_revoked": ("token", FakeResponse(400, {"error": "invalid_grant"}), 502, "failed"),
    "token_timeout": ("token", requests.exceptions.ConnectTimeout("slow"), 502, "failed"),
    "token_without_send_scope": ("token", FakeResponse(200, {**TOKEN_OK, "scope": "openid email"}), 502, "failed"),
}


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


def committed_status(app):
    """The row's status as a separate connection sees it: what is really committed."""
    other = sa.create_engine(app.config["DATABASE_URL"])
    try:
        with other.connect() as conn:
            return conn.execute(sa.text("select status from verifications")).scalar_one()
    finally:
        other.dispose()


@pytest.mark.parametrize("name", sorted(OUTCOMES))
def test_pending_is_committed_before_gmail_is_called_for_every_outcome(api_app, google, name):
    where, result, http_status, final = OUTCOMES[name]
    _, key = setup_project(api_app)
    if where:
        setattr(google, where, result)
    seen = []
    google.on_token = lambda: seen.append(("token", committed_status(api_app)))
    google.on_send = lambda: seen.append(("send", committed_status(api_app)))

    resp = api_app.test_client().post(URL, json={"email": "user@example.com"}, headers=bearer(key))

    assert resp.status_code == http_status
    # Every call to Google that happened saw a committed `pending` row, never `sent` or `failed`.
    assert seen and all(status == "pending" for _, status in seen), seen
    assert [kind for kind, _ in seen] == (["token", "send"] if where != "token" else ["token"])
    # The final state is committed, is the one the answer implies, and there is still one row.
    assert committed_status(api_app) == final
    with api_app.app_context():
        (row,) = db.session.execute(sa.select(Verification)).scalars().all()
    assert row.status == final
    if final == "sent":
        assert resp.get_json()["status"] == "sent" and row.sender_slot_used == "primary" and row.last_sent_at
    else:
        assert "verification_id" not in resp.get_data(as_text=True)  # a failed row is never handed out
        assert row.sender_slot_used is None and row.last_sent_at is None


def test_a_failed_row_is_never_the_one_a_retry_gets_back(api_app, google):
    """A refused send gives the key back, so a retry with the same key makes a new row and a new mail."""
    _, key = setup_project(api_app)
    headers = {**bearer(key), "Idempotency-Key": "retry-after-failure"}
    google.send = FakeResponse(500, {})
    first = api_app.test_client().post(URL, json={"email": "user@example.com"}, headers=headers)
    google.send = FakeResponse(200, {"id": "m2"})
    second = api_app.test_client().post(URL, json={"email": "user@example.com"}, headers=headers)
    assert (first.status_code, second.status_code) == (502, 201)
    assert "Idempotent-Replayed" not in second.headers
    with api_app.app_context():
        statuses = sorted(r.status for r in db.session.execute(sa.select(Verification)).scalars())
    assert statuses == ["failed", "sent"] and len(google.sent()) == 2
