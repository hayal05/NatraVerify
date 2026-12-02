"""Task 4.1.9: the answer of ``POST /api/v1/otp/send`` and what is (not) logged.

The contract, in one place:

* success is ``201`` with exactly ``verification_id``, ``status`` and ``expires_at``;
* ``status`` is what the row says (``sent``: the mail was accepted by Gmail);
* ``expires_at`` is UTC ``YYYY-MM-DDTHH:MM:SSZ`` and never later than the stored expiry;
* the code is never in a body, a header, a log line, stdout or stderr, whatever the outcome;
* a failed request answers with the standard error shape and no ``verification_id``.

Part 1 needs no database: it reads the source and fails if a logging call could ever be handed
the code. Part 2 runs on PostgreSQL with Google mocked (same fixtures as ``test_otp_send.py``).
"""
import ast
import logging
import pathlib
import re
from datetime import datetime, timedelta, timezone

import pytest

APP_DIR = pathlib.Path(__file__).resolve().parent.parent / "app"
URL = "/api/v1/otp/send"
KNOWN_CODE = "424242"

LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
# Words that, in a logging call's arguments, would mean the code (or the request that holds it)
# is about to be written to a log.
FORBIDDEN_IN_LOG_ARGS = {"otp", "created", "plaintext", "fields", "body", "payload", "request", "raw"}


# ---- Part 1: no database -----------------------------------------------------------------


def _modules():
    return sorted(p for p in APP_DIR.glob("*.py"))


def _log_calls(tree):
    """Every ``something.<log method>(...)`` call whose receiver looks like a logger."""
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
            continue
        if node.func.attr not in LOG_METHODS:
            continue
        receiver = node.func.value
        name = receiver.id if isinstance(receiver, ast.Name) else getattr(receiver, "attr", "")
        if name in {"_log", "log", "logger", "_logger", "logging", "current_app"} or name.endswith("logger"):
            yield node
        elif isinstance(receiver, ast.Attribute) and receiver.attr == "logger":  # current_app.logger.x()
            yield node


def _names_in(node):
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            yield sub.id
        elif isinstance(sub, ast.Attribute):
            yield sub.attr


@pytest.mark.parametrize("path", _modules(), ids=lambda p: p.name)
def test_no_logging_call_can_receive_the_code_or_the_request(path):
    tree = ast.parse(path.read_text())
    for call in _log_calls(tree):
        args = list(call.args) + [kw.value for kw in call.keywords]
        for name in {n for arg in args for n in _names_in(arg)}:
            lowered = name.lower()
            assert "code" not in lowered or lowered in {"status_code"}, (path.name, call.lineno, name)
            assert lowered not in FORBIDDEN_IN_LOG_ARGS, (path.name, call.lineno, name)


def test_the_code_attribute_is_read_in_one_place_only():
    """``NewOtp.code`` is the plaintext. It is read once, to put it in the mail, and nowhere
    else: not by the view (so it cannot reach a response) and not by any logging."""
    readers = []
    for path in _modules():
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Attribute) and node.attr == "code" and isinstance(node.value, ast.Name) \
                    and node.value.id in {"otp", "created", "new", "new_otp"}:
                readers.append((path.name, node.value.id))
    assert readers == [("otp_delivery.py", "otp")], readers


def test_the_view_builds_its_success_answer_from_two_values_only():
    """``_otp_sent_response(verification_id, expires_at)``: the helper cannot be given a code."""
    tree = ast.parse((APP_DIR / "api.py").read_text())
    (func,) = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_otp_sent_response"]
    assert [a.arg for a in func.args.args] == ["verification_id", "expires_at"]
    assert [a.arg for a in func.args.kwonlyargs] == ["replayed"]


# ---- Part 2: real database ---------------------------------------------------------------

sa = pytest.importorskip("sqlalchemy")
requests = pytest.importorskip("requests")

from api_helpers import bearer  # noqa: E402
from oauth_helpers import FakeResponse  # noqa: E402
from otp_helpers import Google, make_otp_app, setup_project  # noqa: E402

from app import verifications  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import Verification  # noqa: E402

SUCCESS_KEYS = {"verification_id", "status", "expires_at"}
ISO = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")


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


def post(app, key, body=None, headers=None):
    return app.test_client().post(URL, json={"email": "user@example.com"} if body is None else body,
                                  headers={**bearer(key), **(headers or {})})


def rows(app):
    with app.app_context():
        return db.session.execute(sa.select(Verification)).scalars().all()


def test_success_answer_is_exactly_the_three_documented_fields(api_app):
    _, key = setup_project(api_app)
    resp = post(api_app, key, {"email": "user@example.com", "purpose": "signup"})
    assert resp.status_code == 201 and resp.mimetype == "application/json"
    body = resp.get_json()
    assert set(body) == SUCCESS_KEYS
    assert all(isinstance(v, str) for v in body.values())
    assert re.fullmatch(r"ver_[a-z0-9]{24}", body["verification_id"])
    assert body["status"] == "sent" and ISO.fullmatch(body["expires_at"])
    assert resp.headers["Cache-Control"] == "no-store"
    assert "Idempotent-Replayed" not in resp.headers  # only a replay carries it
    (row,) = rows(api_app)
    assert (body["verification_id"], body["status"]) == (row.id, row.status)


@pytest.mark.parametrize("minutes", [1, 3, 60])
def test_expires_at_follows_the_project_setting_and_never_overpromises(api_app, minutes):
    _, key = setup_project(api_app, otp_expiry_minutes=minutes)
    before = datetime.now(timezone.utc)
    body = post(api_app, key).get_json()
    after = datetime.now(timezone.utc)
    stated = datetime.strptime(body["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    (row,) = rows(api_app)
    assert stated <= row.expires_at < stated + timedelta(seconds=1)  # rounded down, never later
    assert before + timedelta(minutes=minutes) - timedelta(seconds=1) <= stated
    assert stated <= after + timedelta(minutes=minutes)


def test_the_answer_does_not_depend_on_the_purpose_or_the_address(api_app):
    """Nothing the caller sent is echoed back (no address, no purpose): the id is the handle."""
    _, key = setup_project(api_app)
    body = post(api_app, key, {"email": "Someone.Else@Example.com", "purpose": "password-reset"}).get_json()
    text = str(body).lower()
    assert "someone" not in text and "password-reset" not in text and "example.com" not in text


def test_a_replay_is_the_same_answer_with_one_extra_header(api_app, known_code):
    _, key = setup_project(api_app)
    first = post(api_app, key, headers={"Idempotency-Key": "order-1001"})
    again = post(api_app, key, headers={"Idempotency-Key": "order-1001"})
    assert (first.status_code, again.status_code) == (201, 201)
    assert again.get_json() == first.get_json() and set(again.get_json()) == SUCCESS_KEYS
    assert "Idempotent-Replayed" not in first.headers and again.headers["Idempotent-Replayed"] == "true"
    assert again.headers["Cache-Control"] == "no-store"
    assert len(rows(api_app)) == 1


def _outcome(name, app, google):
    """Run one scenario and return (response, expected status)."""
    if name == "success":
        _, key = setup_project(app)
        return post(app, key), 201
    if name == "replay":
        _, key = setup_project(app)
        post(app, key, headers={"Idempotency-Key": "k-1"})
        return post(app, key, headers={"Idempotency-Key": "k-1"}), 201
    if name == "conflict":
        _, key = setup_project(app)
        post(app, key, headers={"Idempotency-Key": "k-2"})
        return post(app, key, {"email": "other@example.com"}, headers={"Idempotency-Key": "k-2"}), 409
    if name == "no_sender":
        _, key = setup_project(app, sender=False)
        return post(app, key), 409
    if name == "refused":
        _, key = setup_project(app)
        google.send = FakeResponse(403, {"error": {"errors": [{"reason": "forbidden"}], "message": "leaked"}})
        return post(app, key), 502
    if name == "bad_body":
        _, key = setup_project(app)
        return post(app, key, {"email": "not-an-address", "code": KNOWN_CODE}), 400
    if name == "bad_key":
        return app.test_client().post(URL, json={"email": "user@example.com"},
                                      headers=bearer("evaas_live_abcdefgh_" + "x" * 40)), 401
    raise AssertionError(name)


OUTCOMES = ["success", "replay", "conflict", "no_sender", "refused", "bad_body", "bad_key"]


@pytest.mark.parametrize("name", OUTCOMES)
def test_the_code_is_never_in_any_answer_or_log_whatever_the_outcome(api_app, google, known_code, caplog, capsys, name):
    caplog.set_level(logging.DEBUG)
    resp, expected = _outcome(name, api_app, google)
    assert resp.status_code == expected, resp.get_data(as_text=True)
    out = capsys.readouterr()
    visible = resp.get_data(as_text=True) + str(dict(resp.headers)) + caplog.text + out.out + out.err
    assert KNOWN_CODE not in visible
    for row in rows(api_app):  # also not in any column but the (hex) hash
        for column in Verification.__table__.columns:
            if column.name != "code_hash":
                assert KNOWN_CODE not in str(getattr(row, column.name))
    body = resp.get_json()
    if expected == 201:
        assert set(body) == SUCCESS_KEYS
    else:  # one error shape, and nothing that looks like a successful request
        assert set(body) == {"error"} and set(body["error"]) == {"code", "message"}
        assert "verification_id" not in resp.get_data(as_text=True)


def test_a_rejected_body_that_carries_a_code_is_not_echoed_or_logged(api_app, known_code, caplog):
    """A caller who sends ``code`` is told the field is unknown, without the value coming back."""
    caplog.set_level(logging.DEBUG)
    _, key = setup_project(api_app)
    resp = post(api_app, key, {"email": "user@example.com", "code": "135790"})
    assert resp.status_code == 400
    assert "135790" not in resp.get_data(as_text=True) + caplog.text
    assert rows(api_app) == []
