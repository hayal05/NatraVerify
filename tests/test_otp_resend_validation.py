"""Task 4.3.2: ``POST /api/v1/otp/resend``: request validation and the state rule. No database.

Body: ``{"verification_id": "ver_" + 24 of [a-z0-9]}`` and nothing else. The recipient is never
taken from the request. ``resend_problem`` is the pure decision table for "may this verification
be resent?"; the endpoint (project scope, row lock) is tested in ``test_otp_resend_scope.py``.
"""
import inspect
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from api_helpers import code_of
from app import api, verifications
from app.api_errors import ERROR_CODES
from app.api_validation import OTP_RESEND_FIELDS, parse_otp_resend_request, validate_otp_resend
from app.models import new_verification_id
from app.verifications import (
    PROBLEM_ALREADY_VERIFIED,
    PROBLEM_EXPIRED,
    PROBLEM_LOCKED,
    PROBLEM_NOT_SENT,
    RESENDABLE_STATUSES,
    resend_problem,
)

URL = "/api/v1/otp/resend"
GOOD_ID = "ver_" + "a1b2c3d4e5f6g7h8i9j0k1l2"
NOW = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
ALL_STATUSES = ["pending", "sent", "verified", "failed", "expired", "locked"]


# ---- The route ------------------------------------------------------------------------------


def test_route_exists_and_is_post_only(make_app):
    rules = [r for r in make_app().url_map.iter_rules() if r.rule == URL]
    assert len(rules) == 1 and rules[0].endpoint == "api.otp_resend"
    assert "POST" in rules[0].methods
    assert not ({"GET", "PUT", "PATCH", "DELETE"} & rules[0].methods)


def test_requires_a_key_before_anything_else(make_app):
    client = make_app().test_client()
    for resp in (client.post(URL, json={"verification_id": GOOD_ID}), client.post(URL, data="not json"),
                 client.post(URL)):
        assert resp.status_code == 401 and code_of(resp) == "missing_api_key"


def test_other_methods_are_a_json_405(make_app):
    client = make_app().test_client()
    for method in ("get", "put", "patch", "delete"):
        resp = getattr(client, method)(URL)
        assert resp.status_code == 405 and code_of(resp) == "method_not_allowed", method


def test_the_route_order_is_body_then_lookup_then_state_then_limits_then_sender_then_the_resend():
    src = inspect.getsource(api.otp_resend)
    assert (src.index("parse_otp_resend_request(") < src.index("get_project_otp_verification(")
            < src.index("resend_problem(") < src.index("resend_block(")
            < src.index("primary_sender_problem(") < src.index("begin_resend(") < src.index("deliver_otp("))
    assert "lock=True" in src                      # the row stays locked until begin_resend commits
    assert "keep_transaction=True" in src          # the sender check must not release that lock
    assert "db.session.rollback()" in src          # no transaction is left open on any exit


def test_the_route_only_ever_reads_the_verification_id_from_the_request():
    import re

    src = inspect.getsource(api.otp_resend)
    assert re.findall(r'fields\["(\w+)"\]', src) == ["verification_id"]
    assert "request" not in vars(api)  # the module does not even import Flask's ``request``


def test_the_temporary_501_is_gone():
    """Task 4.3.4 removed it: no such code, no such helper."""
    assert "not_implemented" not in ERROR_CODES
    assert not hasattr(api, "_resend_not_built_yet")


# ---- Validation: the happy path -------------------------------------------------------------


@pytest.fixture
def client(make_app):
    app = make_app()

    @app.post("/api/v1/_probe_otp_resend")
    def probe():
        from flask import jsonify
        return jsonify(parse_otp_resend_request())

    return app.test_client()


def post(client, body=None, content_type="application/json", **kw):
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    return client.post("/api/v1/_probe_otp_resend", data=body, content_type=content_type, **kw)


def err(resp):
    body = resp.get_json()
    assert set(body) == {"error"} and set(body["error"]) == {"code", "message"}
    assert body["error"]["code"] in ERROR_CODES
    return resp.status_code, body["error"]["code"], body["error"]["message"]


def test_a_valid_request_is_returned_unchanged(client):
    resp = post(client, {"verification_id": GOOD_ID})
    assert resp.status_code == 200 and resp.get_json() == {"verification_id": GOOD_ID}


def test_a_real_generated_id_is_accepted(client):
    for _ in range(50):
        vid = new_verification_id()
        assert post(client, {"verification_id": vid}).get_json() == {"verification_id": vid}


def test_the_only_field_is_the_verification_id():
    assert OTP_RESEND_FIELDS == {"verification_id": True}


@pytest.mark.parametrize("ct", ["application/json; charset=utf-8", "Application/JSON"])
def test_json_content_type_variants_are_accepted(client, ct):
    assert post(client, json.dumps({"verification_id": GOOD_ID}), content_type=ct).status_code == 200


@pytest.mark.parametrize("ct", ["text/plain", "application/x-www-form-urlencoded",
                                "multipart/form-data; boundary=x", "application/jsonx", ""])
def test_other_content_types_are_415(client, ct):
    assert err(post(client, json.dumps({"verification_id": GOOD_ID}), content_type=ct))[:2] == (
        415, "unsupported_media_type")


def test_an_oversized_body_is_413(client):
    big = json.dumps({"verification_id": GOOD_ID, "x": "a" * 5000})
    assert err(post(client, big))[:2] == (413, "payload_too_large")


@pytest.mark.parametrize("raw", ["", "{", "not json", "\xff", "{'verification_id': 'x'}", "[" * 3000])
def test_bad_json_is_a_validation_error_never_a_500(client, raw):
    resp = client.post("/api/v1/_probe_otp_resend", data=raw.encode("latin-1", "ignore"),
                       content_type="application/json")
    assert err(resp)[:2] == (400, "validation_error")


@pytest.mark.parametrize("body", [[], [GOOD_ID], "text", 7, None, True])
def test_the_body_must_be_one_object(client, body):
    assert err(post(client, json.dumps(body)))[:2] == (400, "validation_error")


# ---- Validation: the id ---------------------------------------------------------------------


@pytest.mark.parametrize("body", [{}, {"verification_id": None}])
def test_the_id_is_required(client, body):
    status, code, message = err(post(client, body))
    assert (status, code) == (400, "validation_error") and "verification_id" in message


@pytest.mark.parametrize("value", [7, 1.5, True, False, [GOOD_ID], {"id": GOOD_ID}])
def test_the_id_must_be_a_string(client, value):
    assert err(post(client, {"verification_id": value}))[:2] == (400, "validation_error")


@pytest.mark.parametrize("value", [
    "", " ", GOOD_ID.upper(), GOOD_ID + "x", GOOD_ID[:-1], " " + GOOD_ID, GOOD_ID + " ", GOOD_ID + "\n",
    "ver_" + "A" * 24, "ver-" + "a" * 24, "VER_" + "a" * 24, "ver_" + "a" * 23 + "!", "ver_" + "é" * 24,
    "ver_" + "a" * 24 + "\u200b", "ver_\u0661" + "a" * 23, "ver_" + "a" * 100, "' OR 1=1 --",
    "ver_aaaaaaaaaaaaaaaaaaaaaaaa%00", "link_" + "a" * 24, "../" + GOOD_ID,
])
def test_a_malformed_id_is_a_validation_error(client, value):
    status, code, message = err(post(client, {"verification_id": value}))
    assert (status, code) == (400, "validation_error")
    assert "verification_id" in message
    if len(value) >= 8:
        assert value not in message                                 # never echoed


def test_a_control_character_in_the_id_is_refused(client):
    status, code, message = err(post(client, {"verification_id": GOOD_ID + "\r\nBcc: x"}))
    assert (status, code) == (400, "validation_error")


# ---- Validation: nothing else is accepted ---------------------------------------------------


@pytest.mark.parametrize("extra", [
    "email", "purpose", "code", "project_id", "recipient", "status", "attempts", "expires_at",
    "resend_count", "type", "cooldown", "emial", "Verification_Id", "verification_id ", "",
])
def test_unknown_fields_are_rejected_without_naming_them(client, extra):
    status, code, message = err(post(client, {"verification_id": GOOD_ID, extra: "x"}))
    assert (status, code) == (400, "validation_error")
    assert message == "The request has fields that are not accepted."     # fixed text, no field named


def test_a_resend_cannot_name_a_new_recipient(client):
    resp = post(client, {"verification_id": GOOD_ID, "email": "attacker@example.com"})
    assert err(resp)[:2] == (400, "validation_error")


def test_the_unknown_field_check_comes_before_the_id_check(client):
    assert err(post(client, {"verification_id": "bad", "email": "a@example.com"}))[2] == (
        "The request has fields that are not accepted.")


def test_duplicate_json_keys_the_last_value_wins_and_is_validated(client):
    raw = '{"verification_id": "%s", "verification_id": "bad"}' % GOOD_ID
    assert err(post(client, raw))[:2] == (400, "validation_error")
    raw = '{"verification_id": "bad", "verification_id": "%s"}' % GOOD_ID
    assert post(client, raw).status_code == 200


def test_validate_is_pure_and_returns_a_new_dict():
    data = {"verification_id": GOOD_ID}
    out = validate_otp_resend(data)
    assert out == data and out is not data


# ---- The state rule: the decision table -----------------------------------------------------


def row(status, expires_in=timedelta(minutes=5)):
    return SimpleNamespace(status=status, expires_at=NOW + expires_in)


@pytest.mark.parametrize("status, expected", [
    ("pending", None),
    ("sent", None),
    ("verified", PROBLEM_ALREADY_VERIFIED),
    ("locked", PROBLEM_LOCKED),
    ("expired", PROBLEM_EXPIRED),
    ("failed", None),
])
def test_each_status_in_time(status, expected):
    assert resend_problem(row(status), NOW) == expected


def test_only_pending_sent_and_failed_can_be_resent():
    assert set(RESENDABLE_STATUSES) == {"pending", "sent", "failed"}
    assert {s for s in ALL_STATUSES if resend_problem(row(s), NOW) is None} == {"pending", "sent", "failed"}


def test_a_failed_row_is_too_late_at_the_instant_like_a_sent_one():
    assert resend_problem(row("failed", timedelta(seconds=1)), NOW) is None
    assert resend_problem(row("failed", timedelta(0)), NOW) == PROBLEM_EXPIRED
    assert resend_problem(row("failed", timedelta(hours=-1)), NOW) == PROBLEM_EXPIRED


def test_a_sent_row_is_too_late_at_the_instant_not_after():
    assert resend_problem(row("sent", timedelta(seconds=1)), NOW) is None
    assert resend_problem(row("sent", timedelta(0)), NOW) == PROBLEM_EXPIRED       # boundary: too late
    assert resend_problem(row("sent", timedelta(seconds=-1)), NOW) == PROBLEM_EXPIRED


@pytest.mark.parametrize("status, expected", [
    ("verified", PROBLEM_ALREADY_VERIFIED),   # verified beats expired
    ("locked", PROBLEM_LOCKED),               # locked beats expired
    ("pending", None),                        # time never turns a pending row into expired
    ("failed", PROBLEM_EXPIRED),              # but a failed row past its time is expired
    ("expired", PROBLEM_EXPIRED),
])
def test_order_when_the_time_is_also_up(status, expected):
    assert resend_problem(row(status, timedelta(hours=-1)), NOW) == expected


def test_a_stored_expired_row_and_a_timed_out_sent_row_answer_alike():
    """Whether a row can be resent must not depend on whether someone called verify first."""
    assert resend_problem(row("expired"), NOW) == resend_problem(row("sent", timedelta(seconds=-1)), NOW)


def test_an_unknown_status_is_never_resent():
    assert resend_problem(row("something-new"), NOW) == PROBLEM_NOT_SENT


def test_resend_problem_changes_nothing():
    r = row("sent", timedelta(hours=-1))
    resend_problem(r, NOW)
    assert r.status == "sent"


def test_the_problem_names_are_api_error_codes():
    for name in (PROBLEM_ALREADY_VERIFIED, PROBLEM_LOCKED, PROBLEM_EXPIRED, PROBLEM_NOT_SENT):
        assert name in ERROR_CODES


def test_resend_problem_makes_no_query():
    src = inspect.getsource(verifications.resend_problem)
    assert "db." not in src and "select(" not in src and "commit" not in src
