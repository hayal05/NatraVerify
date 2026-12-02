"""Request validation for ``/otp/verify`` (Task 4.2.1). No database: a probe route is added to the app.

Body: ``{"verification_id": "ver_" + 24 of [a-z0-9], "code": "<exactly six ASCII digits, as a string>"}``.
The endpoint itself (project scope, row lock, state checks) is 4.2.2 onwards.
"""
import json

import pytest

from app.api_errors import ERROR_CODES, ApiError
from app.api_validation import (
    OTP_VERIFY_FIELDS, parse_otp_verify_request, validate_otp_verify,
)
from app.models import new_verification_id
from app.otp import is_valid_verification_id

GOOD_ID = "ver_" + "a1b2c3d4e5f6g7h8i9j0k1l2"
assert len(GOOD_ID) == 28


@pytest.fixture
def client(make_app):
    app = make_app()

    @app.post("/api/v1/_probe_otp_verify")
    def probe():
        from flask import jsonify
        return jsonify(parse_otp_verify_request())

    return app.test_client()


def post(client, body=None, content_type="application/json", **kw):
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    return client.post("/api/v1/_probe_otp_verify", data=body, content_type=content_type, **kw)


def err(resp):
    body = resp.get_json()
    assert set(body) == {"error"} and set(body["error"]) == {"code", "message"}
    assert body["error"]["code"] in ERROR_CODES
    return resp.status_code, body["error"]["code"], body["error"]["message"]


def good(**over):
    return {"verification_id": GOOD_ID, "code": "123456", **over}


# ---- the happy path ------------------------------------------------------------------------

def test_valid_request_is_returned_unchanged(client):
    resp = post(client, good())
    assert resp.status_code == 200
    assert resp.get_json() == {"verification_id": GOOD_ID, "code": "123456"}


@pytest.mark.parametrize("code", ["000000", "000042", "007531", "999999", "100000"])
def test_leading_zeros_are_kept(client, code):
    assert post(client, good(code=code)).get_json()["code"] == code


def test_a_real_generated_id_is_accepted(client):
    for _ in range(50):
        vid = new_verification_id()
        assert post(client, good(verification_id=vid)).get_json()["verification_id"] == vid


# ---- transport rules are the shared ones (same loader as /otp/send) -------------------------

@pytest.mark.parametrize("ct", ["application/json; charset=utf-8", "Application/JSON"])
def test_json_content_type_variants_are_accepted(client, ct):
    assert post(client, json.dumps(good()), content_type=ct).status_code == 200


@pytest.mark.parametrize("ct", ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x",
                                "application/jsonx", ""])
def test_other_content_types_are_415(client, ct):
    assert err(post(client, json.dumps(good()), content_type=ct))[:2] == (415, "unsupported_media_type")


def test_form_data_is_not_accepted(client):
    resp = client.post("/api/v1/_probe_otp_verify", data=good())
    assert resp.status_code == 415


@pytest.mark.parametrize("body", ["", "{", "not json", "[1,2]", "[]", "null", "true", "5", '"text"',
                                  '{"code": "123456",}', "NaN"])
def test_bad_json_or_non_object_is_a_validation_error(client, body):
    assert err(post(client, body))[:2] == (400, "validation_error")


def test_oversized_body_is_413(client):
    big = json.dumps(good(code="1" * 5000))
    assert err(post(client, big))[:2] == (413, "payload_too_large")


def test_deeply_nested_json_is_a_validation_error_not_a_500(client):
    assert post(client, '{"code": ' + "[" * 1000 + "]" * 1000 + "}").status_code == 400


# ---- verification_id -----------------------------------------------------------------------

@pytest.mark.parametrize("body", [{"code": "123456"}, {"verification_id": None, "code": "123456"}])
def test_verification_id_is_required(client, body):
    status, code, message = err(post(client, body))
    assert (status, code) == (400, "validation_error") and "'verification_id'" in message


@pytest.mark.parametrize("value", [123, True, False, 1.5, [], [GOOD_ID], {}, {"id": GOOD_ID}])
def test_verification_id_must_be_a_string(client, value):
    status, code, message = err(post(client, good(verification_id=value)))
    assert (status, code) == (400, "validation_error") and "'verification_id'" in message


@pytest.mark.parametrize("value", [
    "", " ", GOOD_ID.upper(), GOOD_ID[:-1], GOOD_ID + "a", GOOD_ID[4:], "ver_", "ver_" + "a" * 23, "ver_" + "a" * 25,
    "ver_" + "A" * 24, "ver_" + "a" * 23 + "-", "ver_" + "a" * 23 + "_", "ver_" + "a" * 23 + " ", " " + GOOD_ID,
    GOOD_ID + "\n", GOOD_ID + "\r\n", "\n" + GOOD_ID, GOOD_ID + "\x00", "ver_" + "a" * 23 + "é", "ver_" + "a" * 23 + "٣",
    "ver_" + "а" * 24,  # Cyrillic a
    "VER_" + "a" * 24, "ver-" + "a" * 24, "ver_" + "a" * 12 + "/" + "a" * 11, "../" + GOOD_ID,
    "ver_" + "a" * 24 + "' OR 1=1 --", "ver_%" + "a" * 23, "ver_" + "a" * 3000,
    "idem_" + "a" * 24, "1" * 28,
])
def test_malformed_verification_ids_are_rejected_and_not_echoed(client, value):
    status, code, message = err(post(client, good(verification_id=value)))
    assert (status, code) == (400, "validation_error") and "'verification_id'" in message
    assert value.strip() == "" or value not in message


def test_verification_id_is_not_trimmed_or_lowercased(client):
    assert post(client, good(verification_id=" " + GOOD_ID)).status_code == 400
    assert post(client, good(verification_id=GOOD_ID.upper())).status_code == 400


# ---- code ----------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [{"verification_id": GOOD_ID}, {"verification_id": GOOD_ID, "code": None}])
def test_code_is_required(client, body):
    status, code, message = err(post(client, body))
    assert (status, code) == (400, "validation_error") and "'code'" in message


@pytest.mark.parametrize("value", [123456, 7531, 0, 1.5, 123456.0, True, False, [], ["123456"], {}, {"code": "123456"}])
def test_code_must_be_a_string_not_a_number(client, value):
    status, code, message = err(post(client, good(code=value)))
    assert (status, code) == (400, "validation_error") and "'code'" in message


@pytest.mark.parametrize("value", [
    "", " ", "12345", "1234567", "12345a", "abcdef", "12 456", "123 456", " 123456", "123456 ", "123456\n", "\n123456",
    "123456\r\n", "123456\t", "12\x003456", "+12345", "-12345", "1.2345", "1e5000", "0x1234", "12_456", "123,45",
    "١٢٣٤٥٦",          # Arabic-Indic digits
    "１２３４５６",      # full-width digits
    "²²²²²²", "123456\u200b", "123456\x85", "123456\u2028", "1" * 3000, "000000" + "0",
])
def test_malformed_codes_are_rejected_and_not_echoed(client, value):
    status, code, message = err(post(client, good(code=value)))
    assert (status, code) == (400, "validation_error") and "'code'" in message
    assert value.strip() == "" or value not in message


def test_the_code_is_never_repeated_in_any_error_body(client):
    for bad in ("12345", "abcdef", "1234567"):
        resp = post(client, good(code=bad))
        assert bad not in resp.get_data(as_text=True)
    resp = post(client, {"verification_id": GOOD_ID, "code": "654321", "extra": 1})
    assert "654321" not in resp.get_data(as_text=True)


def test_a_wrong_id_is_reported_before_a_wrong_code(client):
    status, code, message = err(post(client, {"verification_id": "x", "code": "y"}))
    assert "'verification_id'" in message and "'code'" not in message


# ---- unknown fields ------------------------------------------------------------------------

@pytest.mark.parametrize("extra", [{"email": "a@example.com"}, {"project_id": 2}, {"status": "verified"},
                                   {"attempts": 0}, {"max_attempts": 99}, {"purpose": "signup"}, {"Code": "123456"},
                                   {"verification": GOOD_ID}, {"otp": "123456"}])
def test_unknown_fields_are_rejected_and_not_echoed(client, extra):
    status, code, message = err(post(client, good(**extra)))
    assert (status, code) == (400, "validation_error")
    assert not any(name in message for name in extra)


def test_a_misspelt_required_field_is_not_silently_accepted(client):
    assert post(client, {"verification_id": GOOD_ID, "cod": "123456"}).status_code == 400
    assert post(client, {"verificationId": GOOD_ID, "code": "123456"}).status_code == 400


def test_duplicate_keys_use_the_last_value_and_are_still_validated(client):
    resp = post(client, '{"verification_id": "%s", "code": "123456", "code": "12"}' % GOOD_ID)
    assert resp.status_code == 400
    resp = post(client, '{"verification_id": "%s", "code": "12", "code": "123456"}' % GOOD_ID)
    assert resp.status_code == 200


# ---- the function alone, and housekeeping --------------------------------------------------

def test_validate_function_alone():
    assert validate_otp_verify(good()) == good()
    for bad in (None, [], "x", 5):
        with pytest.raises(ApiError):
            validate_otp_verify(bad)
    assert set(OTP_VERIFY_FIELDS) == {"verification_id", "code"} and all(OTP_VERIFY_FIELDS.values())


def test_the_result_has_only_the_two_fields():
    assert set(validate_otp_verify(good())) == {"verification_id", "code"}


@pytest.mark.parametrize("value", [GOOD_ID, new_verification_id()])
def test_is_valid_verification_id_accepts_the_generated_shape(value):
    assert is_valid_verification_id(value) is True


@pytest.mark.parametrize("value", [None, 5, b"ver_" + b"a" * 24, [], "", GOOD_ID + "\n", GOOD_ID.upper(), "ver_" + "é" * 24])
def test_is_valid_verification_id_never_raises(value):
    assert is_valid_verification_id(value) is False


def test_messages_are_fixed_text_for_every_failure(client):
    seen = set()
    for body in ("{", "[]", {"code": "123456"}, {"verification_id": 1, "code": "123456"},
                 {"verification_id": "x", "code": "123456"}, {"verification_id": GOOD_ID},
                 {"verification_id": GOOD_ID, "code": 123456}, {"verification_id": GOOD_ID, "code": "12"},
                 good(z=1)):
        seen.add(err(post(client, body))[2])
    assert len(seen) == 9
    assert all(len(m) < 200 for m in seen)


def test_error_responses_set_no_cookie(client):
    resp = post(client, "{")
    assert "Set-Cookie" not in resp.headers
    assert "Cookie" not in resp.headers.get("Vary", "")
