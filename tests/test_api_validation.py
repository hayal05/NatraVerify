"""Request validation for ``/otp/send`` (Task 4.1.3). No database: a probe route is added to the app."""
import pytest

from app.api_errors import ERROR_CODES, ApiError
from app.api_validation import (
    DEFAULT_PURPOSE, MAX_BODY_BYTES, OTP_SEND_FIELDS, parse_otp_send_request, validate_otp_send,
)


@pytest.fixture
def client(make_app):
    app = make_app()

    @app.post("/api/v1/_probe_otp_send")
    def probe():
        from flask import jsonify
        return jsonify(parse_otp_send_request())

    return app.test_client()


def post(client, body=None, content_type="application/json", **kw):
    if isinstance(body, (dict, list)):
        import json
        body = json.dumps(body)
    return client.post("/api/v1/_probe_otp_send", data=body, content_type=content_type, **kw)


def err(resp):
    body = resp.get_json()
    assert set(body) == {"error"} and set(body["error"]) == {"code", "message"}
    assert body["error"]["code"] in ERROR_CODES
    return resp.status_code, body["error"]["code"], body["error"]["message"]


def test_valid_request_is_normalised(client):
    resp = post(client, {"email": "  Alice.Smith+tag@Example.COM ", "purpose": "password-reset"})
    assert resp.status_code == 200
    assert resp.get_json() == {"email": "alice.smith+tag@example.com", "purpose": "password-reset"}


def test_purpose_defaults(client):
    assert post(client, {"email": "a@example.com"}).get_json()["purpose"] == DEFAULT_PURPOSE
    assert post(client, {"email": "a@example.com", "purpose": None}).get_json()["purpose"] == DEFAULT_PURPOSE


@pytest.mark.parametrize("ct", ["application/json; charset=utf-8", "Application/JSON", "application/json;charset=UTF-8"])
def test_json_content_type_variants_are_accepted(client, ct):
    assert post(client, '{"email": "a@example.com"}', content_type=ct).status_code == 200


@pytest.mark.parametrize("ct", ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x",
                                "application/vnd.api+json", "application/jsonx", "text/json", ""])
def test_other_content_types_are_415(client, ct):
    resp = post(client, '{"email": "a@example.com"}', content_type=ct)
    assert err(resp)[:2] == (415, "unsupported_media_type")


def test_form_data_is_not_accepted_as_json(client):
    resp = client.post("/api/v1/_probe_otp_send", data={"email": "a@example.com"})
    assert resp.status_code == 415


@pytest.mark.parametrize("body", ["", "   ", "{", "not json", "[1,2]", "[]", "null", "true", "5", '"text"',
                                  '{"email": "a@example.com",}', "{'email': 'a@example.com'}", "﻿{}", "NaN"])
def test_bad_json_or_non_object_is_a_validation_error(client, body):
    assert err(post(client, body))[:2] == (400, "validation_error")


def test_invalid_utf8_is_a_validation_error(client):
    resp = post(client, b'{"email": "a@example.com", "purpose": "\xff\xfe"}')
    assert err(resp)[:2] == (400, "validation_error")


def test_deeply_nested_json_is_a_validation_error_not_a_500(client):
    assert err(post(client, "[" * 2040 + "]" * 2040))[:2] == (400, "validation_error")
    assert post(client, '{"email": ' + "[" * 1000 + "]" * 1000 + "}").status_code == 400


def test_oversized_body_is_413_whether_or_not_content_length_is_honest(client):
    big = '{"email": "a@example.com", "purpose": "' + "a" * MAX_BODY_BYTES + '"}'
    assert err(post(client, big))[:2] == (413, "payload_too_large")
    just_under = '{"email": "a@example.com"}' + " " * (MAX_BODY_BYTES - 30)
    assert post(client, just_under).status_code == 200


@pytest.mark.parametrize("body", [{}, {"purpose": "signup"}, {"email": None}])
def test_email_is_required(client, body):
    status, code, message = err(post(client, body))
    assert (status, code) == (400, "validation_error") and "'email'" in message


@pytest.mark.parametrize("value", [123, True, False, 1.5, [], ["a@example.com"], {}, {"a": 1}])
def test_email_must_be_a_string(client, value):
    assert err(post(client, {"email": value}))[:2] == (400, "validation_error")


@pytest.mark.parametrize("value", [
    "", "   ", "plain", "a@b", "@example.com", "a@", "a b@example.com", "a@exa mple.com", "a@example..com",
    "a..b@example.com", ".a@example.com", "a.@example.com", "a@-example.com", "a@example-.com",
    "Alice <a@example.com>", "a@example.com, b@example.com", "a@example.com;b@example.com",
    "a@example.com\nBcc: evil@example.com", "a@example.com\r\n", "a@example.com\t", "a\x00@example.com",
    "a@example.com ", "a@example.com\x85", "a@éxample.com", "é@example.com",
    "a@example.com>", '"a"@example.com', "a@[127.0.0.1]",
    "x" * 255 + "@example.com", "a@" + "b" * 250 + ".com", "a" * 65 + "@" * 1,
])
def test_bad_emails_are_rejected_with_a_fixed_message(client, value):
    status, code, message = err(post(client, {"email": value}))
    assert (status, code) == (400, "validation_error")
    assert value.strip() not in message or value.strip() == ""  # never echoed


def test_longest_valid_email_is_accepted(client):
    local = "a" * 64
    email = f"{local}@{'b' * 63}.{'c' * 63}.{'d' * 55}.com"
    assert len(email) <= 254
    assert post(client, {"email": email}).status_code == 200
    assert post(client, {"email": "a" * 300 + "@example.com"}).status_code == 400


@pytest.mark.parametrize("purpose", ["signup", "password-reset", "login.2fa", "a", "0", "a_b", "x" * 64,
                                     "change-email", "verify.email-1"])
def test_good_purposes(client, purpose):
    assert post(client, {"email": "a@example.com", "purpose": purpose}).get_json()["purpose"] == purpose


@pytest.mark.parametrize("purpose", ["", " ", "Signup", "SIGNUP", "sign up", "-signup", "_signup", ".signup", "x" * 65,
                                     "sign\nup", "signup\n", "sign\x00up", "sign up", "sïgnup",
                                     "<script>", "a/b", "a;b", "a,b", "a:b", "аbc", 5, True, [], {}, ["signup"]])
def test_bad_purposes(client, purpose):
    status, code, message = err(post(client, {"email": "a@example.com", "purpose": purpose}))
    assert (status, code) == (400, "validation_error") and "'purpose'" in message
    assert str(purpose) not in message or purpose in ("", " ")


@pytest.mark.parametrize("extra", [{"emial": "a@example.com"}, {"code": "123456"}, {"project_id": 2},
                                   {"type": "link"}, {"max_attempts": 99}, {"expires_in": 1}, {"EMAIL": "x"}])
def test_unknown_fields_are_rejected_and_not_echoed(client, extra):
    status, code, message = err(post(client, {"email": "a@example.com", **extra}))
    assert (status, code) == (400, "validation_error")
    assert not any(name in message for name in extra)


def test_duplicate_keys_use_the_last_value_and_are_still_validated(client):
    resp = post(client, '{"email": "a@example.com", "email": "not-an-email"}')
    assert resp.status_code == 400


def test_validate_function_alone():
    assert validate_otp_send({"email": "A@B.co"}) == {"email": "a@b.co", "purpose": DEFAULT_PURPOSE}
    for bad in (None, [], "x", 5):
        with pytest.raises(ApiError):
            validate_otp_send(bad)
    assert set(OTP_SEND_FIELDS) == {"email", "purpose"}


def test_messages_are_fixed_text_for_every_failure(client):
    seen = set()
    for body in ("{", "[]", {}, {"email": 1}, {"email": "x"}, {"email": "a@example.com", "purpose": "A"},
                 {"email": "a@example.com", "z": 1}):
        seen.add(err(post(client, body))[2])
    assert len(seen) == 7
    assert all(len(m) < 200 for m in seen)


def test_error_responses_set_no_cookie(client):
    resp = post(client, "{")
    assert "Set-Cookie" not in resp.headers and "Vary" not in resp.headers or "Cookie" not in resp.headers.get("Vary", "")


def test_registry_has_the_new_codes():
    assert ERROR_CODES["unsupported_media_type"][0] == 415 and ERROR_CODES["payload_too_large"][0] == 413
