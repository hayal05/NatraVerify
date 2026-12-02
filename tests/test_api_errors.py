"""Standard JSON error helper (Task 2.3.2). No database needed."""
import pytest
from flask import jsonify

from app.api_errors import ERROR_CODES, ApiError, error_body, error_response

DOCUMENTED = {
    "missing_api_key": 401,
    "invalid_api_key": 401,
    "key_revoked": 401,
    "project_disabled": 403,
    "validation_error": 400,
    "rate_limited": 429,
    "not_found": 404,
    "internal_error": 500,
    "delivery_failed": 502,
    "no_sender_connected": 409,
    "idempotency_conflict": 409,
    "idempotency_in_progress": 409,
}


def with_error_probes(app):
    def raise_default():
        raise ApiError("invalid_api_key")

    def raise_custom():
        raise ApiError("validation_error", "email must be a valid address")

    def raise_limited():
        raise ApiError("rate_limited", headers={"Retry-After": "30"})

    def returned():
        return error_response("project_disabled")

    def returned_custom_status():
        return error_response("not_found", "No such verification.", status=410)

    def ok():
        return jsonify({"ok": True})

    for name, fn in [
        ("raise_default", raise_default),
        ("raise_custom", raise_custom),
        ("raise_limited", raise_limited),
        ("returned", returned),
        ("returned_custom_status", returned_custom_status),
        ("ok", ok),
    ]:
        app.add_url_rule(f"/api/v1/_{name}", endpoint=f"api.{name}", view_func=fn, methods=["GET", "POST"])
    return app


def test_documented_codes_exist_with_the_documented_status():
    for code, status in DOCUMENTED.items():
        assert ERROR_CODES[code][0] == status, code


def test_every_code_has_a_status_and_a_nonempty_message():
    for code, (status, message) in ERROR_CODES.items():
        assert 400 <= status <= 599, code
        assert message and message.strip(), code


def test_body_has_exactly_code_and_message():
    assert error_body("not_found", "x") == {"error": {"code": "not_found", "message": "x"}}


def test_unknown_code_is_a_programming_error():
    with pytest.raises(ValueError):
        ApiError("made_up_code")


def test_defaults_come_from_the_registry():
    exc = ApiError("key_revoked")
    assert exc.status == 401 and exc.message == ERROR_CODES["key_revoked"][1]


def test_only_401_and_403_get_the_auth_headers_and_caller_headers_win():
    assert ApiError("validation_error").headers == {}
    assert ApiError("rate_limited", headers={"Retry-After": "5"}).headers == {"Retry-After": "5"}
    assert ApiError("project_disabled").headers == {"Cache-Control": "no-store"}
    assert set(ApiError("invalid_api_key").headers) == {"WWW-Authenticate", "Cache-Control"}
    custom = ApiError("invalid_api_key", headers={"WWW-Authenticate": 'Bearer realm="x"'})
    assert custom.headers["WWW-Authenticate"] == 'Bearer realm="x"'


def test_raised_error_becomes_json_with_default_message(make_app):
    resp = with_error_probes(make_app()).test_client().get("/api/v1/_raise_default")
    assert resp.status_code == 401 and resp.is_json
    assert resp.get_json() == error_body("invalid_api_key", ERROR_CODES["invalid_api_key"][1])


def test_raised_error_with_custom_message(make_app):
    resp = with_error_probes(make_app()).test_client().post("/api/v1/_raise_custom")
    assert resp.status_code == 400
    assert resp.get_json() == error_body("validation_error", "email must be a valid address")


def test_extra_headers_are_sent(make_app):
    resp = with_error_probes(make_app()).test_client().get("/api/v1/_raise_limited")
    assert resp.status_code == 429 and resp.headers["Retry-After"] == "30"
    assert resp.get_json()["error"]["code"] == "rate_limited"


def test_returned_error_matches_raised_error(make_app):
    resp = with_error_probes(make_app()).test_client().get("/api/v1/_returned")
    assert resp.status_code == 403 and resp.is_json
    assert resp.get_json()["error"]["code"] == "project_disabled"


def test_status_can_be_overridden(make_app):
    resp = with_error_probes(make_app()).test_client().get("/api/v1/_returned_custom_status")
    assert resp.status_code == 410 and resp.get_json()["error"]["message"] == "No such verification."


def test_error_responses_have_only_the_error_key_and_no_cookie(make_app):
    client = with_error_probes(make_app()).test_client()
    for path in ("/api/v1/_raise_default", "/api/v1/_returned", "/api/v1/nope"):
        resp = client.get(path)
        assert list(resp.get_json()) == ["error"]
        assert sorted(resp.get_json()["error"]) == ["code", "message"]
        assert resp.headers.getlist("Set-Cookie") == []


def test_framework_errors_use_registered_codes(make_app):
    client = with_error_probes(make_app()).test_client()
    assert client.get("/api/v1/nope").get_json()["error"]["code"] in ERROR_CODES
    assert client.put("/api/v1/_ok").get_json()["error"]["code"] in ERROR_CODES  # 405


def test_success_responses_are_untouched(make_app):
    resp = with_error_probes(make_app()).test_client().get("/api/v1/_ok")
    assert resp.status_code == 200 and resp.get_json() == {"ok": True}


def test_api_error_outside_the_api_is_still_json_not_a_stack_trace(make_app):
    """ApiError is only meant for /api/ views; if one leaks elsewhere it must not become a 500."""
    app = make_app()

    @app.get("/oops")
    def oops():
        raise ApiError("forbidden")

    resp = app.test_client().get("/oops")
    assert resp.status_code == 403
