"""Gmail client: refresh-token exchange and error classification (Task 3.3.2). No database."""
import json
from types import SimpleNamespace

import pytest
import requests

from app import gmail
from app.gmail import (
    GmailError, KIND_DESCRIPTIONS, KIND_PERMANENT, KIND_QUOTA, KIND_REVOKED, KIND_TEMPORARY, KINDS,
    classify_api_response, refresh_access_token,
)

SETTINGS = SimpleNamespace(client_id="cid.apps.googleusercontent.com", client_secret="GOCSPX-secret-value",
                           redirect_uri="https://x/oauth/google/callback")
REFRESH = "1//0g-stored-refresh-token"
ACCESS = "ya29.fresh-access-token"


class Resp:
    def __init__(self, status=200, body=None, raw=None):
        self.status_code = status
        self.content = raw if raw is not None else json.dumps(body).encode()

    def json(self):
        return json.loads(self.content)


@pytest.fixture
def post(monkeypatch):
    calls = []
    state = {"result": Resp(200, {"access_token": ACCESS, "expires_in": 3599, "token_type": "Bearer"})}

    def fake(url, **kwargs):
        calls.append((url, kwargs))
        if isinstance(state["result"], Exception):
            raise state["result"]
        return state["result"]

    monkeypatch.setattr(requests, "post", fake)
    fake.calls, fake.state = calls, state
    return fake


def run(post, result):
    post.state["result"] = result
    with pytest.raises(GmailError) as exc:
        refresh_access_token(SETTINGS, REFRESH)
    return exc.value


def test_success_returns_an_access_token_and_sends_the_right_request(post):
    token = refresh_access_token(SETTINGS, REFRESH, timeout=7)
    assert token.access_token == ACCESS and token.expires_in == 3599
    (url, kw), = post.calls
    assert url == "https://oauth2.googleapis.com/token"
    assert kw["data"] == {"refresh_token": REFRESH, "client_id": SETTINGS.client_id,
                          "client_secret": SETTINGS.client_secret, "grant_type": "refresh_token"}
    assert kw["timeout"] == (5, 7) and kw["allow_redirects"] is False


def test_repr_hides_the_token(post):
    assert ACCESS not in repr(refresh_access_token(SETTINGS, REFRESH))


@pytest.mark.parametrize("bad", ["", None, 5])
def test_empty_refresh_token_is_a_programming_error(post, bad):
    with pytest.raises(ValueError):
        refresh_access_token(SETTINGS, bad)
    assert post.calls == []


@pytest.mark.parametrize("exc", [requests.Timeout("t " + REFRESH), requests.ConnectionError("c"),
                                 requests.exceptions.SSLError("s"), requests.TooManyRedirects("r")])
def test_network_failures_are_temporary_without_leaking(post, exc):
    err = run(post, exc)
    assert err.kind == KIND_TEMPORARY and REFRESH not in str(err) and err.__cause__ is None


@pytest.mark.parametrize("status", [500, 502, 503, 504])
def test_5xx_is_temporary(post, status):
    assert run(post, Resp(status, {"error": "server_error"})).kind == KIND_TEMPORARY


def test_429_is_quota(post):
    assert run(post, Resp(429, {})).kind == KIND_QUOTA


def test_invalid_grant_means_revoked(post):
    err = run(post, Resp(400, {"error": "invalid_grant", "error_description": f"Token has been revoked {REFRESH}"}))
    assert err.kind == KIND_REVOKED and err.google_error == "invalid_grant"
    assert REFRESH not in str(err) and "revoked" not in str(err).replace("(revoked)", "")


@pytest.mark.parametrize("code", ["invalid_client", "unauthorized_client", "invalid_request",
                                  "invalid_scope", "unsupported_grant_type"])
def test_our_setup_errors_are_permanent(post, code):
    for status in (400, 401):
        err = run(post, Resp(status, {"error": code}))
        assert err.kind == KIND_PERMANENT and err.google_error == code


@pytest.mark.parametrize("body", [{"error": "something_new"}, {"error": ["invalid_grant"]}, {"error": {"a": 1}},
                                  {}, [], "x"])
def test_unknown_rejections_are_permanent_and_drop_the_text(post, body):
    err = run(post, Resp(400, body))
    assert err.kind == KIND_PERMANENT and err.google_error is None


def test_non_json_error_body_is_permanent(post):
    assert run(post, Resp(403, raw=b"<html>no</html>")).kind == KIND_PERMANENT


@pytest.mark.parametrize("body", [{}, {"access_token": ""}, {"token_type": "Bearer"},
                                  {"access_token": ACCESS, "token_type": "mac"}, [], "x"])
def test_a_200_that_is_not_a_token_response_is_temporary(post, body):
    assert run(post, Resp(200, body)).kind == KIND_TEMPORARY


def test_a_200_with_non_json_or_oversized_body_is_temporary(post):
    assert run(post, Resp(200, raw=b"not json")).kind == KIND_TEMPORARY
    assert run(post, Resp(200, raw=b"{" + b" " * 70000 + b"}")).kind == KIND_TEMPORARY


@pytest.mark.parametrize("expires", [None, True, -1, 0, "3600", 3600.5])
def test_odd_expires_in_is_ignored(post, expires):
    body = {"access_token": ACCESS, "token_type": "Bearer", "expires_in": expires}
    post.state["result"] = Resp(200, body)
    assert refresh_access_token(SETTINGS, REFRESH).expires_in is None


# ---- classify_api_response (reused by 3.3.3 and Task 5.1) ---------------------------------


def api(status, reason=None, api_status=None, message="Quota text " + REFRESH):
    error = {"code": status, "message": message}
    if reason:
        error["errors"] = [{"reason": reason, "message": message}]
    if api_status:
        error["status"] = api_status
    return {"error": error}


@pytest.mark.parametrize("status,reason,kind", [
    (403, "rateLimitExceeded", KIND_QUOTA), (403, "userRateLimitExceeded", KIND_QUOTA),
    (403, "dailyLimitExceeded", KIND_QUOTA), (429, "rateLimitExceeded", KIND_QUOTA),
    (401, "authError", KIND_REVOKED), (401, "invalidCredentials", KIND_REVOKED),
    (403, "insufficientPermissions", KIND_REVOKED),
    (403, "accessNotConfigured", KIND_PERMANENT), (400, "badRequest", KIND_PERMANENT),
    (400, "invalidArgument", KIND_PERMANENT), (404, "notFound", KIND_PERMANENT),
    (500, "backendError", KIND_TEMPORARY), (503, "internalError", KIND_TEMPORARY),
])
def test_known_reasons(status, reason, kind):
    assert classify_api_response(status, api(status, reason)) == (kind, reason)


@pytest.mark.parametrize("status,name,kind", [
    (401, "UNAUTHENTICATED", KIND_REVOKED), (429, "RESOURCE_EXHAUSTED", KIND_QUOTA),
    (503, "UNAVAILABLE", KIND_TEMPORARY), (403, "PERMISSION_DENIED", KIND_PERMANENT),
    (400, "INVALID_ARGUMENT", KIND_PERMANENT),
])
def test_known_status_names_when_no_reason(status, name, kind):
    assert classify_api_response(status, api(status, api_status=name)) == (kind, name)


def test_reason_wins_over_status_name():
    body = api(403, "rateLimitExceeded", "PERMISSION_DENIED")
    assert classify_api_response(403, body) == (KIND_QUOTA, "rateLimitExceeded")


@pytest.mark.parametrize("status,kind", [(429, KIND_QUOTA), (401, KIND_REVOKED), (500, KIND_TEMPORARY),
                                         (502, KIND_TEMPORARY), (400, KIND_PERMANENT), (403, KIND_PERMANENT),
                                         (404, KIND_PERMANENT), (418, KIND_PERMANENT)])
@pytest.mark.parametrize("body", [None, {}, [], "x", {"error": "x"}, {"error": {"errors": "x"}},
                                  {"error": {"errors": [None, 5, {"reason": ["a"]}, {"reason": "unknown"}]}},
                                  {"error": {"status": ["a"]}}])
def test_unknown_or_malformed_bodies_fall_back_to_the_http_status(status, kind, body):
    assert classify_api_response(status, body) == (kind, None)


def test_google_message_text_never_comes_back():
    kind, detail = classify_api_response(403, api(403, "rateLimitExceeded"))
    assert REFRESH not in f"{kind}{detail}"


def test_every_kind_has_a_description_and_errors_expose_it():
    assert set(KIND_DESCRIPTIONS) == set(KINDS) == {KIND_REVOKED, KIND_QUOTA, KIND_TEMPORARY, KIND_PERMANENT}
    assert all(KIND_DESCRIPTIONS.values())
    assert GmailError(KIND_REVOKED).description == KIND_DESCRIPTIONS[KIND_REVOKED]
    assert "invalid_grant" not in str(GmailError(KIND_REVOKED, "invalid_grant"))
