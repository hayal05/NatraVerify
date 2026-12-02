"""Authorization-code exchange (Task 3.1.6). No database; Google is mocked."""
import json
import logging

import pytest
import requests

from app import google_oauth
from app.google_config import GoogleOAuthSettings
from app.google_oauth import (
    CONNECT_TIMEOUT_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    KIND_BAD_RESPONSE,
    KIND_NETWORK,
    KIND_NO_REFRESH_TOKEN,
    KIND_REJECTED,
    KIND_UNAVAILABLE,
    MAX_RESPONSE_BYTES,
    TOKEN_ENDPOINT,
    GoogleOAuthError,
    TokenResponse,
    exchange_code,
)

SETTINGS = GoogleOAuthSettings(
    client_id="1234-abc.apps.googleusercontent.com",
    client_secret="GOCSPX-super-secret-value",
    redirect_uri="https://evaas.onrender.com/oauth/google/callback",
)
CODE = "4/0AX4XfWh-authorization-code-value"
REFRESH = "1//0g-refresh-token-value"
ACCESS = "ya29.access-token-value"
ID_TOKEN = "eyJhbGciOi.header.payload"
GOOD_BODY = {
    "access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3599, "token_type": "Bearer",
    "scope": "openid https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/userinfo.email",
    "id_token": ID_TOKEN,
}
SECRETS = (CODE, REFRESH, ACCESS, ID_TOKEN, SETTINGS.client_secret)


class FakeResponse:
    def __init__(self, status=200, body=None, raw=None):
        self.status_code = status
        self._raw = raw if raw is not None else json.dumps(body).encode()

    @property
    def content(self):
        return self._raw

    def json(self):
        return json.loads(self._raw)  # ValueError when it is not JSON, like requests


class Post:
    """Stands in for ``requests.post``; records calls and returns or raises ``result``."""

    def __init__(self, result):
        self.result = result
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def run(monkeypatch, result, **kw):
    post = Post(result)
    monkeypatch.setattr(requests, "post", post)
    return post, exchange_code(SETTINGS, CODE, **kw)


def failure(monkeypatch, result):
    post = Post(result)
    monkeypatch.setattr(requests, "post", post)
    with pytest.raises(GoogleOAuthError) as info:
        exchange_code(SETTINGS, CODE)
    return info.value


# ---- success -------------------------------------------------------------------


def test_the_request_sent_to_google(monkeypatch):
    post, _ = run(monkeypatch, FakeResponse(200, GOOD_BODY))
    (url, kwargs), = post.calls
    assert url == TOKEN_ENDPOINT == "https://oauth2.googleapis.com/token"
    assert kwargs["data"] == {
        "code": CODE, "client_id": SETTINGS.client_id, "client_secret": SETTINGS.client_secret,
        "redirect_uri": SETTINGS.redirect_uri, "grant_type": "authorization_code",
    }
    assert kwargs["timeout"] == (CONNECT_TIMEOUT_SECONDS, DEFAULT_TIMEOUT_SECONDS) == (5, 10)
    assert kwargs["allow_redirects"] is False
    assert "params" not in kwargs and "json" not in kwargs  # nothing in the URL
    assert SETTINGS.client_secret not in url and CODE not in url
    assert SETTINGS.client_secret not in str(kwargs["headers"])


def test_the_timeout_is_configurable(monkeypatch):
    post, _ = run(monkeypatch, FakeResponse(200, GOOD_BODY), timeout=3)
    assert post.calls[0][1]["timeout"] == (5, 3)


def test_a_good_response_becomes_a_token_response(monkeypatch):
    _, result = run(monkeypatch, FakeResponse(200, GOOD_BODY))
    assert result == TokenResponse(REFRESH, ACCESS, GOOD_BODY["scope"], ID_TOKEN, 3599)
    assert (result.refresh_token, result.access_token, result.id_token) == (REFRESH, ACCESS, ID_TOKEN)


def test_tokens_are_not_in_repr_or_str(monkeypatch):
    _, result = run(monkeypatch, FakeResponse(200, GOOD_BODY))
    for text in (repr(result), str(result)):
        assert not any(s in text for s in (REFRESH, ACCESS, ID_TOKEN))
    with pytest.raises(Exception):
        result.scope = "x"  # frozen


def test_optional_fields_may_be_missing_or_odd(monkeypatch):
    body = {"access_token": ACCESS, "refresh_token": REFRESH}
    _, result = run(monkeypatch, FakeResponse(200, body))
    assert (result.scope, result.id_token, result.expires_in) == ("", None, None)
    odd = {**body, "scope": 5, "id_token": 7, "expires_in": True, "token_type": "bearer"}
    _, result = run(monkeypatch, FakeResponse(200, odd))
    assert (result.scope, result.id_token, result.expires_in) == ("", None, None)
    _, result = run(monkeypatch, FakeResponse(200, {**body, "expires_in": -5}))
    assert result.expires_in is None


# ---- refresh token required --------------------------------------------------------


@pytest.mark.parametrize("value", [None, "", 0, 123, ["x"], {"a": 1}, False])
def test_a_missing_or_unusable_refresh_token_is_a_failure(monkeypatch, value):
    body = {**GOOD_BODY, "refresh_token": value}
    exc = failure(monkeypatch, FakeResponse(200, body))
    assert exc.kind == KIND_NO_REFRESH_TOKEN and exc.google_error is None


def test_no_refresh_token_key_at_all(monkeypatch):
    body = {k: v for k, v in GOOD_BODY.items() if k != "refresh_token"}
    assert failure(monkeypatch, FakeResponse(200, body)).kind == KIND_NO_REFRESH_TOKEN


# ---- bad 200 responses -----------------------------------------------------------------


@pytest.mark.parametrize("raw", [b"", b"not json", b"<html>oops</html>", b"[]", b"null", b'"text"', b"12"])
def test_a_200_that_is_not_a_json_object_is_bad(monkeypatch, raw):
    assert failure(monkeypatch, FakeResponse(200, raw=raw)).kind == KIND_BAD_RESPONSE


@pytest.mark.parametrize("change", [
    {"access_token": None}, {"access_token": ""}, {"access_token": 5}, {"token_type": "mac"},
    {"token_type": 7}, {"token_type": ""},
])
def test_a_200_without_a_usable_access_token_is_bad(monkeypatch, change):
    assert failure(monkeypatch, FakeResponse(200, {**GOOD_BODY, **change})).kind == KIND_BAD_RESPONSE


def test_a_200_without_an_access_token_key_is_bad(monkeypatch):
    body = {k: v for k, v in GOOD_BODY.items() if k != "access_token"}
    assert failure(monkeypatch, FakeResponse(200, body)).kind == KIND_BAD_RESPONSE


def test_an_oversized_response_is_refused_unparsed(monkeypatch):
    raw = json.dumps({**GOOD_BODY, "pad": "x" * MAX_RESPONSE_BYTES}).encode()
    assert len(raw) > MAX_RESPONSE_BYTES
    assert failure(monkeypatch, FakeResponse(200, raw=raw)).kind == KIND_BAD_RESPONSE


# ---- Google says no ----------------------------------------------------------------------


@pytest.mark.parametrize("status, error", [
    (400, "invalid_grant"), (400, "redirect_uri_mismatch"), (400, "invalid_request"),
    (401, "invalid_client"), (400, "unauthorized_client"), (400, "invalid_scope"),
    (400, "unsupported_grant_type"),
])
def test_a_rejection_carries_googles_documented_error(monkeypatch, status, error):
    exc = failure(monkeypatch, FakeResponse(status, {"error": error, "error_description": "Bad Request"}))
    assert (exc.kind, exc.google_error) == (KIND_REJECTED, error)


@pytest.mark.parametrize("raw", [
    json.dumps({"error": "<script>alert(1)</script>"}).encode(),
    json.dumps({"error": "x" * 5000}).encode(),
    json.dumps({"error": ["invalid_grant"]}).encode(),
    json.dumps({"error": None}).encode(),
    json.dumps({"error": "evil\nFAKE LOG LINE"}).encode(),
    json.dumps({"no_error": True}).encode(),
    b"[]", b"not json", b"",
])
def test_unknown_or_malformed_rejections_are_other(monkeypatch, raw):
    exc = failure(monkeypatch, FakeResponse(400, raw=raw))
    assert (exc.kind, exc.google_error) == (KIND_REJECTED, "other")


@pytest.mark.parametrize("status", [301, 302, 307, 308, 403, 404, 418])
def test_other_non_200_statuses_are_rejections(monkeypatch, status):
    assert failure(monkeypatch, FakeResponse(status, {})).kind == KIND_REJECTED


@pytest.mark.parametrize("status", [429, 500, 502, 503, 504, 599])
def test_server_errors_and_rate_limits_are_unavailable(monkeypatch, status):
    exc = failure(monkeypatch, FakeResponse(status, {"error": "invalid_grant"}))
    assert (exc.kind, exc.google_error) == (KIND_UNAVAILABLE, None)


# ---- network ---------------------------------------------------------------------------------


@pytest.mark.parametrize("error", [
    requests.exceptions.Timeout("slow"), requests.exceptions.ConnectTimeout("slow"),
    requests.exceptions.ReadTimeout("slow"), requests.exceptions.ConnectionError("down"),
    requests.exceptions.SSLError("bad cert"), requests.exceptions.TooManyRedirects("loop"),
    requests.exceptions.RequestException("who knows"),
])
def test_network_problems_are_network_errors_with_no_leaked_text(monkeypatch, error):
    exc = failure(monkeypatch, error)
    assert exc.kind == KIND_NETWORK and exc.google_error is None
    assert exc.__cause__ is None and exc.__suppress_context__
    assert str(exc) == "Google OAuth exchange failed (network)"


def test_only_request_exceptions_are_translated(monkeypatch):
    monkeypatch.setattr(requests, "post", Post(RuntimeError("bug")))
    with pytest.raises(RuntimeError):
        exchange_code(SETTINGS, CODE)


# ---- no secrets anywhere ---------------------------------------------------------------------


@pytest.mark.parametrize("result", [
    FakeResponse(200, GOOD_BODY),
    FakeResponse(200, {**GOOD_BODY, "refresh_token": None}),
    FakeResponse(400, {"error": "invalid_grant", "error_description": f"{CODE} {REFRESH}"}),
    FakeResponse(500, {"detail": f"{ACCESS} {SETTINGS.client_secret}"}),
    FakeResponse(200, raw=f"{REFRESH} {ACCESS}".encode()),
    requests.exceptions.ConnectionError(f"{SETTINGS.client_secret} {CODE}"),
])
def test_nothing_secret_is_logged_or_raised(monkeypatch, caplog, result):
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(requests, "post", Post(result))
    try:
        exchange_code(SETTINGS, CODE)
    except GoogleOAuthError as exc:
        texts = [str(exc), repr(exc), repr(exc.args), str(exc.google_error)]
    else:
        texts = []
    assert not any(s in t for s in SECRETS for t in texts + [caplog.text])


# ---- argument checks ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["", None, 123, b"abc", ["x"]])
def test_a_bad_code_argument_makes_no_request(monkeypatch, bad):
    post = Post(FakeResponse(200, GOOD_BODY))
    monkeypatch.setattr(requests, "post", post)
    with pytest.raises(ValueError):
        exchange_code(SETTINGS, bad)
    assert post.calls == []


def test_real_http_is_blocked_in_tests():
    with pytest.raises(AssertionError, match="real HTTP request attempted"):
        requests.get("https://example.invalid/")


def test_module_uses_requests_through_its_module_object():
    # The tests patch ``requests.post``; this guards against ``from requests import post``.
    assert google_oauth.requests is requests
