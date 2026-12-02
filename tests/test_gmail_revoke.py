"""Gmail client: revoking a stored refresh token at Google (Task 3.3.6).

No database. ``requests.post`` is mocked; nothing here reaches the network.
"""
import json

import pytest
import requests

from app.gmail import REVOKE_ENDPOINT, revoke_refresh_token

REFRESH = "1//0g-refresh-token-value"
SECRET = "GOCSPX-super-secret-value"


class Resp:
    def __init__(self, status=200, body=None, raw=None):
        self.status_code = status
        self.content = raw if raw is not None else json.dumps(body).encode()

    def json(self):
        return json.loads(self.content)


@pytest.fixture
def net(monkeypatch):
    """A ``requests.post`` mock that records every call and answers with ``state.reply``."""

    class State:
        reply = Resp(200, {})
        calls = []

    state = State()
    state.calls = []

    def fake_post(url, **kwargs):
        state.calls.append((url, kwargs))
        if isinstance(state.reply, Exception):
            raise state.reply
        return state.reply

    def no_get(url, **kwargs):  # revoking must never be a GET (the token would be in the URL)
        raise AssertionError("revoke must not use GET")

    monkeypatch.setattr(requests, "post", fake_post)
    monkeypatch.setattr(requests, "get", no_get)
    return state


# ---- The request ----------------------------------------------------------------------------


def test_request_shape(net):
    assert revoke_refresh_token(REFRESH, timeout=3) is True
    (url, kwargs), = net.calls
    assert url == REVOKE_ENDPOINT == "https://oauth2.googleapis.com/revoke"
    assert kwargs["data"] == {"token": REFRESH}
    assert kwargs["timeout"] == (5, 3) and kwargs["allow_redirects"] is False
    assert REFRESH not in url  # the token travels in the body only
    assert "params" not in kwargs and "json" not in kwargs


def test_the_request_carries_no_client_secret_and_no_authorization_header(net):
    revoke_refresh_token(REFRESH)
    (_, kwargs), = net.calls
    assert SECRET not in json.dumps(kwargs, default=str)
    assert not any(name.lower() == "authorization" for name in kwargs.get("headers", {}))


def test_the_default_timeout_is_used_when_none_is_given(net):
    revoke_refresh_token(REFRESH)
    (_, kwargs), = net.calls
    assert kwargs["timeout"] == (5, 10)


# ---- What counts as revoked -----------------------------------------------------------------


def test_a_200_means_revoked(net):
    net.reply = Resp(200, {})
    assert revoke_refresh_token(REFRESH) is True


def test_a_200_with_any_body_is_still_revoked(net):
    for reply in (Resp(200, raw=b""), Resp(200, raw=b"not json"), Resp(200, [1, 2]), Resp(200, {"x": "y"})):
        net.reply = reply
        assert revoke_refresh_token(REFRESH) is True


def test_invalid_token_means_there_is_nothing_left_to_revoke(net):
    net.reply = Resp(400, {"error": "invalid_token", "error_description": "Token expired or revoked"})
    assert revoke_refresh_token(REFRESH) is True


@pytest.mark.parametrize("reply", [
    Resp(400, {"error": "invalid_request"}),
    Resp(400, {"error": "invalid_client"}),
    Resp(400, {"error": ["invalid_token"]}),
    Resp(400, {"error": {"invalid_token": 1}}),
    Resp(400, {"error": None}),
    Resp(400, {}),
    Resp(400, raw=b""),
    Resp(400, raw=b"<html>bad request</html>"),
    Resp(400, ["invalid_token"]),
    Resp(400, "invalid_token"),
    Resp(400, raw=b'{"error": "invalid_token", "pad": "' + b"x" * 70_000 + b'"}'),  # over the size cap
])
def test_other_400_replies_are_not_revoked(net, reply):
    net.reply = reply
    assert revoke_refresh_token(REFRESH) is False


@pytest.mark.parametrize("status", [201, 204, 301, 302, 401, 403, 404, 408, 429, 500, 502, 503, 504])
def test_every_other_status_is_not_revoked(net, status):
    net.reply = Resp(status, {"error": "invalid_token"})  # even a body that looks like the good one
    assert revoke_refresh_token(REFRESH) is False


@pytest.mark.parametrize("error", [
    requests.exceptions.ConnectionError(f"dns failure sending {REFRESH} {SECRET}"),
    requests.exceptions.ConnectTimeout(f"timed out {REFRESH}"),
    requests.exceptions.ReadTimeout(f"slow {REFRESH}"),
    requests.exceptions.Timeout("t"),
    requests.exceptions.SSLError(f"tls {SECRET}"),
    requests.exceptions.TooManyRedirects("r"),
    requests.exceptions.RequestException(f"anything {REFRESH}"),
])
def test_network_trouble_is_not_revoked_and_raises_nothing(net, error):
    net.reply = error
    result = revoke_refresh_token(REFRESH)
    assert result is False


def test_an_exception_that_is_not_a_request_error_is_not_swallowed(net):
    net.reply = RuntimeError("a bug")
    with pytest.raises(RuntimeError):
        revoke_refresh_token(REFRESH)


# ---- Bad arguments make no request ------------------------------------------------------------


@pytest.mark.parametrize("bad", [None, "", 123, b"1//token", ["1//token"], {"token": "x"}, 0, False])
def test_a_bad_token_argument_is_refused_before_any_request(net, bad):
    with pytest.raises(ValueError):
        revoke_refresh_token(bad)
    assert net.calls == []


def test_the_error_for_a_bad_argument_never_contains_a_value(net):
    for bad in (None, "", 123):
        with pytest.raises(ValueError) as caught:
            revoke_refresh_token(bad)
        assert str(caught.value) == "refresh_token must be a non-empty string"


# ---- Nothing is kept or returned --------------------------------------------------------------


def test_only_a_boolean_comes_back(net):
    for reply in (Resp(200, {"access_token": "ya29.leak"}), Resp(400, {"error": "invalid_token"}), Resp(500, {})):
        net.reply = reply
        assert type(revoke_refresh_token(REFRESH)) is bool


def test_one_call_makes_exactly_one_request_and_never_retries(net):
    net.reply = Resp(503, {})
    revoke_refresh_token(REFRESH)
    assert len(net.calls) == 1
