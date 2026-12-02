"""Gmail client: whose account is this, and the connection check (Task 3.3.4).

No database. Google is mocked: ``requests.post`` answers the token endpoint and
``requests.get`` answers the userinfo endpoint.
"""
import json

import pytest
import requests

from app import sender_check
from app.gmail import (
    KIND_DESCRIPTIONS, KIND_PERMANENT, SEND_ENDPOINT, KIND_QUOTA, KIND_REVOKED, KIND_TEMPORARY, USERINFO_ENDPOINT, GmailError,
    fetch_account_address, refresh_access_token,
)
from app.google_config import GoogleOAuthSettings
from app.google_oauth import GMAIL_SEND_SCOPE, TOKEN_ENDPOINT
from app.sender_check import check_connection, send_test_email

ACCESS = "ya29.access-token-value"
REFRESH = "1//0g-refresh-token-value"
SECRET = "GOCSPX-super-secret-value"
ADDRESS = "sender@gmail.com"
SETTINGS = GoogleOAuthSettings(
    client_id="1234-abc.apps.googleusercontent.com", client_secret=SECRET,
    redirect_uri="https://evaas.onrender.com/oauth/google/callback",
)
GOOD_SCOPE = f"openid {GMAIL_SEND_SCOPE} https://www.googleapis.com/auth/userinfo.email"
TOKEN_OK = {"access_token": ACCESS, "expires_in": 3599, "token_type": "Bearer", "scope": GOOD_SCOPE}
PROFILE_OK = {"sub": "110169484474386276334", "email": ADDRESS, "email_verified": True}


class Resp:
    def __init__(self, status=200, body=None, raw=None):
        self.status_code = status
        self.content = raw if raw is not None else json.dumps(body).encode()

    def json(self):
        return json.loads(self.content)


@pytest.fixture
def net(monkeypatch):
    """Token endpoint (``post``) and userinfo (``get``) mocks that record every call."""

    class Net:
        post_calls, get_calls = [], []
        token = Resp(200, TOKEN_OK)
        profile = Resp(200, PROFILE_OK)
        send = Resp(200, {"id": "18c3f0a1b2"})

    state = Net()
    state.post_calls, state.get_calls = [], []

    def answer(result):
        if isinstance(result, Exception):
            raise result
        return result

    def fake_post(url, **kwargs):
        state.post_calls.append((url, kwargs))
        return answer(state.send if url == SEND_ENDPOINT else state.token)

    def fake_get(url, **kwargs):
        state.get_calls.append((url, kwargs))
        return answer(state.profile)

    monkeypatch.setattr(requests, "post", fake_post)
    monkeypatch.setattr(requests, "get", fake_get)
    return state


# ---- fetch_account_address ------------------------------------------------------------------


def test_returns_the_verified_address_lowercased(net):
    net.profile = Resp(200, {**PROFILE_OK, "email": "  Sender@Gmail.COM "})
    assert fetch_account_address(ACCESS) == ADDRESS


def test_request_shape(net):
    fetch_account_address(ACCESS, timeout=3)
    (url, kwargs), = net.get_calls
    assert url == USERINFO_ENDPOINT == "https://openidconnect.googleapis.com/v1/userinfo"
    assert kwargs["headers"]["Authorization"] == f"Bearer {ACCESS}"
    assert kwargs["timeout"] == (5, 3) and kwargs["allow_redirects"] is False
    assert ACCESS not in url  # the token travels in the header only
    assert "params" not in kwargs and "data" not in kwargs


def test_string_true_counts_as_verified(net):
    net.profile = Resp(200, {**PROFILE_OK, "email_verified": "true"})
    assert fetch_account_address(ACCESS) == ADDRESS


@pytest.mark.parametrize("changes", [
    {"email_verified": False}, {"email_verified": "false"}, {"email_verified": 1}, {"email_verified": None},
    {"email_verified": "True"}, {"email_verified": "yes"}, {"email_verified": ["true"]},
    {"email": None}, {"email": 12345}, {"email": ["sender@gmail.com"]}, {"email": ""}, {"email": "   "},
    {"email": "not-an-address"}, {"email": "a@b"}, {"email": "sender@gmail.com\nBcc: x@y.com"},
    {"email": "sender@gmail.com\r"}, {"email": "sender@gmail.com\u2028"}, {"email": "sen\x00der@gmail.com"},
    {"email": "x" * 400 + "@gmail.com"},
])
def test_an_unusable_profile_gives_none(net, changes):
    net.profile = Resp(200, {**PROFILE_OK, **changes})
    assert fetch_account_address(ACCESS) is None


@pytest.mark.parametrize("dropped", ["email", "email_verified"])
def test_missing_claims_give_none(net, dropped):
    net.profile = Resp(200, {k: v for k, v in PROFILE_OK.items() if k != dropped})
    assert fetch_account_address(ACCESS) is None


@pytest.mark.parametrize("status, kind", [
    (401, KIND_REVOKED), (403, KIND_PERMANENT), (400, KIND_PERMANENT), (404, KIND_PERMANENT),
    (429, KIND_QUOTA), (500, KIND_TEMPORARY), (502, KIND_TEMPORARY), (503, KIND_TEMPORARY),
])
@pytest.mark.parametrize("body", [{"error": "invalid_token", "error_description": "secret detail"}, {}, None])
def test_failed_calls_are_sorted_into_kinds(net, status, kind, body):
    net.profile = Resp(status, body) if body is not None else Resp(status, raw=b"<html>oops</html>")
    with pytest.raises(GmailError) as caught:
        fetch_account_address(ACCESS)
    assert caught.value.kind == kind
    assert "detail" not in str(caught.value) and ACCESS not in str(caught.value)


@pytest.mark.parametrize("resp", [
    Resp(200, raw=b"<html>not json</html>"), Resp(200, [1, 2, 3]), Resp(200, "text"), Resp(200, raw=b""),
    Resp(200, raw=b" " * (64 * 1024 + 1)),
])
def test_a_200_that_is_not_a_profile_is_temporary(net, resp):
    net.profile = resp
    with pytest.raises(GmailError) as caught:
        fetch_account_address(ACCESS)
    assert caught.value.kind == KIND_TEMPORARY


@pytest.mark.parametrize("exc", [
    requests.exceptions.Timeout(f"timed out {ACCESS}"), requests.exceptions.ConnectionError(f"dns {ACCESS}"),
    requests.exceptions.SSLError(f"tls {ACCESS}"), requests.exceptions.TooManyRedirects(f"loop {ACCESS}"),
    requests.exceptions.ChunkedEncodingError(f"cut {ACCESS}"),
])
def test_network_trouble_is_temporary_and_leaks_nothing(net, exc):
    net.profile = exc
    with pytest.raises(GmailError) as caught:
        fetch_account_address(ACCESS)
    assert caught.value.kind == KIND_TEMPORARY
    assert ACCESS not in str(caught.value) and ACCESS not in repr(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__


@pytest.mark.parametrize("bad", [None, "", 123, b"ya29", ["x"]])
def test_a_bad_token_argument_makes_no_request(net, bad):
    with pytest.raises(ValueError):
        fetch_account_address(bad)
    assert net.get_calls == []


# ---- The refresh response now reports its scope ---------------------------------------------


def test_refresh_returns_the_scope_when_google_gives_one(net):
    token = refresh_access_token(SETTINGS, REFRESH)
    assert token.scope == GOOD_SCOPE and token.access_token == ACCESS
    assert ACCESS not in repr(token)


@pytest.mark.parametrize("scope", [None, "", 123, ["a"], {"a": 1}])
def test_a_missing_or_odd_scope_is_none(net, scope):
    body = {k: v for k, v in TOKEN_OK.items() if k != "scope"}
    if scope is not None:
        body["scope"] = scope
    net.token = Resp(200, body)
    assert refresh_access_token(SETTINGS, REFRESH).scope is None


# ---- check_connection -----------------------------------------------------------------------


def test_a_working_sender_passes_with_one_call_to_each_endpoint(net):
    result = check_connection(SETTINGS, REFRESH, ADDRESS)
    assert result is sender_check.OK and result.ok and result.status == "connected"
    assert [c[0] for c in net.post_calls] == [TOKEN_ENDPOINT]
    assert net.post_calls[0][1]["data"]["refresh_token"] == REFRESH
    assert net.post_calls[0][1]["data"]["grant_type"] == "refresh_token"
    (_, kwargs), = net.get_calls
    assert kwargs["headers"]["Authorization"] == f"Bearer {ACCESS}"


def test_the_saved_address_is_compared_ignoring_case_and_spaces(net):
    assert check_connection(SETTINGS, REFRESH, "  Sender@GMAIL.com ").ok


def test_timeout_is_passed_to_both_calls(net):
    check_connection(SETTINGS, REFRESH, ADDRESS, timeout=3)
    assert net.post_calls[0][1]["timeout"] == (5, 3) and net.get_calls[0][1]["timeout"] == (5, 3)


@pytest.mark.parametrize("scope", [
    "openid email", "openid", GMAIL_SEND_SCOPE + "x", GMAIL_SEND_SCOPE.upper(), f"https://x.test/?s={GMAIL_SEND_SCOPE}",
    f"{GMAIL_SEND_SCOPE}.readonly",
])
def test_a_token_without_the_send_scope_needs_reconnecting_and_asks_no_further(net, scope):
    net.token = Resp(200, {**TOKEN_OK, "scope": scope})
    result = check_connection(SETTINGS, REFRESH, ADDRESS)
    assert result is sender_check.NO_SEND_PERMISSION
    assert result.status == "needs_reconnect" and not result.ok
    assert net.get_calls == []


def test_no_scope_in_the_answer_falls_through_to_the_address_check(net):
    net.token = Resp(200, {k: v for k, v in TOKEN_OK.items() if k != "scope"})
    assert check_connection(SETTINGS, REFRESH, ADDRESS).ok
    assert len(net.get_calls) == 1


def test_the_send_scope_among_others_is_enough(net):
    net.token = Resp(200, {**TOKEN_OK, "scope": f"{GMAIL_SEND_SCOPE} openid"})
    assert check_connection(SETTINGS, REFRESH, ADDRESS).ok


@pytest.mark.parametrize("status, body, kind, new_status", [
    (400, {"error": "invalid_grant"}, KIND_REVOKED, "needs_reconnect"),
    (400, {"error": "access_denied"}, KIND_REVOKED, "needs_reconnect"),
    (401, {"error": "invalid_client"}, KIND_PERMANENT, "error"),
    (400, {"error": "invalid_request"}, KIND_PERMANENT, "error"),
    (400, {"error": "something_new"}, KIND_PERMANENT, "error"),
    (429, {}, KIND_QUOTA, None),
    (500, {}, KIND_TEMPORARY, None),
    (503, {"error": "server_error"}, KIND_TEMPORARY, None),
])
def test_token_endpoint_failures_map_to_statuses(net, status, body, kind, new_status):
    net.token = Resp(status, body)
    result = check_connection(SETTINGS, REFRESH, ADDRESS)
    assert not result.ok and result.reason == kind and result.status == new_status
    assert result.message == KIND_DESCRIPTIONS[kind]
    assert net.get_calls == []  # no access token, so nothing more to ask


def test_a_network_failure_on_refresh_leaves_the_status_alone(net):
    net.token = requests.exceptions.ConnectionError(f"boom {REFRESH}")
    result = check_connection(SETTINGS, REFRESH, ADDRESS)
    assert result.reason == KIND_TEMPORARY and result.status is None
    assert REFRESH not in result.message and net.get_calls == []


@pytest.mark.parametrize("status, kind, new_status", [
    (401, KIND_REVOKED, "needs_reconnect"), (403, KIND_PERMANENT, "error"),
    (429, KIND_QUOTA, None), (500, KIND_TEMPORARY, None),
])
def test_userinfo_failures_map_to_statuses(net, status, kind, new_status):
    net.profile = Resp(status, {"error": "x"})
    result = check_connection(SETTINGS, REFRESH, ADDRESS)
    assert result.reason == kind and result.status == new_status and not result.ok


def test_a_network_failure_on_userinfo_is_temporary(net):
    net.profile = requests.exceptions.Timeout("slow")
    result = check_connection(SETTINGS, REFRESH, ADDRESS)
    assert result.reason == KIND_TEMPORARY and result.status is None


@pytest.mark.parametrize("profile", [
    {"email": ADDRESS, "email_verified": False}, {"sub": "1"}, {"email": "bad", "email_verified": True},
])
def test_no_verified_address_needs_reconnecting(net, profile):
    net.profile = Resp(200, profile)
    result = check_connection(SETTINGS, REFRESH, ADDRESS)
    assert result is sender_check.NO_ADDRESS and result.status == "needs_reconnect"


def test_a_different_account_needs_reconnecting(net):
    net.profile = Resp(200, {**PROFILE_OK, "email": "someone.else@gmail.com"})
    result = check_connection(SETTINGS, REFRESH, ADDRESS)
    assert result is sender_check.WRONG_ACCOUNT and result.status == "needs_reconnect"
    assert "someone.else" not in result.message and ADDRESS not in result.message


def test_check_connection_never_raises_gmail_error_but_lets_bugs_through(net):
    net.token = RuntimeError(f"bug with {REFRESH}")
    with pytest.raises(RuntimeError):
        check_connection(SETTINGS, REFRESH, ADDRESS)  # the route catches these and logs the class only


def test_every_result_text_is_fixed_safe_and_short():
    results = [sender_check.OK, sender_check.NO_SEND_PERMISSION, sender_check.NO_ADDRESS, sender_check.WRONG_ACCOUNT,
               sender_check.UNREADABLE, sender_check.SETUP_PROBLEM, sender_check.UNEXPECTED,
               *sender_check._BY_KIND.values()]
    for result in results:
        assert 15 <= len(result.message) <= 120, result.reason
        lowered = result.message.lower()
        for bad in ("token", "secret", "http", "@", "invalid_grant", "exception", "traceback", "google error"):
            assert bad not in lowered, (result.reason, bad)
        assert result.status in (None, "connected", "needs_reconnect", "error")
    failures = [r for r in results if not r.ok]
    # Distinct texts per cause, except the two "contact the administrator" causes that share one.
    assert len({r.message for r in failures}) >= len(failures) - 1
    assert sender_check.OK.status == "connected" and sender_check.OK.ok
    assert all(not r.ok for r in failures)


def test_status_table_is_exactly_as_documented():
    table = {r.reason: r.status for r in [
        sender_check.NO_SEND_PERMISSION, sender_check.NO_ADDRESS, sender_check.WRONG_ACCOUNT, sender_check.UNREADABLE,
        sender_check.SETUP_PROBLEM, sender_check.UNEXPECTED, *sender_check._BY_KIND.values()]}
    assert table == {
        "no_send_permission": "needs_reconnect", "no_address": "needs_reconnect", "wrong_account": "needs_reconnect",
        "unreadable": "needs_reconnect", "setup_problem": "error", "unexpected": None,
        KIND_REVOKED: "needs_reconnect", KIND_PERMANENT: "error", KIND_QUOTA: None, KIND_TEMPORARY: None,
    }


# ---- send_test_email (Task 3.3.5) -----------------------------------------------------------

OWNER = "owner@example.com"


def sent_message(net):
    import base64
    import email
    from email import policy
    url, kwargs = net.post_calls[-1]
    assert url == SEND_ENDPOINT
    return email.message_from_bytes(base64.urlsafe_b64decode(kwargs["json"]["raw"]), policy=policy.default)


def test_the_test_email_is_sent_from_the_sender_to_the_owner_only(net):
    result = send_test_email(SETTINGS, REFRESH, ADDRESS, OWNER)
    assert result is sender_check.SENT and result.ok and result.status == "connected"
    assert [c[0] for c in net.post_calls] == [TOKEN_ENDPOINT, SEND_ENDPOINT]
    msg = sent_message(net)
    assert msg["From"].addresses[0].addr_spec == ADDRESS and msg["To"].addresses[0].addr_spec == OWNER
    assert msg["Subject"] == sender_check.TEST_SUBJECT and len(msg.get_all("To")) == 1
    assert msg["Cc"] is None and msg["Bcc"] is None
    body = msg.get_content()
    assert REFRESH not in body and ACCESS not in body and ADDRESS not in body
    assert net.post_calls[1][1]["headers"]["Authorization"] == f"Bearer {ACCESS}"


def test_a_missing_send_scope_sends_nothing(net):
    net.token = Resp(200, {**TOKEN_OK, "scope": "openid email"})
    assert send_test_email(SETTINGS, REFRESH, ADDRESS, OWNER) is sender_check.NO_SEND_PERMISSION
    assert [c[0] for c in net.post_calls] == [TOKEN_ENDPOINT]


@pytest.mark.parametrize("bad", ["", "not-an-address", "a@b.com\nBcc: x@y.com", "a@b.com, c@d.com", None])
def test_an_unsafe_recipient_is_refused_before_anything_is_sent(net, bad):
    assert send_test_email(SETTINGS, REFRESH, ADDRESS, bad) is sender_check.BAD_RECIPIENT
    assert [c[0] for c in net.post_calls] == [TOKEN_ENDPOINT]  # refreshed, but nothing sent


@pytest.mark.parametrize("status, body, kind, new_status", [
    (401, {"error": {"errors": [{"reason": "authError"}]}}, KIND_REVOKED, "needs_reconnect"),
    (403, {"error": {"errors": [{"reason": "insufficientPermissions"}]}}, KIND_REVOKED, "needs_reconnect"),
    (429, {}, KIND_QUOTA, None),
    (403, {"error": {"errors": [{"reason": "dailyLimitExceeded"}]}}, KIND_QUOTA, None),
    (503, {}, KIND_TEMPORARY, None),
    (400, {"error": {"errors": [{"reason": "invalidArgument"}]}}, KIND_PERMANENT, "error"),
])
def test_send_failures_map_like_the_connection_test(net, status, body, kind, new_status):
    net.send = Resp(status, body)
    result = send_test_email(SETTINGS, REFRESH, ADDRESS, OWNER)
    assert result.reason == kind and result.status == new_status and not result.ok


def test_refresh_failures_and_network_trouble_send_nothing(net):
    net.token = Resp(400, {"error": "invalid_grant"})
    assert send_test_email(SETTINGS, REFRESH, ADDRESS, OWNER).reason == KIND_REVOKED
    net.token = requests.exceptions.Timeout(f"slow {REFRESH}")
    assert send_test_email(SETTINGS, REFRESH, ADDRESS, OWNER).reason == KIND_TEMPORARY
    assert all(c[0] == TOKEN_ENDPOINT for c in net.post_calls)


def test_a_timeout_while_sending_is_temporary_and_leaks_nothing(net):
    net.send = requests.exceptions.ReadTimeout(f"slow {ACCESS}")
    result = send_test_email(SETTINGS, REFRESH, ADDRESS, OWNER)
    assert result.reason == KIND_TEMPORARY and ACCESS not in result.message


def test_a_200_without_an_id_still_counts_as_sent(net):
    net.send = Resp(200, {})
    assert send_test_email(SETTINGS, REFRESH, ADDRESS, OWNER).ok


def test_the_new_result_texts_are_fixed_and_safe():
    for r in (sender_check.SENT, sender_check.BAD_RECIPIENT):
        assert 15 <= len(r.message) <= 120 and "@" not in r.message and "token" not in r.message.lower()
