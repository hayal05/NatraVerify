"""Scope and connected-address checks (Task 3.1.7). No database, no network."""
import json
import logging
import math

import pytest
from google_helpers import CLIENT_ID, DROP, GOOD_SCOPE, SEND_SCOPE, b64, good_claims, make_id_token

from app.google_config import GoogleOAuthSettings
from app.google_oauth import (
    KIND_BAD_RESPONSE,
    KIND_MISSING_SCOPE,
    KIND_NO_ADDRESS,
    ConnectedAccount,
    GoogleOAuthError,
    TokenResponse,
    connected_address,
    granted_scopes,
    has_send_scope,
    verify_connection,
)

SETTINGS = GoogleOAuthSettings(
    client_id=CLIENT_ID, client_secret="GOCSPX-super-secret-value",
    redirect_uri="https://evaas.onrender.com/oauth/google/callback",
)
REFRESH, ACCESS = "1//0g-refresh-token-value", "ya29.access-token-value"


def tokens(scope=GOOD_SCOPE, id_token=None):
    return TokenResponse(REFRESH, ACCESS, scope, make_id_token() if id_token is None else id_token, 3599)


def kind_of(call, *args, **kwargs):
    with pytest.raises(GoogleOAuthError) as info:
        call(*args, **kwargs)
    return info.value


# ---- the granted scope ------------------------------------------------------------


def test_the_send_scope_is_found_as_a_whole_item():
    assert has_send_scope(GOOD_SCOPE)
    assert has_send_scope(SEND_SCOPE)
    assert has_send_scope(f"openid  {SEND_SCOPE}\n")  # any whitespace separates
    assert granted_scopes(GOOD_SCOPE) == {"openid", SEND_SCOPE, "https://www.googleapis.com/auth/userinfo.email"}


@pytest.mark.parametrize("scope", [
    "", "   ", None, 5, [SEND_SCOPE], {SEND_SCOPE: 1}, True,
    "openid email",                                           # the person unticked sending
    "openid https://www.googleapis.com/auth/userinfo.email",
    SEND_SCOPE + ".extra",                                    # longer item that starts with it
    SEND_SCOPE[:-1],                                          # shorter item
    SEND_SCOPE.upper(),                                       # scopes are case-sensitive
    "https://www.googleapis.com/auth/gmail.readonly",         # another Gmail scope is not sending
    "https://mail.google.com/",
    f"x{SEND_SCOPE}",                                         # contained but not an item
    f"https://evil.example/?next={SEND_SCOPE}",
])
def test_anything_else_is_not_the_send_scope(scope):
    assert not has_send_scope(scope)


# ---- the address in the id_token --------------------------------------------------


def test_a_good_token_gives_the_address():
    assert connected_address(SETTINGS, make_id_token()) == "sender@gmail.com"


def test_the_address_is_lowercased_and_trimmed():
    assert connected_address(SETTINGS, make_id_token(email="  Sender.Name+Tag@GMail.com ")) == "sender.name+tag@gmail.com"


def test_other_domains_are_fine_for_workspace_accounts():
    assert connected_address(SETTINGS, make_id_token(email="ops@company.example")) == "ops@company.example"


@pytest.mark.parametrize("issuer", ["https://accounts.google.com", "accounts.google.com"])
def test_both_google_issuer_spellings_are_accepted(issuer):
    assert connected_address(SETTINGS, make_id_token(iss=issuer)) == "sender@gmail.com"


def test_the_string_true_is_accepted_for_email_verified():
    assert connected_address(SETTINGS, make_id_token(email_verified="true")) == "sender@gmail.com"


def test_the_expiry_is_checked_against_the_clock():
    token = make_id_token(exp=1000)
    assert connected_address(SETTINGS, token, now=999) == "sender@gmail.com"
    assert kind_of(connected_address, SETTINGS, token, now=1000).kind == KIND_BAD_RESPONSE  # not after exp
    assert kind_of(connected_address, SETTINGS, token, now=5000).kind == KIND_BAD_RESPONSE


@pytest.mark.parametrize("claims", [
    {"iss": "https://evil.example"}, {"iss": "https://accounts.google.com.evil.example"},
    {"iss": "http://accounts.google.com"}, {"iss": DROP}, {"iss": None}, {"iss": 5},
    {"iss": ["https://accounts.google.com"]}, {"iss": {"a": 1}},
    {"aud": "someone-elses-client.apps.googleusercontent.com"}, {"aud": CLIENT_ID + "x"},
    {"aud": CLIENT_ID.upper()}, {"aud": DROP}, {"aud": None}, {"aud": 5},
    {"aud": [CLIENT_ID]}, {"aud": [CLIENT_ID, "other"]},      # lists are refused outright
    {"exp": DROP}, {"exp": None}, {"exp": "9999999999"}, {"exp": True}, {"exp": [1]},
    {"exp": 0}, {"exp": -1}, {"exp": 1},
    {"exp": float("nan")}, {"exp": float("-inf")},
])
def test_a_token_for_another_issuer_or_client_or_expired_is_refused(claims):
    exc = kind_of(connected_address, SETTINGS, make_id_token(**claims))
    assert exc.kind == KIND_BAD_RESPONSE


def test_an_exp_of_infinity_is_refused():
    assert kind_of(connected_address, SETTINGS, make_id_token(exp=float("inf"))).kind == KIND_BAD_RESPONSE


@pytest.mark.parametrize("claims", [
    {"email": DROP}, {"email": None}, {"email": ""}, {"email": "   "}, {"email": 5}, {"email": ["a@b.co"]},
    {"email": {"a": "b"}}, {"email": "not-an-address"}, {"email": "a@b"}, {"email": "a b@gmail.com"},
    {"email": "a@gmail.com\r\nBcc: victim@example.com"}, {"email": "<script>@gmail.com"},
    {"email": "a" * 250 + "@gmail.com"},
    {"email_verified": False}, {"email_verified": DROP}, {"email_verified": None},
    {"email_verified": "false"}, {"email_verified": "True"}, {"email_verified": "yes"},
    {"email_verified": 1}, {"email_verified": [True]}, {"email_verified": {"a": 1}},  # 1 == True in Python
])
def test_no_usable_verified_address_is_no_address(claims):
    assert kind_of(connected_address, SETTINGS, make_id_token(**claims)).kind == KIND_NO_ADDRESS


@pytest.mark.parametrize("id_token", [None, "", 5, ["x"], {"a": 1}, b"bytes"])
def test_a_missing_id_token_is_no_address(id_token):
    # Without the ``email`` permission Google sends no usable id_token at all.
    assert kind_of(connected_address, SETTINGS, id_token).kind == KIND_NO_ADDRESS


def sign(payload):
    return f"{b64({'alg': 'RS256'})}.{payload}.{b64(b'sig')}"


@pytest.mark.parametrize("id_token", [
    "a",                                  # no dots
    "a.b",                                # two parts
    "a.b.c.d",                            # four parts
    "...", "..",                          # empty parts
    "!!!.@@@.###",                        # not base64url
    "eyJhbGciOi.header.payload",          # base64 characters, but the payload is not JSON
    sign("not base64 at all"),
    sign(b64(b"\xff\xfe\xfd")),           # not UTF-8
    sign(b64(b"not json")),
    sign(b64(b"[1, 2, 3]")),              # JSON, but not an object
    sign(b64(b"\"a string\"")), sign(b64(b"123")), sign(b64(b"null")),
    sign(b64(b"{\"iss\": ")),             # truncated JSON
    sign(b64(b"[" * 5000 + b"]" * 5000)),  # deep nesting: RecursionError on some Python versions
    "x" * 20000,                          # over the size cap
    make_id_token()[:-2] + "!!",          # damaged third part: only the first two are decoded
])
def test_a_malformed_token_is_a_bad_response_and_never_raises_anything_else(id_token):
    try:
        result = connected_address(SETTINGS, id_token)
    except GoogleOAuthError as exc:
        assert exc.kind in (KIND_BAD_RESPONSE, KIND_NO_ADDRESS)
    else:  # only the case where just the signature part was damaged may succeed
        assert id_token == make_id_token()[:-2] + "!!" and result == "sender@gmail.com"


def test_a_parser_recursion_error_is_a_bad_response_not_a_crash(monkeypatch):
    # Python 3.12 parses deep nesting; older versions raise RecursionError. Force it.
    def deep(raw):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(json, "loads", deep)
    assert kind_of(connected_address, SETTINGS, make_id_token()).kind == KIND_BAD_RESPONSE


def test_the_payload_may_omit_base64_padding_or_include_it():
    raw = json.dumps(good_claims()).encode()
    import base64
    padded = base64.urlsafe_b64encode(raw).decode()
    token = f"{b64({'alg': 'x'})}.{padded}.{b64(b'sig')}"
    assert connected_address(SETTINGS, token) == "sender@gmail.com"
    assert connected_address(SETTINGS, make_id_token()) == "sender@gmail.com"


def test_the_signature_is_not_checked_on_purpose():
    # Documented: the token came straight from Google's token endpoint over TLS.
    assert connected_address(SETTINGS, make_id_token()[:-8] + "AAAAAAAA") == "sender@gmail.com"


def test_errors_never_contain_the_token_or_the_address():
    for id_token in (make_id_token(aud="other"), make_id_token(email_verified=False), "junk.junk.junk"):
        exc = kind_of(connected_address, SETTINGS, id_token)
        text = f"{exc} {exc!r} {exc.args} {exc.google_error}"
        assert id_token not in text and "sender@gmail.com" not in text and CLIENT_ID not in text


def test_nothing_is_logged(caplog):
    caplog.set_level(logging.DEBUG)
    connected_address(SETTINGS, make_id_token())
    kind_of(connected_address, SETTINGS, make_id_token(aud="other"))
    assert caplog.text == ""


# ---- both checks together ---------------------------------------------------------


def test_a_good_connection_is_verified():
    account = verify_connection(SETTINGS, tokens())
    assert isinstance(account, ConnectedAccount)
    assert account.address == "sender@gmail.com"
    assert account.tokens.refresh_token == REFRESH


def test_the_account_repr_has_no_tokens_and_it_is_frozen():
    account = verify_connection(SETTINGS, tokens())
    for text in (repr(account), str(account)):
        assert REFRESH not in text and ACCESS not in text and account.tokens.id_token not in text
    with pytest.raises(Exception):
        account.address = "x@y.co"


def test_the_send_scope_is_required_even_when_everything_else_is_fine():
    exc = kind_of(verify_connection, SETTINGS, tokens(scope="openid https://www.googleapis.com/auth/userinfo.email"))
    assert exc.kind == KIND_MISSING_SCOPE


def test_an_empty_scope_cannot_be_verified_and_fails():
    assert kind_of(verify_connection, SETTINGS, tokens(scope="")).kind == KIND_MISSING_SCOPE


def test_the_scope_is_checked_before_the_address():
    broken = make_id_token(aud="other")
    assert kind_of(verify_connection, SETTINGS, tokens(scope="openid", id_token=broken)).kind == KIND_MISSING_SCOPE
    assert kind_of(verify_connection, SETTINGS, tokens(id_token=broken)).kind == KIND_BAD_RESPONSE


def test_the_email_permission_unticked_means_no_address():
    # Google then sends no id_token with an email, or no id_token at all.
    assert kind_of(verify_connection, SETTINGS, TokenResponse(REFRESH, ACCESS, SEND_SCOPE, None)).kind == KIND_NO_ADDRESS
    no_email = make_id_token(email=DROP, email_verified=DROP)
    assert kind_of(verify_connection, SETTINGS, tokens(id_token=no_email)).kind == KIND_NO_ADDRESS


def test_now_can_be_passed_through():
    token = make_id_token(exp=1000)
    assert verify_connection(SETTINGS, tokens(id_token=token), now=10).address == "sender@gmail.com"
    assert kind_of(verify_connection, SETTINGS, tokens(id_token=token), now=2000).kind == KIND_BAD_RESPONSE


def test_the_exp_nan_helper_really_makes_nan():
    # Guards the NaN case above: json must carry it for the test to mean anything.
    assert math.isnan(json.loads(json.dumps({"x": float("nan")}))["x"])
