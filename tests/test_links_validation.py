"""Task 4.4.1: request validation for ``/links/send``. No database, no app: the pure function.

Body: ``email`` (required), ``purpose`` (optional, as in ``/otp/send``), ``redirect_url``
(optional, shape only: the allowlist is 4.4.6). Nothing else.
"""
import pytest

from app.api_errors import ApiError
from app.api_validation import (
    DEFAULT_PURPOSE, LINKS_SEND_FIELDS, REDIRECT_URL_MAX_LENGTH, validate_links_send, validate_otp_send,
)

URL = "https://app.example.com/welcome"


def fails(body):
    with pytest.raises(ApiError) as caught:
        validate_links_send(body)
    assert caught.value.code == "validation_error"
    return caught.value.message


def test_a_minimal_body_gets_the_defaults():
    assert validate_links_send({"email": "a@example.com"}) == {
        "email": "a@example.com", "purpose": DEFAULT_PURPOSE, "redirect_url": None}


def test_email_and_purpose_follow_the_otp_send_rules():
    body = {"email": "  Alice+x@Example.COM ", "purpose": "password-reset"}
    got = validate_links_send(body)
    assert {k: got[k] for k in ("email", "purpose")} == validate_otp_send(body)
    assert got["email"] == "alice+x@example.com"
    for bad in ({"email": "nope"}, {"email": 5}, {}, {"email": "a@example.com", "purpose": "Signup"},
                {"email": "a@example.com", "purpose": ""}, {"email": "a@example.com", "purpose": 7}):
        fails(bad)


def test_the_fields_are_exactly_these():
    assert LINKS_SEND_FIELDS == {"email": True, "purpose": False, "redirect_url": False}


@pytest.mark.parametrize("extra", ["code", "token", "project_id", "status", "redirect", "redirectUrl"])
def test_unknown_fields_are_rejected(extra):
    assert "not accepted" in fails({"email": "a@example.com", extra: "x"})


@pytest.mark.parametrize("body", [None, [], "x", 3, [{"email": "a@example.com"}]])
def test_the_body_must_be_an_object(body):
    fails(body)


# ---- redirect_url ------------------------------------------------------------------------------


@pytest.mark.parametrize("url", [
    URL, "https://example.com", "https://example.com/", "https://app.example.com:8443/a/b?x=1&y=2",
    "https://xn--bcher-kva.example/", "https://203.0.113.7/ok", "https://[2001:db8::1]/ok",
    "https://localhost/ok", "https://a.b/" + "x" * 100,
])
def test_a_well_formed_https_url_is_returned_exactly_as_sent(url):
    assert validate_links_send({"email": "a@example.com", "redirect_url": url})["redirect_url"] == url


def test_null_means_no_redirect():
    assert validate_links_send({"email": "a@example.com", "redirect_url": None})["redirect_url"] is None


@pytest.mark.parametrize("url", [
    "http://app.example.com/", "HTTPS://app.example.com/", "Https://app.example.com/",
    "ftp://app.example.com/", "javascript:alert(1)", "//app.example.com/", "/relative/path", "app.example.com",
    "https:/app.example.com", "https:app.example.com", "https://", "https:///path", "https://:443/",
    "https://user@app.example.com/", "https://user:pw@app.example.com/", "https://@app.example.com/",
    "https://app.example.com@evil.example/", "https://app.example.com/a#frag", "https://app.example.com/#",
    "https://app.example.com/a b", "https://app.example.com/\tx", "https://app.example.com/\nx",
    "https://app.example.com/ ", " https://app.example.com/", "https://app.example.com\\@evil.example/",
    "https://app.example.com/a\\b", "https://app.example.com:99999/", "https://app.example.com:abc/",
    "https://bücher.example/", "https://app.example.com/ü", "https://app.example.com/ ",
    "https://app.example.com/\x00", "", "https://" + "a" * REDIRECT_URL_MAX_LENGTH,
])
def test_a_bad_redirect_url_is_rejected(url):
    assert "redirect_url" in fails({"email": "a@example.com", "redirect_url": url})


@pytest.mark.parametrize("value", [5, True, ["https://a.example/"], {"u": "https://a.example/"}])
def test_the_redirect_url_must_be_a_string(value):
    assert "'redirect_url' must be a string" in fails({"email": "a@example.com", "redirect_url": value})


def test_the_length_limit_is_exact():
    base = "https://a.example/"
    ok = base + "x" * (REDIRECT_URL_MAX_LENGTH - len(base))
    assert validate_links_send({"email": "a@example.com", "redirect_url": ok})["redirect_url"] == ok
    fails({"email": "a@example.com", "redirect_url": ok + "x"})


def test_no_message_echoes_what_was_sent():
    secret = "https://user:hunter2-secret@evil.example/#frag"
    assert "hunter2" not in fails({"email": "a@example.com", "redirect_url": secret})
    assert "private.person" not in fails({"email": "private.person@@example.com"})


def test_the_order_is_fields_then_email_then_purpose_then_redirect():
    assert "not accepted" in fails({"email": "bad", "x": 1})
    assert "'email'" in fails({"email": "bad", "purpose": "BAD", "redirect_url": "http://x"})
    assert "'purpose'" in fails({"email": "a@example.com", "purpose": "BAD", "redirect_url": "http://x"})
    assert "'redirect_url'" in fails({"email": "a@example.com", "redirect_url": "http://x"})
