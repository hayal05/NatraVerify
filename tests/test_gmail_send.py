"""Gmail client: building and sending a message (Task 3.3.3). No database; Google is mocked."""
import base64
import email
import json
from email import policy
from types import SimpleNamespace

import pytest
import requests

from app.gmail import (
    GmailError, InvalidMessage, KIND_PERMANENT, KIND_QUOTA, KIND_REVOKED, KIND_TEMPORARY,
    build_message, encode_message, send_email, send_raw,
)

ACCESS = "ya29.access-token-value"
FROM, TO = "Sender@Gmail.com", "User@Example.com"


class Resp:
    def __init__(self, status=200, body=None, raw=None):
        self.status_code = status
        self.content = raw if raw is not None else json.dumps(body).encode()

    def json(self):
        return json.loads(self.content)


@pytest.fixture
def post(monkeypatch):
    calls = []
    state = {"result": Resp(200, {"id": "18c3f0a1b2", "threadId": "t", "labelIds": ["SENT"]})}

    def fake(url, **kwargs):
        calls.append((url, kwargs))
        if isinstance(state["result"], Exception):
            raise state["result"]
        return state["result"]

    monkeypatch.setattr(requests, "post", fake)
    fake.calls, fake.state = calls, state
    return fake


def parse(raw):
    return email.message_from_bytes(base64.urlsafe_b64decode(raw), policy=policy.default)


# ---- building -------------------------------------------------------------------------------


def test_message_has_exactly_the_expected_headers_and_body():
    msg = parse(encode_message(build_message(FROM, TO, "Your code", "Your code is 123456")))
    assert msg["From"] == "sender@gmail.com" and msg["To"] == "user@example.com" and msg["Subject"] == "Your code"
    assert {k.lower() for k in msg.keys()} == {"from", "to", "subject", "content-type",
                                               "content-transfer-encoding", "mime-version"}
    assert msg.get_content().strip() == "Your code is 123456"


def test_display_name_is_quoted_and_headers_stay_single():
    msg = parse(encode_message(build_message(FROM, TO, "s", "b", from_name='Acme, "Inc" <x@y.z>')))
    assert msg["From"].addresses[0].addr_spec == "sender@gmail.com"
    assert msg["From"].addresses[0].display_name == 'Acme, "Inc" <x@y.z>'
    assert len(msg.get_all("From")) == 1 and msg["Bcc"] is None


def test_unicode_subject_name_and_body_round_trip():
    msg = parse(encode_message(build_message(FROM, TO, "Kód ✓ ኢሜይል", "Здравствуйте ✓", from_name="Zoë")))
    assert msg["Subject"] == "Kód ✓ ኢሜይል" and msg["From"].addresses[0].display_name == "Zoë"
    assert msg.get_content().strip() == "Здравствуйте ✓"


def test_html_alternative():
    msg = parse(encode_message(build_message(FROM, TO, "s", "plain", html="<p>rich</p>")))
    assert msg.get_body(("plain",)).get_content().strip() == "plain"
    assert msg.get_body(("html",)).get_content().strip() == "<p>rich</p>"


def test_encoding_is_url_safe_base64():
    raw = encode_message(build_message(FROM, TO, "s" * 50, "?>>>" * 500))
    assert "+" not in raw and "/" not in raw and raw.isascii()
    assert base64.urlsafe_b64decode(raw).startswith(b"Content-Type") or b"From:" in base64.urlsafe_b64decode(raw)


INJECTIONS = ["x\r\nBcc: evil@example.com", "x\nBcc: evil@example.com", "x\rBcc: evil@example.com",
              "x Bcc: evil@example.com", "x\x00y", "x\x1by", "x\x85y"]


@pytest.mark.parametrize("bad", INJECTIONS)
def test_header_injection_in_subject_is_refused(bad):
    with pytest.raises(InvalidMessage) as exc:
        build_message(FROM, TO, bad, "body")
    assert "evil" not in str(exc.value)


@pytest.mark.parametrize("bad", INJECTIONS)
def test_header_injection_in_name_is_refused(bad):
    with pytest.raises(InvalidMessage):
        build_message(FROM, TO, "s", "b", from_name=bad)


@pytest.mark.parametrize("bad", INJECTIONS + ["a@b.com\r\nBcc: evil@example.com"])
def test_header_injection_in_addresses_is_refused(bad):
    for kwargs in ({"from_address": bad, "to_address": TO}, {"from_address": FROM, "to_address": bad}):
        with pytest.raises(InvalidMessage):
            build_message(subject="s", text="b", **kwargs)


@pytest.mark.parametrize("bad", ["", None, 5, "no-at-sign", "a@b.com, c@d.com", "Name <a@b.com>", "a@b.com;c@d.com",
                                 "a b@c.com", "<a@b.com>", "a@b", "x" * 400 + "@b.com"])
def test_only_one_plain_address_is_accepted(bad):
    with pytest.raises(InvalidMessage):
        build_message(FROM, bad, "s", "b")
    with pytest.raises(InvalidMessage):
        build_message(bad, TO, "s", "b")


def test_body_may_hold_newlines_but_not_other_control_characters():
    msg = parse(encode_message(build_message(FROM, TO, "s", "line1\nline2\r\nline3\tx")))
    assert "line2" in msg.get_content()
    with pytest.raises(InvalidMessage):
        build_message(FROM, TO, "s", "bad\x00body")


def test_a_body_line_that_looks_like_a_header_stays_in_the_body():
    msg = parse(encode_message(build_message(FROM, TO, "s", "hello\n\nBcc: evil@example.com")))
    assert msg["Bcc"] is None and "Bcc: evil@example.com" in msg.get_content()


@pytest.mark.parametrize("kwargs", [{"subject": "s" * 256}, {"text": "b" * 200_001}, {"subject": None},
                                    {"text": None}, {"from_name": "n" * 101}, {"html": 5}])
def test_limits_and_types(kwargs):
    args = {"subject": "s", "text": "b", **kwargs}
    with pytest.raises(InvalidMessage):
        build_message(FROM, TO, args.pop("subject"), args.pop("text"), **args)


# ---- sending --------------------------------------------------------------------------------


def test_send_posts_the_raw_message_with_a_bearer_token_and_returns_the_id(post):
    assert send_email(ACCESS, FROM, TO, "Code", "123456", timeout=7) == "18c3f0a1b2"
    (url, kw), = post.calls
    assert url == "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
    assert kw["headers"]["Authorization"] == f"Bearer {ACCESS}"
    assert kw["timeout"] == (5, 7) and kw["allow_redirects"] is False
    assert set(kw["json"]) == {"raw"} and parse(kw["json"]["raw"])["To"] == "user@example.com"
    assert ACCESS not in json.dumps(kw["json"]) and "data" not in kw


def test_nothing_is_sent_when_the_message_is_invalid(post):
    with pytest.raises(InvalidMessage):
        send_email(ACCESS, FROM, "x\r\nBcc: e@e.com", "s", "b")
    assert post.calls == []


@pytest.mark.parametrize("token,raw", [("", "x"), ("t", ""), (None, "x"), ("t", None)])
def test_send_raw_requires_both_values(post, token, raw):
    with pytest.raises(ValueError):
        send_raw(token, raw)
    assert post.calls == []


@pytest.mark.parametrize("body", [{}, {"threadId": "t"}, {"id": ""}, {"id": 5}, [], "x"])
def test_a_200_without_a_usable_id_still_counts_as_accepted(post, body):
    post.state["result"] = Resp(200, body)
    assert send_raw(ACCESS, "cmF3") is None


def test_a_200_with_a_non_json_body_is_accepted_too(post):
    post.state["result"] = Resp(200, raw=b"<html>")
    assert send_raw(ACCESS, "cmF3") is None


def fail(post, status, body=None, raw=None):
    post.state["result"] = Resp(status, body, raw)
    with pytest.raises(GmailError) as exc:
        send_raw(ACCESS, "cmF3")
    return exc.value


def test_errors_are_classified_without_google_text(post):
    body = {"error": {"code": 403, "message": f"leaky {ACCESS}", "errors": [{"reason": "dailyLimitExceeded"}]}}
    err = fail(post, 403, body)
    assert err.kind == KIND_QUOTA and err.google_error == "dailyLimitExceeded"
    assert ACCESS not in str(err) and "leaky" not in str(err)
    assert fail(post, 401, {"error": {"status": "UNAUTHENTICATED"}}).kind == KIND_REVOKED
    assert fail(post, 403, {"error": {"errors": [{"reason": "insufficientPermissions"}]}}).kind == KIND_REVOKED
    assert fail(post, 503, {}).kind == KIND_TEMPORARY
    assert fail(post, 400, {"error": {"errors": [{"reason": "invalidArgument"}]}}).kind == KIND_PERMANENT
    assert fail(post, 400, raw=b"<html>").kind == KIND_PERMANENT
    assert fail(post, 429, {}).kind == KIND_QUOTA


@pytest.mark.parametrize("exc", [requests.Timeout("t " + ACCESS), requests.ConnectionError("c"),
                                 requests.exceptions.SSLError("s")])
def test_network_failures_are_temporary_and_leak_nothing(post, exc):
    post.state["result"] = exc
    with pytest.raises(GmailError) as err:
        send_raw(ACCESS, "cmF3")
    assert err.value.kind == KIND_TEMPORARY and ACCESS not in str(err.value) and err.value.__cause__ is None
