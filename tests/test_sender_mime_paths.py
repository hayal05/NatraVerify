"""MIME safety on every real send path (Task 3.3.10), without a database.

Whatever path builds the mail (test email, platform email), the raw message Google receives
must have exactly one From, To and Subject, no extra header (Bcc, Cc, Reply-To...), and
attacker-controlled text may never create a header or a second recipient.
"""
import base64
import email
import json

import pytest
import requests

from app.gmail import SEND_ENDPOINT
from app.google_config import GoogleOAuthSettings
from app.google_oauth import GMAIL_SEND_SCOPE
from app.sender_check import send_system_message, send_test_email

SETTINGS = GoogleOAuthSettings(client_id="1234-abc.apps.googleusercontent.com", client_secret="GOCSPX-x",
                               redirect_uri="https://evaas.onrender.com/oauth/google/callback")
ALLOWED = {"from", "to", "subject", "mime-version", "content-type", "content-transfer-encoding"}
ATTACKS = [
    "x\r\nBcc: evil@example.com", "x\nBcc: evil@example.com", "x\rBcc: evil@example.com",
    "x Bcc: evil@example.com", "x Bcc: evil@example.com", "x\x00y", "x\x0bBcc: e@e.com",
    "x\x85Bcc: e@e.com",
]


class Resp:
    def __init__(self, status=200, body=None):
        self.status_code, self.content = status, json.dumps(body or {}).encode()

    def json(self):
        return json.loads(self.content)


@pytest.fixture
def raw_messages(monkeypatch):
    sent = []

    def post(url, **kwargs):
        if url == SEND_ENDPOINT:
            sent.append(email.message_from_bytes(base64.urlsafe_b64decode(kwargs["json"]["raw"] + "==")))
            return Resp(200, {"id": "m1"})
        return Resp(200, {"access_token": "ya29.a", "token_type": "Bearer", "expires_in": 3599,
                          "scope": GMAIL_SEND_SCOPE})

    monkeypatch.setattr(requests, "post", post)
    return sent


def check_clean(message, to):
    assert {k.lower() for k in message.keys()} <= ALLOWED
    for header in ("From", "To", "Subject"):
        assert len(message.get_all(header)) == 1
    assert message["To"] == to
    assert message.get_all("Bcc") is None and message.get_all("Cc") is None


def test_platform_email_headers_are_exactly_the_expected_ones(raw_messages):
    result = send_system_message(SETTINGS, "r", "platform@gmail.com", "alice@example.com", "Hello", "Body\nline 2")
    assert result.ok
    (message,) = raw_messages
    check_clean(message, "alice@example.com")


def test_test_email_headers_are_exactly_the_expected_ones(raw_messages):
    assert send_test_email(SETTINGS, "r", "a@gmail.com", "owner@example.com").ok
    check_clean(raw_messages[0], "owner@example.com")


@pytest.mark.parametrize("attack", ATTACKS)
def test_attacks_in_the_subject_never_reach_google(raw_messages, attack):
    result = send_system_message(SETTINGS, "r", "platform@gmail.com", "alice@example.com", attack, "b")
    assert not result.ok and result.reason == "bad_recipient" and raw_messages == []


@pytest.mark.parametrize("attack", ATTACKS + ["a@b.com,evil@example.com", "a@b.com evil@example.com",
                                              "Alice <a@b.com>", "a@b.com>\r\nBcc: e@e.com"])
@pytest.mark.parametrize("path", ["platform", "test"])
def test_attacks_in_the_recipient_never_reach_google(raw_messages, attack, path):
    if path == "platform":
        result = send_system_message(SETTINGS, "r", "platform@gmail.com", f"alice{attack}@example.com", "s", "b")
        result2 = send_system_message(SETTINGS, "r", "platform@gmail.com", attack, "s", "b")
    else:
        result = send_test_email(SETTINGS, "r", "a@gmail.com", f"owner{attack}@example.com")
        result2 = send_test_email(SETTINGS, "r", "a@gmail.com", attack)
    assert not result.ok and not result2.ok and raw_messages == []


def test_header_lookalike_lines_in_the_body_stay_in_the_body(raw_messages):
    body = "Hi\n\nBcc: evil@example.com\nSubject: forged\n"
    send_system_message(SETTINGS, "r", "platform@gmail.com", "alice@example.com", "Hello", body)
    (message,) = raw_messages
    check_clean(message, "alice@example.com")
    assert message["Subject"] == "Hello" and "Bcc: evil@example.com" in message.get_payload(decode=True).decode()


def test_the_connected_address_cannot_be_used_to_inject(raw_messages):
    result = send_system_message(SETTINGS, "r", "platform@gmail.com\r\nBcc: e@e.com", "alice@example.com", "s", "b")
    assert not result.ok and raw_messages == []
