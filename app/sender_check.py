"""Test connection (Task 3.3.4): does a stored sender still work, and is it the right account?

``check_connection`` makes two Google calls and no database call: it trades the refresh
token for an access token (also noticing if the send permission is gone), then asks Google
which verified address that token belongs to and compares it with the saved address.
Nothing is sent and nothing is logged here.

Every result carries a fixed, safe text (``message``) that goes into ``last_error`` and
the flash message, and the status the sender should get:

* works                       -> ``connected``, no error
* revoked, permission gone,
  no address, wrong account   -> ``needs_reconnect`` (reconnecting fixes all of them)
* permanent                   -> ``error`` (our setup or a refused request)
* quota, temporary            -> status left alone (``None``); only the error text is recorded
"""
from dataclasses import dataclass
from typing import Optional

from .gmail import (
    KIND_DESCRIPTIONS,
    KIND_PERMANENT,
    KIND_QUOTA,
    KIND_REVOKED,
    KIND_TEMPORARY,
    GmailError,
    InvalidMessage,
    fetch_account_address,
    refresh_access_token,
    send_email,
)
from .google_oauth import DEFAULT_TIMEOUT_SECONDS, has_send_scope
from .models import SENDER_STATUS_CONNECTED, SENDER_STATUS_ERROR, SENDER_STATUS_NEEDS_RECONNECT

MSG_OK = "The connection works."
MSG_NO_SEND_PERMISSION = "Permission to send email is missing. Reconnect this sender."
MSG_NO_ADDRESS = "Google did not tell EVaaS which Gmail address this is. Reconnect this sender."
MSG_WRONG_ACCOUNT = "The saved connection belongs to a different Gmail address. Reconnect this sender."
MSG_UNREADABLE = "The saved Google access could not be read. Reconnect this sender."
MSG_TEST_SENT = "Test email sent. Check the inbox of your EVaaS account email address."
MSG_BAD_RECIPIENT = "The test email could not be built for your account address."
TEST_SUBJECT = "EVaaS test email"
TEST_BODY = (
    "This is a test email from EVaaS.\n\n"
    "The Gmail sender you tested is connected and can send email. You can ignore this message."
)
MSG_UNEXPECTED = "The test could not be completed. Please try again."


@dataclass(frozen=True)
class ConnectionResult:
    ok: bool
    status: Optional[str]  # the sender's new status, or None to leave it as it is
    message: str  # fixed text: ``last_error`` (when not ok) and the flash message
    reason: str  # short code for logs and tests; never free text


OK = ConnectionResult(True, SENDER_STATUS_CONNECTED, MSG_OK, "ok")
NO_SEND_PERMISSION = ConnectionResult(False, SENDER_STATUS_NEEDS_RECONNECT, MSG_NO_SEND_PERMISSION, "no_send_permission")
NO_ADDRESS = ConnectionResult(False, SENDER_STATUS_NEEDS_RECONNECT, MSG_NO_ADDRESS, "no_address")
WRONG_ACCOUNT = ConnectionResult(False, SENDER_STATUS_NEEDS_RECONNECT, MSG_WRONG_ACCOUNT, "wrong_account")
UNREADABLE = ConnectionResult(False, SENDER_STATUS_NEEDS_RECONNECT, MSG_UNREADABLE, "unreadable")
SETUP_PROBLEM = ConnectionResult(False, SENDER_STATUS_ERROR, KIND_DESCRIPTIONS[KIND_PERMANENT], "setup_problem")
UNEXPECTED = ConnectionResult(False, None, MSG_UNEXPECTED, "unexpected")
SENT = ConnectionResult(True, SENDER_STATUS_CONNECTED, MSG_TEST_SENT, "sent")
BAD_RECIPIENT = ConnectionResult(False, None, MSG_BAD_RECIPIENT, "bad_recipient")

_BY_KIND = {
    KIND_REVOKED: ConnectionResult(False, SENDER_STATUS_NEEDS_RECONNECT, KIND_DESCRIPTIONS[KIND_REVOKED], KIND_REVOKED),
    KIND_PERMANENT: ConnectionResult(False, SENDER_STATUS_ERROR, KIND_DESCRIPTIONS[KIND_PERMANENT], KIND_PERMANENT),
    KIND_QUOTA: ConnectionResult(False, None, KIND_DESCRIPTIONS[KIND_QUOTA], KIND_QUOTA),
    KIND_TEMPORARY: ConnectionResult(False, None, KIND_DESCRIPTIONS[KIND_TEMPORARY], KIND_TEMPORARY),
}


def check_connection(settings, refresh_token, saved_address, *, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Test one stored sender; returns a ``ConnectionResult`` and never raises ``GmailError``.

    ``settings`` is a ``GoogleOAuthSettings``; ``refresh_token`` is the decrypted token (kept
    in this call only); ``saved_address`` is the address stored when the sender was connected.
    """
    try:
        access = refresh_access_token(settings, refresh_token, timeout=timeout)
        # Google reports the token's scopes; if it says so and ``gmail.send`` is not among
        # them, sending cannot work. If it says nothing, the address check below still runs.
        if access.scope is not None and not has_send_scope(access.scope):
            return NO_SEND_PERMISSION
        address = fetch_account_address(access.access_token, timeout=timeout)
    except GmailError as exc:
        return _BY_KIND[exc.kind]
    if address is None:
        return NO_ADDRESS
    if address != str(saved_address).strip().lower():
        return WRONG_ACCOUNT
    return OK


def send_test_email(settings, refresh_token, saved_address, to_address, *, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Send the fixed test message from the sender (``saved_address``) to ``to_address`` (Task 3.3.5).

    Same result type and status rules as ``check_connection``: a refresh or send failure is
    sorted by kind, a token without the send permission needs reconnecting, a sent message
    marks the sender ``connected``. A recipient that cannot be built into a safe message gives
    ``BAD_RECIPIENT`` before anything is sent. Never raises ``GmailError`` or ``InvalidMessage``.
    """
    try:
        access = refresh_access_token(settings, refresh_token, timeout=timeout)
        if access.scope is not None and not has_send_scope(access.scope):
            return NO_SEND_PERMISSION
        send_email(access.access_token, saved_address, to_address, TEST_SUBJECT, TEST_BODY,
                   from_name="EVaaS", timeout=timeout)
    except GmailError as exc:
        return _BY_KIND[exc.kind]
    except InvalidMessage:
        return BAD_RECIPIENT
    return SENT


def send_system_message(settings, refresh_token, saved_address, to_address, subject, text, *,
                        timeout=DEFAULT_TIMEOUT_SECONDS):
    """Send one platform email (Task 3.3.9) from the system sender; returns a ``ConnectionResult``.

    Same sorting of failures as ``send_test_email`` (revoked or send permission gone ->
    ``needs_reconnect``, permanent -> ``error``, quota and temporary leave the status), but the
    subject and body are the caller's and the display name is "EVaaS". A message that cannot be
    built safely (bad recipient, control characters in the subject) gives ``BAD_RECIPIENT`` and
    changes nothing. Never raises ``GmailError`` or ``InvalidMessage``; nothing is logged.
    """
    try:
        access = refresh_access_token(settings, refresh_token, timeout=timeout)
        if access.scope is not None and not has_send_scope(access.scope):
            return NO_SEND_PERMISSION
        send_email(access.access_token, saved_address, to_address, subject, text,
                   from_name="EVaaS", timeout=timeout)
    except GmailError as exc:
        return _BY_KIND[exc.kind]
    except InvalidMessage:
        return BAD_RECIPIENT
    return SENT


def send_project_message(settings, refresh_token, saved_address, to_address, subject, text, *,
                         timeout=DEFAULT_TIMEOUT_SECONDS):
    """Send one email for a customer's project from its own sender (Task 4.1.6); returns a ``ConnectionResult``.

    Same steps and the same sorting of failures as ``send_system_message`` (refresh the token,
    check that ``gmail.send`` is still granted, send): revoked or permission gone ->
    ``needs_reconnect``, permanent -> ``error``, quota and temporary leave the status. The
    differences: no display name is added (the recipient sees the sender's own Gmail address,
    until the templates of Task 5.2 set one), and the caller decides what to do with the
    ``status`` (Task 4.1.6 ignores it; flagging the sender is Task 5.1.4). A message that
    cannot be built safely gives ``BAD_RECIPIENT`` before anything is sent. Never raises
    ``GmailError`` or ``InvalidMessage``; nothing is logged. Kept beside ``send_system_message``
    on purpose so the tested system path is untouched; Task 5.1.2 can merge the two.
    """
    try:
        access = refresh_access_token(settings, refresh_token, timeout=timeout)
        if access.scope is not None and not has_send_scope(access.scope):
            return NO_SEND_PERMISSION
        send_email(access.access_token, saved_address, to_address, subject, text, timeout=timeout)
    except GmailError as exc:
        return _BY_KIND[exc.kind]
    except InvalidMessage:
        return BAD_RECIPIENT
    return SENT
