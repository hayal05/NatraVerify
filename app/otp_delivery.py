"""Sending an OTP through the project's primary sender (Tasks 4.1.6 and 4.1.7).

Before anything is saved, ``primary_sender_problem`` (4.1.7) tells the endpoint whether the
project has a primary sender it can use at all. No sender, or one that needs reconnecting, is
the customer's to fix: the endpoint answers ``409 no_sender_connected`` and creates no row (a
code that could never be sent is not worth a record). Only these two cases count; a stored
token that cannot be read or missing Google settings are our side and stay ``delivery_failed``.
The same two reasons found *during* delivery (the sender was removed or flagged between the
check and the send) are the same answer: ``DeliveryResult.sender_missing``.

``deliver_otp`` runs **after** ``create_otp_verification`` has committed the ``pending`` row
(Task 4.1.5), so a crash or timeout while Gmail is being called can leave a pending row nobody
was mailed (harmless: it expires) but never a mailed code the database does not know.

Steps, in this order:

1. Read the project's ``primary`` sender (address, encrypted token, status) and end that
   database transaction at once, so no connection is held open during the slow Google calls.
2. Decide whether it can be tried: no sender, a sender that needs reconnecting, missing Google
   settings, or a stored token that cannot be decrypted all fail here, with no call to Google.
3. Refresh the access token and send the default plain message (``send_project_message``).
4. Record the outcome with one conditional ``UPDATE ... WHERE status = 'pending'``:
   ``sent`` (with ``last_sent_at`` and ``sender_slot_used = 'primary'``) only after Gmail
   accepted the message, otherwise ``failed``. The condition means a row that changed in the
   meantime is never overwritten.

What this task deliberately does not do (so each stays one reviewable change): no backup
sender and no retry (Task 5.1), no distinct ``no_sender_connected`` answer (4.1.7), no
idempotency (4.1.8), no templates (5.2), no change to the sender's status or ``last_error``
after a failure (5.1.4: the dashboard flag), no delivery log (5.3).

Failures are reported as short codes (``DeliveryResult.reason``). They go to the log with the
project id only, never with the code, the address, a token or anything Google said. The API
client sees the one generic ``delivery_failed`` error (or ``internal_error`` when the fault is
ours); the reason is not exposed.
"""
import logging
from dataclasses import dataclass

from flask import current_app
from sqlalchemy import func, select, update
from sqlalchemy.exc import SQLAlchemyError

from .crypto import TokenCryptoNotConfigured, TokenDecryptionError, decrypt_token
from .extensions import db
from .google_config import google_status
from .google_oauth import DEFAULT_TIMEOUT_SECONDS
from .models import (
    SENDER_STATUS_NEEDS_RECONNECT,
    VERIFICATION_STATUS_FAILED,
    VERIFICATION_STATUS_PENDING,
    VERIFICATION_STATUS_SENT,
    EmailSender,
    Verification,
)
from .sender_check import send_project_message

_log = logging.getLogger(__name__)

PRIMARY_SLOT = "primary"
SUBJECT = "Your verification code"
LINK_SUBJECT = "Verify your email address"


def otp_message_text(code, expiry_minutes):
    """The default plain-text body (customer templates come with Task 5.2).

    Fixed wording around the code and the expiry only. The project's ``purpose`` is free text
    chosen by the customer's program and is deliberately not put into the email.
    """
    unit = "minute" if expiry_minutes == 1 else "minutes"
    return (
        f"Your verification code is {code}.\n\n"
        f"It expires in {expiry_minutes} {unit}. If you did not request it, you can ignore this email.\n"
    )


def link_message_text(link, expiry_minutes):
    """The default plain-text body of a verification-link mail (customer templates: Task 5.2).

    Fixed wording around the link and the expiry only; the project's ``purpose`` is free text
    from the customer's program and is not put into the email.
    """
    unit = "minute" if expiry_minutes == 1 else "minutes"
    return (
        f"Open this link to verify your email address:\n\n{link}\n\n"
        f"It expires in {expiry_minutes} {unit}. If you did not request it, you can ignore this email.\n"
    )


@dataclass(frozen=True)
class DeliveryResult:
    """``ok`` only when Gmail accepted the message and the row was marked ``sent``.

    ``reason`` is ``"sent"`` or a short code (``no_sender``, ``needs_reconnect``,
    ``not_configured``, ``unreadable``, a Gmail kind such as ``revoked`` / ``quota`` /
    ``temporary`` / ``permanent``, ``no_send_permission``, ``bad_recipient``, or, for our own
    faults, ``database``, ``unexpected``, ``not_recorded``). ``internal`` is true when the
    fault is ours rather than the sender's or Google's; the API then answers ``internal_error``.
    """

    ok: bool
    reason: str
    internal: bool = False

    @property
    def sender_missing(self):
        """The project has no primary sender it can use (the customer must connect or reconnect one)."""
        return self.reason in SENDER_MISSING_REASONS


SENDER_MISSING_REASONS = ("no_sender", "needs_reconnect")


class SenderReadError(Exception):
    """The sender could not be read from the database. Fixed text: no SQL, no values."""

    def __init__(self):
        super().__init__("The sender could not be read.")


def _fail(reason, *, internal=False):
    return DeliveryResult(False, reason, internal)


def deliver_otp(project_id, recipient, otp, expiry_minutes):
    """Mail ``otp`` to ``recipient`` from ``project_id``'s primary sender and record the result.

    ``otp`` is the ``NewOtp`` from ``create_otp_verification`` (its row is already committed
    as ``pending``). ``project_id`` and ``expiry_minutes`` are plain values read by the caller
    before that commit, because a commit expires ORM objects and re-reading one here could
    fail if the project was deleted meanwhile. Never raises for a Google, network or database
    problem; returns a ``DeliveryResult``.
    """
    return _deliver(project_id, recipient, otp.verification_id, SUBJECT,
                    otp_message_text(otp.code, expiry_minutes))


def deliver_link(project_id, recipient, link, expiry_minutes):
    """Mail the verification link of ``link`` (a ``NewLink``) the same way (Task 4.4.3).

    Same steps, same recording (``pending`` to ``sent`` / ``failed``), same failure codes and
    the same promise: never raises, and nothing secret (the link, the token) is logged.
    """
    return _deliver(project_id, recipient, link.verification_id, LINK_SUBJECT,
                    link_message_text(link.url, expiry_minutes))


def _deliver(project_id, recipient, verification_id, subject, text):
    result = _send(project_id, recipient, subject, text)
    if result.ok:
        if not _record(verification_id, project_id, VERIFICATION_STATUS_SENT):
            # Gmail accepted the mail but the row is not marked ``sent``, so that code or link
            # could not be used. Our fault, and the client must not be told it worked.
            result = _fail("not_recorded", internal=True)
    else:
        _record(verification_id, project_id, VERIFICATION_STATUS_FAILED)  # best effort
    if not result.ok:
        _log.warning("Verification email not sent for project %s: %s", project_id, result.reason)
    return result


def _read_primary_sender(project_id, *, keep_transaction=False):
    """The primary sender's ``(address, encrypted token, status)`` or None. Ends its transaction at
    once (no connection is held while Google is called later), unless ``keep_transaction`` is set
    (Task 4.3.4: the resend check runs under a row lock that must stay held). Raises ``SenderReadError``."""
    try:
        sender = db.session.execute(
            select(EmailSender.gmail_address, EmailSender.encrypted_refresh_token, EmailSender.status)
            .where(EmailSender.project_id == project_id, EmailSender.slot == PRIMARY_SLOT)
        ).first()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Reading the sender for project %s failed (%s)", project_id, type(exc).__name__)
        raise SenderReadError() from None
    if not keep_transaction:
        db.session.rollback()
    return sender


def primary_sender_problem(project_id, *, keep_transaction=False):
    """``None`` if the project has a primary sender worth trying, else ``"no_sender"`` or
    ``"needs_reconnect"`` (Task 4.1.7). Reads only; raises ``SenderReadError`` if the database fails.

    ``keep_transaction=True`` leaves the caller's transaction (and any row lock in it) open; the
    caller must end it. A failed read still rolls back."""
    sender = _read_primary_sender(project_id, keep_transaction=keep_transaction)
    if sender is None:
        return "no_sender"
    if sender[2] == SENDER_STATUS_NEEDS_RECONNECT:
        return "needs_reconnect"
    return None


def _send(project_id, recipient, subject, text):
    """Steps 1 to 3. Touches no verification row."""
    try:
        sender = _read_primary_sender(project_id)
    except SenderReadError:
        return _fail("database", internal=True)

    if sender is None:
        return _fail("no_sender")
    address, encrypted_token, status = sender
    if status == SENDER_STATUS_NEEDS_RECONNECT:
        return _fail("needs_reconnect")  # known to be unusable: do not call Google with it
    google = google_status()
    if not google.ok:
        return _fail("not_configured")
    try:
        refresh = decrypt_token(encrypted_token)
    except TokenDecryptionError:
        return _fail("unreadable")
    except TokenCryptoNotConfigured:
        return _fail("not_configured")
    try:
        sent = send_project_message(
            google.settings, refresh, address, recipient, subject, text,
            timeout=current_app.config.get("GOOGLE_HTTP_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS),
        )
    except Exception as exc:  # a bug must leave a ``failed`` row, not a stuck ``pending`` one; class name only
        _log.error("Sending for project %s failed unexpectedly (%s)", project_id, type(exc).__name__)
        return _fail("unexpected", internal=True)
    finally:
        del refresh
    return DeliveryResult(sent.ok, sent.reason)


def _record(verification_id, project_id, status):
    """Step 4: move the row from ``pending`` to ``status``. True if exactly one row changed."""
    values = {"status": status}
    if status == VERIFICATION_STATUS_SENT:
        values.update(last_sent_at=func.now(), sender_slot_used=PRIMARY_SLOT)
    try:
        changed = db.session.execute(
            update(Verification)
            .where(
                Verification.id == verification_id,
                Verification.project_id == project_id,
                Verification.status == VERIFICATION_STATUS_PENDING,
            )
            .values(**values)
        ).rowcount
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Saving the delivery result for project %s failed (%s)", project_id, type(exc).__name__)
        return False
    return changed == 1
