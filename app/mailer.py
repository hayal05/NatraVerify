"""Platform (system) email sender: the interface password reset depends on.

The ``gmail`` backend (Task 3.3.9) sends through the admin-connected system sender
(``system_senders``, Task 3.3.8); the others are stubs for development and tests. Callers use
`send_system_email` and never touch a backend directly.
"""
import logging

from flask import current_app

log = logging.getLogger(__name__)


class SystemMailer:
    """Interface: deliver one plain-text email. Raise on failure."""

    def send(self, to, subject, body):
        raise NotImplementedError


class DisabledMailer(SystemMailer):
    """Default. Sends nothing and logs no message content (bodies hold secrets)."""

    def send(self, to, subject, body):
        log.warning("System email not sent: SYSTEM_MAIL_BACKEND is 'disabled'")


class ConsoleMailer(SystemMailer):
    """Local development only: prints the whole message, including links."""

    def send(self, to, subject, body):
        print(f"\n--- system email to {to} ---\nSubject: {subject}\n\n{body}\n---", flush=True)


class MemoryMailer(SystemMailer):
    """Tests: keeps messages in `outbox`."""

    def __init__(self):
        self.outbox = []

    def send(self, to, subject, body):
        self.outbox.append({"to": to, "subject": subject, "body": body})


class SystemMailError(Exception):
    """A platform email could not be sent. The text is fixed; ``reason`` is a short code
    (``no_sender``, ``needs_reconnect``, ``not_configured``, ``unreadable``, or a Gmail
    failure kind such as ``revoked`` or ``temporary``). Never carries Google text, an
    address, a token or the message."""

    def __init__(self, reason):
        super().__init__(f"System email not sent ({reason})")
        self.reason = reason


class GmailMailer(SystemMailer):
    """Sends through the platform's Gmail account (the system sender).

    Order: read the sender row on a short separate connection (no transaction of the caller's
    session is touched or held open during the slow Google calls); decrypt the token in memory;
    refresh and send; then record what happened with one conditional UPDATE that applies only
    if the stored token is still the one used. A failure is raised as ``SystemMailError`` with
    a fixed text (the password-reset flow catches it and keeps its uniform answer). Status
    rules are those of Task 3.3.4: revoked or send permission gone -> ``needs_reconnect``,
    permanent -> ``error``, quota and temporary leave the status and only record
    ``last_error``. A success clears a stale error and restores ``connected``; a success on an
    already clean sender writes nothing (no database write per email). A sender marked
    ``needs_reconnect`` is not tried again until an admin reconnects it. No address, token or
    message text is logged.
    """

    def send(self, to, subject, body):
        from .google_config import google_status
        from .sender_check import send_system_message
        from .crypto import TokenCryptoNotConfigured, TokenDecryptionError, decrypt_token
        from .models import SENDER_STATUS_NEEDS_RECONNECT

        sender = self._load_sender()
        if sender is None:
            raise self._fail("no_sender")
        if sender["status"] == SENDER_STATUS_NEEDS_RECONNECT:
            raise self._fail("needs_reconnect")
        google = google_status()
        if not google.ok:
            raise self._fail("not_configured")
        try:
            refresh = decrypt_token(sender["encrypted_token"])
        except TokenDecryptionError:
            self._record(sender, "needs_reconnect", MSG_UNREADABLE_SENDER)
            raise self._fail("unreadable") from None
        except TokenCryptoNotConfigured:
            raise self._fail("not_configured") from None
        try:
            result = send_system_message(
                google.settings, refresh, sender["address"], to, subject, body,
                timeout=current_app.config.get("GOOGLE_HTTP_TIMEOUT_SECONDS", 10),
            )
        finally:
            del refresh
        if result.ok:
            if sender["status"] != "connected" or sender["last_error"]:
                self._record(sender, "connected", None)
            return
        if result.reason != "bad_recipient":  # the message was at fault, not the sender
            self._record(sender, result.status, result.message)
        raise self._fail(result.reason)

    @staticmethod
    def _fail(reason):
        log.warning("System email not sent: %s", reason)
        return SystemMailError(reason)

    @staticmethod
    def _load_sender():
        """The system sender's fields as a dict (or None), read on a short separate connection."""
        from sqlalchemy import select

        from .extensions import db
        from .models import SystemSender

        with db.engine.connect() as conn:
            row = conn.execute(
                select(
                    SystemSender.encrypted_refresh_token, SystemSender.gmail_address,
                    SystemSender.status, SystemSender.last_error,
                ).where(SystemSender.id == SystemSender.SINGLETON_ID)
            ).first()
        if row is None:
            return None
        return {"encrypted_token": row[0], "address": row[1], "status": row[2], "last_error": row[3]}

    @staticmethod
    def _record(sender, status, error):
        """Conditional UPDATE on its own transaction; a failure is logged (class name) and ignored."""
        from sqlalchemy import update
        from sqlalchemy.exc import SQLAlchemyError

        from .extensions import db
        from .models import SystemSender

        values = {"last_error": error}
        if status is not None:
            values["status"] = status
        try:
            with db.engine.begin() as conn:
                conn.execute(
                    update(SystemSender)
                    .where(
                        SystemSender.id == SystemSender.SINGLETON_ID,
                        SystemSender.encrypted_refresh_token == sender["encrypted_token"],
                    )
                    .values(**values)
                )
        except SQLAlchemyError as exc:
            log.error("System sender status could not be saved (%s)", type(exc).__name__)


MSG_UNREADABLE_SENDER = "The saved Google access could not be read. Reconnect this sender."

_BACKENDS = {
    "disabled": DisabledMailer, "console": ConsoleMailer, "memory": MemoryMailer, "gmail": GmailMailer,
}


def build_mailer(name):
    try:
        return _BACKENDS[name]()
    except KeyError:
        raise RuntimeError(
            f"Unknown SYSTEM_MAIL_BACKEND {name!r}; expected one of {sorted(_BACKENDS)}"
        ) from None


def send_system_email(to, subject, body):
    current_app.extensions["system_mailer"].send(to, subject, body)
