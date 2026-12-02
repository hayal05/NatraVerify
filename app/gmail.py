"""Gmail client, part 1 (Task 3.3.2): a fresh access token from a stored refresh token,
and one place that sorts Google's failures into four kinds.

Kinds (what the caller should do):

* ``revoked``   the person removed access, the token expired or the permission is gone.
                Retrying cannot help; the sender needs reconnecting (``needs_reconnect``).
* ``quota``     Google is limiting this account (daily or rate limit). Try the backup
                sender; the primary may work again later.
* ``temporary`` network failure, timeout or a 5xx. Worth a retry or the backup sender.
* ``permanent`` the request or our own Google setup is wrong (bad client, bad request,
                missing API). Retrying cannot help and the person cannot fix it.

Nothing here logs, and no exception carries a token, a response body or Google's message
text: callers get a ``kind`` and, for a rejection, one of a short list of Google's own
error codes. Task 3.3.3 (sending) and Task 5.1 (retries and fallback) reuse
``classify_api_response``.
"""
import base64
import unicodedata
from dataclasses import dataclass, field
from email import policy
from email.headerregistry import Address
from email.message import EmailMessage
from typing import Optional

import requests

from .google_oauth import (
    CONNECT_TIMEOUT_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    TOKEN_ENDPOINT,
    _json_object,
    _nonempty_str,
)
from .validation import validate_email

KIND_REVOKED = "revoked"
KIND_QUOTA = "quota"
KIND_TEMPORARY = "temporary"
KIND_PERMANENT = "permanent"
KINDS = (KIND_REVOKED, KIND_QUOTA, KIND_TEMPORARY, KIND_PERMANENT)

# Short, fixed, safe text for ``EmailSender.last_error`` and for the dashboard.
KIND_DESCRIPTIONS = {
    KIND_REVOKED: "Google access was removed or expired. Reconnect this sender.",
    KIND_QUOTA: "Google is limiting this account right now (sending limit reached).",
    KIND_TEMPORARY: "Google could not be reached or had a temporary problem.",
    KIND_PERMANENT: "Google refused the request. Contact the administrator if this continues.",
}

# Token endpoint ``error`` codes (RFC 6749 and Google's docs) and what they mean for a
# refresh. ``invalid_grant`` is the one that means "revoked, expired or reused token".
_TOKEN_ERROR_KINDS = {
    "invalid_grant": KIND_REVOKED,
    "invalid_client": KIND_PERMANENT,
    "unauthorized_client": KIND_PERMANENT,
    "invalid_request": KIND_PERMANENT,
    "invalid_scope": KIND_PERMANENT,
    "unsupported_grant_type": KIND_PERMANENT,
    "access_denied": KIND_REVOKED,
    "temporarily_unavailable": KIND_TEMPORARY,
    "server_error": KIND_TEMPORARY,
}

# Gmail API ``error.errors[].reason`` values we recognise (Google's list, never free text).
_API_REASON_KINDS = {
    "rateLimitExceeded": KIND_QUOTA,
    "userRateLimitExceeded": KIND_QUOTA,
    "dailyLimitExceeded": KIND_QUOTA,
    "quotaExceeded": KIND_QUOTA,
    "backendError": KIND_TEMPORARY,
    "internalError": KIND_TEMPORARY,
    "authError": KIND_REVOKED,
    "insufficientPermissions": KIND_REVOKED,  # the send permission is gone: reconnecting fixes it
    "invalidCredentials": KIND_REVOKED,
    "accessNotConfigured": KIND_PERMANENT,
    "forbidden": KIND_PERMANENT,
    "badRequest": KIND_PERMANENT,
    "invalidArgument": KIND_PERMANENT,
    "failedPrecondition": KIND_PERMANENT,
    "notFound": KIND_PERMANENT,
}
# ``error.status`` (gRPC-style names) used when no known reason is present.
_API_STATUS_KINDS = {
    "UNAUTHENTICATED": KIND_REVOKED,
    "RESOURCE_EXHAUSTED": KIND_QUOTA,
    "UNAVAILABLE": KIND_TEMPORARY,
    "INTERNAL": KIND_TEMPORARY,
    "DEADLINE_EXCEEDED": KIND_TEMPORARY,
    "PERMISSION_DENIED": KIND_PERMANENT,
    "INVALID_ARGUMENT": KIND_PERMANENT,
    "FAILED_PRECONDITION": KIND_PERMANENT,
    "NOT_FOUND": KIND_PERMANENT,
}


class GmailError(Exception):
    """A Google call failed. The message is fixed text; ``kind`` is one of ``KINDS``."""

    def __init__(self, kind, google_error=None):
        super().__init__(f"Gmail request failed ({kind})")
        self.kind = kind
        # A recognised Google error code or reason, or None. Never free text from Google.
        self.google_error = google_error

    @property
    def description(self):
        return KIND_DESCRIPTIONS[self.kind]


@dataclass(frozen=True)
class AccessToken:
    """A short-lived access token. Kept out of ``repr``; never store or log it."""

    access_token: str = field(repr=False)
    expires_in: Optional[int] = None
    # The space-separated scopes Google says this token carries, or None if it did not say
    # (Task 3.3.4 uses it to notice that the send permission is gone). Not a secret.
    scope: Optional[str] = None


def classify_api_response(status, body):
    """Sort a failed Gmail API reply (``status`` and parsed JSON ``body`` or None) into
    ``(kind, google_error)``. Only a recognised reason or status name is returned as
    ``google_error``; messages are ignored. Any unknown 5xx is temporary, any other
    unknown failure permanent.
    """
    reason = None
    api_status = None
    error = body.get("error") if isinstance(body, dict) else None
    if isinstance(error, dict):
        items = error.get("errors")
        if isinstance(items, list):
            for item in items:
                candidate = item.get("reason") if isinstance(item, dict) else None
                if isinstance(candidate, str) and candidate in _API_REASON_KINDS:
                    reason = candidate
                    break
        status_name = error.get("status")
        if isinstance(status_name, str) and status_name in _API_STATUS_KINDS:
            api_status = status_name
    if reason:
        return _API_REASON_KINDS[reason], reason
    if api_status:
        return _API_STATUS_KINDS[api_status], api_status
    if status == 429:
        return KIND_QUOTA, None
    if status == 401:
        return KIND_REVOKED, None
    if status >= 500:
        return KIND_TEMPORARY, None
    return KIND_PERMANENT, None


def refresh_access_token(settings, refresh_token, *, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Trade a stored refresh token for an access token, or raise ``GmailError``.

    ``settings`` is a ``GoogleOAuthSettings``. A server-to-server POST with connect and
    read timeouts and no redirects; the secret and token go only in the request body.
    """
    if not isinstance(refresh_token, str) or not refresh_token:
        raise ValueError("refresh_token must be a non-empty string")
    try:
        response = requests.post(
            TOKEN_ENDPOINT,
            data={
                "refresh_token": refresh_token,
                "client_id": settings.client_id,
                "client_secret": settings.client_secret,
                "grant_type": "refresh_token",
            },
            headers={"Accept": "application/json"},
            timeout=(CONNECT_TIMEOUT_SECONDS, timeout),
            allow_redirects=False,
        )
    except requests.exceptions.RequestException:
        # Timeout, DNS, TLS, reset: the exception text is dropped on purpose.
        raise GmailError(KIND_TEMPORARY) from None

    status = response.status_code
    body = _json_object(response)
    if status == 200:
        access_token = _nonempty_str(body.get("access_token")) if body else None
        token_type = body.get("token_type") if body else None
        if access_token is None or (token_type is not None and not (
                isinstance(token_type, str) and token_type.lower() == "bearer")):
            raise GmailError(KIND_TEMPORARY)  # a 200 that is not a token response: odd, retry later
        expires_in = body.get("expires_in")
        return AccessToken(
            access_token=access_token,
            expires_in=expires_in if isinstance(expires_in, int) and not isinstance(expires_in, bool)
            and expires_in > 0 else None,
            scope=_nonempty_str(body.get("scope")),
        )

    if status >= 500:
        raise GmailError(KIND_TEMPORARY)
    if status == 429:
        raise GmailError(KIND_QUOTA)
    error = body.get("error") if body else None
    if isinstance(error, str) and error in _TOKEN_ERROR_KINDS:
        raise GmailError(_TOKEN_ERROR_KINDS[error], error)
    raise GmailError(KIND_PERMANENT, None)


# ---- Sending (Task 3.3.3) -------------------------------------------------------------------

SEND_ENDPOINT = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
MAX_SUBJECT_CHARS = 255
MAX_NAME_CHARS = 100
MAX_BODY_CHARS = 200_000  # far below Gmail's 25 MB limit; our messages are short


class InvalidMessage(ValueError):
    """The message cannot be built safely. Raised before anything is sent; the text never
    includes the offending value."""


def _has_control_chars(text):
    return any(unicodedata.category(ch) in ("Cc", "Zl", "Zp") for ch in text)


def _single_address(label, raw):
    """One plain, valid address (no display name, no list), lowercased, or ``InvalidMessage``."""
    if not isinstance(raw, str) or _has_control_chars(raw):
        raise InvalidMessage(f"{label} address is not valid")
    address, error = validate_email(raw)
    if error is not None:
        raise InvalidMessage(f"{label} address is not valid")
    return address


def _clean_text(label, value, limit, *, allow_newlines=False):
    if not isinstance(value, str):
        raise InvalidMessage(f"{label} must be text")
    if len(value) > limit:
        raise InvalidMessage(f"{label} is too long")
    check = value.replace("\r\n", "\n").replace("\n", "").replace("\t", "") if allow_newlines else value
    if _has_control_chars(check) or "\x00" in value:
        raise InvalidMessage(f"{label} contains control characters")
    return value


def build_message(from_address, to_address, subject, text, *, html=None, from_name=None):
    """A ready-to-send ``EmailMessage`` with exactly From, To, Subject and a body.

    Header injection is closed twice: every header value is checked for line breaks and
    other control characters (``InvalidMessage``), and the message is built with the
    ``email`` package's SMTP policy, which refuses a header containing a newline. Both
    addresses must be a single plain address (no display name, no comma list); the
    display name is passed separately and quoted by the library. Non-ASCII subjects and
    names are encoded (RFC 2047) and bodies are UTF-8. Gmail adds Date and Message-ID.
    """
    sender = _single_address("From", from_address)
    recipient = _single_address("To", to_address)
    subject = _clean_text("Subject", subject, MAX_SUBJECT_CHARS)
    text = _clean_text("Body", text, MAX_BODY_CHARS, allow_newlines=True)
    if html is not None:
        html = _clean_text("HTML body", html, MAX_BODY_CHARS, allow_newlines=True)
    name = ""
    if from_name:
        name = _clean_text("From name", from_name, MAX_NAME_CHARS).strip()
    local, _, domain = sender.rpartition("@")
    try:
        message = EmailMessage(policy=policy.SMTP)
        message["From"] = Address(display_name=name, username=local, domain=domain)
        message["To"] = recipient
        message["Subject"] = subject
        message.set_content(text)
        if html is not None:
            message.add_alternative(html, subtype="html")
    except (ValueError, TypeError):
        raise InvalidMessage("message could not be built") from None
    return message


def encode_message(message):
    """The message as the URL-safe base64 string Gmail's ``raw`` field expects."""
    return base64.urlsafe_b64encode(message.as_bytes()).decode("ascii")


def send_raw(access_token, raw, *, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Call ``users.messages.send``. Returns the Gmail message id, or raises ``GmailError``.

    Gmail answering 200 means it accepted the message. If a 200 carries no readable id,
    the message was still accepted, so ``None`` is returned rather than an error (an
    error would make the caller send it again from the backup sender). A timeout after
    the request left is reported as ``temporary`` although Gmail may have sent it: the
    caller (Task 5.1) accepts a rare duplicate over a lost code.
    """
    if not isinstance(access_token, str) or not access_token or not isinstance(raw, str) or not raw:
        raise ValueError("access_token and raw must be non-empty strings")
    try:
        response = requests.post(
            SEND_ENDPOINT,
            json={"raw": raw},
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout=(CONNECT_TIMEOUT_SECONDS, timeout),
            allow_redirects=False,
        )
    except requests.exceptions.RequestException:
        raise GmailError(KIND_TEMPORARY) from None
    body = _json_object(response)
    if response.status_code == 200:
        return _nonempty_str(body.get("id")) if body else None
    kind, google_error = classify_api_response(response.status_code, body)
    raise GmailError(kind, google_error)


def send_email(access_token, from_address, to_address, subject, text, *, html=None, from_name=None,
               timeout=DEFAULT_TIMEOUT_SECONDS):
    """Build, encode and send one message; returns the Gmail message id (or None, see ``send_raw``)."""
    message = build_message(from_address, to_address, subject, text, html=html, from_name=from_name)
    return send_raw(access_token, encode_message(message), timeout=timeout)


# ---- Whose account is this? (Task 3.3.4) ------------------------------------------------------

# ``gmail.send`` cannot read the Gmail profile, but the ``email`` permission asked for at
# connect time lets this standard OpenID Connect endpoint name the account.
USERINFO_ENDPOINT = "https://openidconnect.googleapis.com/v1/userinfo"


def fetch_account_address(access_token, *, timeout=DEFAULT_TIMEOUT_SECONDS):
    """The verified, lowercased address the access token belongs to, or ``None``.

    ``None`` means Google answered but gave no usable verified address (the ``email``
    permission is missing, the address is unverified or not a plain address). A failed
    call raises ``GmailError`` (a 401 is ``revoked``, a 429 ``quota``, network trouble,
    5xx and an unreadable 200 ``temporary``, the rest ``permanent``). The address is
    returned to the caller only; nothing is logged.
    """
    if not isinstance(access_token, str) or not access_token:
        raise ValueError("access_token must be a non-empty string")
    try:
        response = requests.get(
            USERINFO_ENDPOINT,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout=(CONNECT_TIMEOUT_SECONDS, timeout),
            allow_redirects=False,
        )
    except requests.exceptions.RequestException:
        raise GmailError(KIND_TEMPORARY) from None
    body = _json_object(response)
    if response.status_code == 200:
        if body is None:
            raise GmailError(KIND_TEMPORARY)  # a 200 that is not a profile: odd, retry later
        if body.get("email_verified") is not True and body.get("email_verified") != "true":
            return None
        raw = body.get("email")
        if not isinstance(raw, str) or _has_control_chars(raw):
            return None
        address, error = validate_email(raw)
        return None if error else address
    kind, google_error = classify_api_response(response.status_code, body)
    raise GmailError(kind, google_error)


# ---- Taking access away (Task 3.3.6) ---------------------------------------------------------

REVOKE_ENDPOINT = "https://oauth2.googleapis.com/revoke"


def revoke_refresh_token(refresh_token, *, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Ask Google to end the access this refresh token stands for. Best effort; never raises
    for a Google or network problem.

    Returns ``True`` when Google says the access is gone: a 200, or a 400 ``invalid_token``
    (the token was already revoked or expired, so there is nothing left to revoke). Returns
    ``False`` for anything else (network error, timeout, 429, 5xx, other rejections, an
    unreadable reply), in which case the access may still exist at Google. The caller shows
    a fixed message either way. The token goes in the POST body only (never the URL), with
    connect and read timeouts and no redirects; nothing is logged and nothing from Google's
    reply is returned. Revoking a refresh token ends Google's whole grant to this client for
    that account, so callers must not revoke while another sender still uses the same account.
    """
    if not isinstance(refresh_token, str) or not refresh_token:
        raise ValueError("refresh_token must be a non-empty string")
    try:
        response = requests.post(
            REVOKE_ENDPOINT,
            data={"token": refresh_token},
            headers={"Accept": "application/json"},
            timeout=(CONNECT_TIMEOUT_SECONDS, timeout),
            allow_redirects=False,
        )
    except requests.exceptions.RequestException:
        return False
    if response.status_code == 200:
        return True
    if response.status_code == 400:
        body = _json_object(response)
        return bool(body) and body.get("error") == "invalid_token"
    return False
