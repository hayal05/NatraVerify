"""Request validation for the public API (Task 4.1.3, used first by ``POST /api/v1/otp/send``).

``load_json_object`` turns the HTTP request into a dict (JSON content type required, size
capped, one top-level object); ``validate_otp_send`` checks that dict. Every failure raises
``ApiError`` with a fixed message that names the field but never echoes what was sent.

``/otp/send`` body::

    {"email": "user@example.com", "purpose": "signup"}

* ``email`` (required): a string, at most 254 characters, no control characters, one plain
  address (no display name, no list); surrounding spaces are trimmed and the result is
  lowercased.
* ``purpose`` (optional, default ``verification``): 1 to 64 characters of ``a-z 0-9 _ - .``
  starting with a letter or digit. A pattern rather than a fixed list because customers
  name their own flows (``signup``, ``password-reset``, ``login.2fa``). It is not
  normalised: ``Signup`` is rejected, so the stored value is exactly what was sent.
* Any other field is rejected (a typo such as ``emial`` fails instead of being ignored).

``/otp/verify`` body (Task 4.2.1)::

    {"verification_id": "ver_...", "code": "123456"}

* ``verification_id`` (required): a string shaped like the ids ``/otp/send`` returns
  (``ver_`` plus 24 of ``a-z0-9``). Anything else is a ``validation_error``; whether such an
  id exists for the calling project is decided later (4.2.2, ``not_found``).
* ``code`` (required): a JSON *string* of exactly six ASCII digits. A number is refused (a
  code such as ``007531`` loses its zeros as a number). Nothing is trimmed or repaired:
  ``"123 456"``, ``" 123456"``, ``"123456\n"`` and non-ASCII digits are all rejected.
* Any other field is rejected (``project_id``, ``status``, ``attempts`` and so on).
Messages name the field and never echo the value, so a wrong-looking code is never repeated.

``/otp/resend`` body (Task 4.3.2)::

    {"verification_id": "ver_..."}

* ``verification_id`` (required): the same strict shape as for ``/otp/verify``.
* Nothing else is accepted: the address and purpose belong to the stored verification, and a
  resend can never be pointed at a different recipient (``email``, ``purpose``, ``code``,
  ``project_id`` and so on are all "fields that are not accepted").

``/links/send`` body (Task 4.4.1)::

    {"email": "user@example.com", "purpose": "signup", "redirect_url": "https://app.example.com/done"}

* ``email`` and ``purpose``: exactly as for ``/otp/send``.
* ``redirect_url`` (optional): where the person lands after clicking the link. Only the SHAPE is
  checked here: a string of at most 2048 ASCII characters starting with lowercase ``https://``,
  with a host, a valid port if any, and no credentials (``user:pass@``), whitespace, backslash,
  control character or ``#`` (a fragment is never sent to a server, and a place to hide a
  second URL). It is returned exactly as sent (no normalisation), because it is later compared
  with the project's allowlist by exact match (Task 4.4.6); whether it is allowed is not decided
  here. Internationalised hosts must be sent as punycode (``xn--``).
* Any other field is rejected.
"""
import json
import re
import unicodedata
from urllib.parse import urlsplit

from flask import request

from .api_errors import ApiError
from .idempotency import HEADER_NAME, InvalidIdempotencyKey, validate_key
from .otp import is_valid_otp_format, is_valid_verification_id
from .validation import EMAIL_MAX_LENGTH, validate_email

MAX_BODY_BYTES = 4096
DEFAULT_PURPOSE = "verification"
PURPOSE_MAX_LENGTH = 64
_PURPOSE_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
OTP_SEND_FIELDS = {"email": True, "purpose": False}  # field -> required
OTP_VERIFY_FIELDS = {"verification_id": True, "code": True}  # field -> required
OTP_RESEND_FIELDS = {"verification_id": True}  # field -> required
LINKS_SEND_FIELDS = {"email": True, "purpose": False, "redirect_url": False}  # field -> required
REDIRECT_URL_MAX_LENGTH = 2048


def load_json_object(max_bytes=MAX_BODY_BYTES):
    """The request body as a dict. Needs ``Content-Type: application/json`` (a charset
    parameter is fine); a missing or other type is 415, an oversized body 413, anything
    that is not UTF-8 JSON holding one object is a ``validation_error``."""
    if request.mimetype != "application/json":
        raise ApiError("unsupported_media_type")
    length = request.content_length
    if length is not None and length > max_bytes:
        raise ApiError("payload_too_large")
    raw = request.get_data(cache=True)[: max_bytes + 1]  # never read an unbounded body
    if len(raw) > max_bytes:
        raise ApiError("payload_too_large")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ApiError("validation_error", "The request body must be valid JSON.") from None
    if not isinstance(data, dict):
        raise ApiError("validation_error", "The request body must be a JSON object.")
    return data


def _text(data, field, required):
    if field not in data or data[field] is None:
        if required:
            raise ApiError("validation_error", f"'{field}' is required.")
        return None
    value = data[field]
    if not isinstance(value, str):
        raise ApiError("validation_error", f"'{field}' must be a string.")
    if any(unicodedata.category(ch) in ("Cc", "Zl", "Zp") for ch in value):
        raise ApiError("validation_error", f"'{field}' contains characters that are not allowed.")
    return value


def _email_and_purpose(data):
    """The ``email`` (required, normalised) and ``purpose`` (optional) shared by the send endpoints."""
    raw_email = _text(data, "email", True)
    if len(raw_email) > EMAIL_MAX_LENGTH + 64:  # stop work early on absurd input
        raise ApiError("validation_error", "'email' must be a valid email address.")
    address, error = validate_email(raw_email)
    if error is not None:
        raise ApiError("validation_error", "'email' must be a valid email address.")
    purpose = _text(data, "purpose", False)
    if purpose is None:
        purpose = DEFAULT_PURPOSE
    elif not _PURPOSE_RE.fullmatch(purpose):
        raise ApiError(
            "validation_error",
            "'purpose' must be 1 to 64 characters: lowercase letters, digits, '_', '-' or '.', "
            "starting with a letter or digit.",
        )
    return {"email": address, "purpose": purpose}


def validate_otp_send(data):
    """Check a parsed ``/otp/send`` body; returns ``{"email", "purpose"}`` (normalised)."""
    if not isinstance(data, dict):
        raise ApiError("validation_error", "The request body must be a JSON object.")
    if set(data) - set(OTP_SEND_FIELDS):
        raise ApiError("validation_error", "The request has fields that are not accepted.")
    return _email_and_purpose(data)


def parse_otp_send_request():
    """``load_json_object`` then ``validate_otp_send``: what the endpoint (4.1.5) calls."""
    return validate_otp_send(load_json_object())


def validate_otp_verify(data):
    """Check a parsed ``/otp/verify`` body; returns ``{"verification_id", "code"}`` unchanged.

    Both values are returned exactly as sent (they passed a strict format check, so there
    is nothing to normalise). Order: body type, unknown fields, ``verification_id``, ``code``.
    """
    if not isinstance(data, dict):
        raise ApiError("validation_error", "The request body must be a JSON object.")
    if set(data) - set(OTP_VERIFY_FIELDS):
        raise ApiError("validation_error", "The request has fields that are not accepted.")
    verification_id = _text(data, "verification_id", True)
    if not is_valid_verification_id(verification_id):
        raise ApiError("validation_error", "'verification_id' is not a valid verification id.")
    code = _text(data, "code", True)
    if not is_valid_otp_format(code):
        raise ApiError("validation_error", "'code' must be a string of exactly 6 digits.")
    return {"verification_id": verification_id, "code": code}


def parse_otp_verify_request():
    """``load_json_object`` then ``validate_otp_verify``: what the endpoint (4.2.2) calls."""
    return validate_otp_verify(load_json_object())


def validate_otp_resend(data):
    """Check a parsed ``/otp/resend`` body; returns ``{"verification_id"}`` unchanged (Task 4.3.2).

    Order: body type, unknown fields, ``verification_id``. The recipient is never taken from
    the request, so a resend cannot redirect a code to another address.
    """
    if not isinstance(data, dict):
        raise ApiError("validation_error", "The request body must be a JSON object.")
    if set(data) - set(OTP_RESEND_FIELDS):
        raise ApiError("validation_error", "The request has fields that are not accepted.")
    verification_id = _text(data, "verification_id", True)
    if not is_valid_verification_id(verification_id):
        raise ApiError("validation_error", "'verification_id' is not a valid verification id.")
    return {"verification_id": verification_id}


def parse_otp_resend_request():
    """``load_json_object`` then ``validate_otp_resend``: what the endpoint (4.3.2) calls."""
    return validate_otp_resend(load_json_object())


def _redirect_url(data):
    """The optional ``redirect_url``: ``None`` if absent, else the string unchanged if its shape is right."""
    value = _text(data, "redirect_url", False)
    if value is None:
        return None
    bad = ApiError("validation_error", "'redirect_url' must be an https URL without credentials or a fragment.")
    if (not value.startswith("https://") or len(value) > REDIRECT_URL_MAX_LENGTH
            or not value.isascii() or any(ch.isspace() or ch in "\\#" for ch in value)):
        raise bad
    try:
        parts = urlsplit(value)
        parts.port  # raises ValueError for a port that is not 0 to 65535
    except ValueError:
        raise bad from None
    if (parts.scheme != "https" or not parts.hostname or "@" in parts.netloc
            or parts.username is not None or parts.password is not None):
        raise bad
    return value


def validate_links_send(data):
    """Check a parsed ``/links/send`` body (Task 4.4.1).

    Returns ``{"email", "purpose", "redirect_url"}``: ``email`` normalised, ``purpose`` defaulted,
    ``redirect_url`` as sent or ``None``. Order: body type, unknown fields, ``email``,
    ``purpose``, ``redirect_url``. Whether the redirect is on the project's allowlist is 4.4.6.
    """
    if not isinstance(data, dict):
        raise ApiError("validation_error", "The request body must be a JSON object.")
    if set(data) - set(LINKS_SEND_FIELDS):
        raise ApiError("validation_error", "The request has fields that are not accepted.")
    fields = _email_and_purpose(data)
    fields["redirect_url"] = _redirect_url(data)
    return fields


def parse_links_send_request():
    """``load_json_object`` then ``validate_links_send``: what the endpoint (4.4.3) calls."""
    return validate_links_send(load_json_object())


def parse_idempotency_key():
    """The ``Idempotency-Key`` header (Task 4.1.8): None if absent, else the validated key.

    A header that is present but not acceptable (empty, over 255 characters, spaces, control
    or non-ASCII characters) is a ``validation_error``, never ignored: a caller who sent a key
    expects the protection, so silently running without it would defeat the point. The value
    is not echoed in the message.
    """
    raw = request.headers.get(HEADER_NAME)
    if raw is None:
        return None
    try:
        return validate_key(raw)
    except InvalidIdempotencyKey as exc:
        raise ApiError("validation_error", str(exc)) from None
