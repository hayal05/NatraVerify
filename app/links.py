"""Verification-link tokens (Task 4.4.2). Pure functions: no database, no logging.

A link token is ``secrets.token_urlsafe(32)``: 32 random bytes (256 bits) written as 43
characters of ``A-Z a-z 0-9 - _``. That is far too large to guess, so, unlike the 6-digit OTP
code (``app/otp.py``), a plain SHA-256 is enough to store: the row keeps ``hash_link_token(token)``
(64 lowercase hex characters, the format the ``verifications.token_hash`` check constraint
demands) and never the token. A copy of the table therefore holds nothing that opens a link.

The link is ``<APP_BASE_URL>/api/v1/links/verify/<token>``. The base comes ONLY from the
``APP_BASE_URL`` setting, never from the request's ``Host`` header: this link is mailed to a
third party, and a forged ``Host`` must not be able to point it at another site (the password
reset mail has a development fallback to the request host; this one deliberately has none).
Without a usable ``APP_BASE_URL`` there is no link and ``LinkBaseUrlError`` is raised, so
the endpoint (4.4.3) answers ``internal_error`` before anything is saved or sent.

Nothing here puts a token, hash or link into an error message or a log line.
"""
import hashlib
import re
import secrets
from urllib.parse import urlsplit

from flask import current_app

TOKEN_BYTES = 32
TOKEN_LENGTH = 43  # base64url of 32 bytes, no padding
VERIFY_PATH = "/api/v1/links/verify/"  # the route ``api.links_verify`` (4.4.4); tests/test_links_verify_rules.py keeps the two equal

_TOKEN_RE = re.compile(rf"[A-Za-z0-9_-]{{{TOKEN_LENGTH}}}")


class LinkBaseUrlError(Exception):
    """``APP_BASE_URL`` is missing or unusable. Fixed text: no value."""

    def __init__(self):
        super().__init__("APP_BASE_URL is not set to a usable http(s) address.")


def generate_link_token():
    """A new token: ``secrets.token_urlsafe(32)``, always ``TOKEN_LENGTH`` characters."""
    return secrets.token_urlsafe(TOKEN_BYTES)


def is_valid_link_token_format(value):
    """True only for a ``str`` of exactly ``TOKEN_LENGTH`` characters from ``A-Za-z0-9_-``. Never raises.

    Lets the verify endpoint (4.4.4) turn junk away without a database query. ASCII only, no
    trailing newline.
    """
    return isinstance(value, str) and _TOKEN_RE.fullmatch(value) is not None


def hash_link_token(token):
    """SHA-256 hex digest (64 lowercase hex characters) of a well-formed ``token``.

    ``TypeError`` for a non-string, ``ValueError`` for a malformed one, so only a value that
    looks like a real token is ever hashed and looked up.
    """
    if not isinstance(token, str):
        raise TypeError("token must be a string")
    if not is_valid_link_token_format(token):
        raise ValueError("token has the wrong format")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def build_verify_link(base_url, token):
    """``<base_url>/api/v1/links/verify/<token>``.

    ``base_url`` must be an ``http`` or ``https`` address with a host and nothing else: no
    credentials, query or fragment (a path prefix such as ``https://example.com/evaas`` is
    allowed). Trailing slashes are ignored. Raises ``LinkBaseUrlError`` otherwise, and
    ``ValueError`` / ``TypeError`` for a malformed ``token`` (as ``hash_link_token``).
    """
    if not isinstance(token, str):
        raise TypeError("token must be a string")
    if not is_valid_link_token_format(token):
        raise ValueError("token has the wrong format")
    if not isinstance(base_url, str):
        raise LinkBaseUrlError()
    base = base_url.strip().rstrip("/")
    try:
        parts = urlsplit(base)
        parts.port  # raises ValueError for a bad port
    except ValueError:
        raise LinkBaseUrlError() from None
    if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.query or parts.fragment
            or any(ch.isspace() or ch == "\\" for ch in base)):
        raise LinkBaseUrlError()
    return f"{base}{VERIFY_PATH}{token}"


def link_for(token):
    """The mailed link for ``token``, from the app's ``APP_BASE_URL`` setting (never the request)."""
    return build_verify_link(current_app.config.get("APP_BASE_URL"), token)
