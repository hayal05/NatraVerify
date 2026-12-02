"""Google OAuth: the authorization URL (3.1.4), the code exchange (3.1.6) and the
scope and address checks on its result (3.1.7).

Error handling polish (3.1.8) builds on this.
Nothing here logs, and no exception carries a token, a code, the client secret or
any part of Google's response: callers get a ``kind`` and, for a rejection, one of
Google's documented error codes.
"""
import base64
import json
import math
import re
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote, urlencode

import requests

from .validation import validate_email

AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"

# Send mail as the person, and learn which address they connected. Nothing that
# reads mail: ``gmail.send`` cannot read, list or delete messages.
GMAIL_SEND_SCOPE = "https://www.googleapis.com/auth/gmail.send"
SCOPES = (GMAIL_SEND_SCOPE, "openid", "email")


def build_auth_url(settings, state):
    """The Google consent URL for ``state``; ``settings`` is a ``GoogleOAuthSettings``.

    ``access_type=offline`` and ``prompt=consent`` make Google return a refresh
    token every time, which sending later needs. ``include_granted_scopes`` is left
    out on purpose so the grant never grows beyond ``SCOPES``. The client secret is
    never part of this URL (it is used only server to server, in 3.1.6).
    """
    params = [
        ("client_id", settings.client_id),
        ("redirect_uri", settings.redirect_uri),
        ("response_type", "code"),
        ("scope", " ".join(SCOPES)),
        ("access_type", "offline"),
        ("prompt", "consent"),
        ("state", state),
    ]
    return AUTH_ENDPOINT + "?" + urlencode(params, quote_via=quote)


# ---- Code exchange (Task 3.1.6) ------------------------------------------------

TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
CONNECT_TIMEOUT_SECONDS = 5
DEFAULT_TIMEOUT_SECONDS = 10  # read timeout; ``GOOGLE_HTTP_TIMEOUT_SECONDS`` overrides it
MAX_RESPONSE_BYTES = 64 * 1024  # a real token response is well under 4 KB

# Why an exchange failed. ``rejected`` means Google said no (bad or reused code, wrong
# client); ``network`` and ``unavailable`` are worth retrying; ``bad_response`` is a
# reply that is not a usable token response; ``no_refresh_token`` is a success without
# the one thing sending later needs.
KIND_NETWORK = "network"
KIND_UNAVAILABLE = "unavailable"
KIND_REJECTED = "rejected"
KIND_BAD_RESPONSE = "bad_response"
KIND_NO_REFRESH_TOKEN = "no_refresh_token"
# Checks on a successful exchange (Task 3.1.7): the person left the send permission
# unticked, or Google's identity token does not give a verified address.
KIND_MISSING_SCOPE = "missing_scope"
KIND_NO_ADDRESS = "no_address"

KNOWN_TOKEN_ERRORS = frozenset({
    "invalid_grant", "invalid_client", "invalid_request", "invalid_scope",
    "unauthorized_client", "unsupported_grant_type", "redirect_uri_mismatch",
})


class GoogleOAuthError(Exception):
    """The exchange failed. The message is fixed; ``kind`` says why."""

    def __init__(self, kind, google_error=None):
        super().__init__(f"Google OAuth exchange failed ({kind})")
        self.kind = kind
        # One of KNOWN_TOKEN_ERRORS or "other", only for kind "rejected".
        self.google_error = google_error


@dataclass(frozen=True)
class TokenResponse:
    """What a successful exchange returns. Tokens are kept out of ``repr``."""

    refresh_token: str = field(repr=False)
    access_token: str = field(repr=False)
    scope: str = ""  # space-separated scopes Google actually granted (checked in 3.1.7)
    id_token: Optional[str] = field(default=None, repr=False)  # holds the address (3.1.7)
    expires_in: Optional[int] = None


def _json_object(response):
    """The response body as a dict, or None if it is too large, not JSON or not an object."""
    try:
        if len(response.content) > MAX_RESPONSE_BYTES:
            return None
        body = response.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _nonempty_str(value):
    return value if isinstance(value, str) and value else None


def exchange_code(settings, code, *, timeout=DEFAULT_TIMEOUT_SECONDS):
    """Trade an authorization ``code`` for tokens, or raise ``GoogleOAuthError``.

    A server-to-server POST with a timeout and no redirects. The client secret is
    sent only in the request body. A response without a refresh token is a failure
    (``no_refresh_token``), because sending email later needs it.
    """
    if not isinstance(code, str) or not code:
        raise ValueError("code must be a non-empty string")
    try:
        response = requests.post(
            TOKEN_ENDPOINT,
            data={
                "code": code,
                "client_id": settings.client_id,
                "client_secret": settings.client_secret,
                "redirect_uri": settings.redirect_uri,
                "grant_type": "authorization_code",
            },
            headers={"Accept": "application/json"},
            timeout=(CONNECT_TIMEOUT_SECONDS, timeout),
            allow_redirects=False,
        )
    except requests.exceptions.RequestException:
        # Timeout, DNS, TLS, reset: the exception text is dropped on purpose.
        raise GoogleOAuthError(KIND_NETWORK) from None

    status = response.status_code
    if status >= 500 or status == 429:
        raise GoogleOAuthError(KIND_UNAVAILABLE)
    body = _json_object(response)
    if status != 200:
        error = body.get("error") if body else None
        known = isinstance(error, str) and error in KNOWN_TOKEN_ERRORS  # a list or dict is unhashable
        raise GoogleOAuthError(KIND_REJECTED, error if known else "other")

    if body is None:
        raise GoogleOAuthError(KIND_BAD_RESPONSE)
    access_token = _nonempty_str(body.get("access_token"))
    token_type = body.get("token_type")
    if access_token is None or (token_type is not None and not (
            isinstance(token_type, str) and token_type.lower() == "bearer")):
        raise GoogleOAuthError(KIND_BAD_RESPONSE)
    refresh_token = _nonempty_str(body.get("refresh_token"))
    if refresh_token is None:
        raise GoogleOAuthError(KIND_NO_REFRESH_TOKEN)
    expires_in = body.get("expires_in")
    return TokenResponse(
        refresh_token=refresh_token,
        access_token=access_token,
        scope=body["scope"] if isinstance(body.get("scope"), str) else "",
        id_token=_nonempty_str(body.get("id_token")),
        expires_in=expires_in if isinstance(expires_in, int) and not isinstance(expires_in, bool) and expires_in > 0 else None,
    )


# ---- Scope and connected address (Task 3.1.7) -----------------------------------
#
# On Google's consent screen the person can untick individual permissions, so a
# successful exchange does not prove that sending was allowed: ``scope`` in the
# token response lists what was really granted. The connected address comes from the
# ``id_token`` of the same response. The Gmail profile endpoint is not an option
# because ``gmail.send`` cannot read it, and the OpenID userinfo endpoint needs the
# same ``email`` permission and gives the same answer, so there is no fallback to it.
#
# The id_token arrives straight from Google's token endpoint over TLS, in reply to a
# request that carried our client secret. OpenID Connect Core (3.1.3.7) allows the
# signature check to be skipped in that case, so it is not verified here (that also
# keeps a JWT library out of the dependencies); the claims are still checked, so a
# token minted for another client, by another issuer, or expired is refused.

ID_TOKEN_ISSUERS = frozenset({"https://accounts.google.com", "accounts.google.com"})
MAX_ID_TOKEN_CHARS = 16 * 1024  # real ones are about 1 KB
_B64URL = re.compile(r"[A-Za-z0-9_-]+")


def granted_scopes(scope):
    """The set of scopes in Google's space-separated ``scope`` string (empty for junk)."""
    return frozenset(scope.split()) if isinstance(scope, str) else frozenset()


def has_send_scope(scope):
    """True only if ``gmail.send`` is one of the granted scopes, as a whole item.

    A longer scope that merely starts with it, or a URL that contains it, does not
    count. A missing or empty ``scope`` cannot be verified, so it is a no.
    """
    return GMAIL_SEND_SCOPE in granted_scopes(scope)


def _id_token_claims(id_token):
    """The payload of ``id_token`` as a dict, or None if it is not a well-formed JWT.

    No signature check (see the note above); never raises, whatever the input.
    """
    if not isinstance(id_token, str) or not id_token or len(id_token) > MAX_ID_TOKEN_CHARS:
        return None
    parts = id_token.split(".")
    if len(parts) != 3 or not all(_B64URL.fullmatch(part) for part in parts[:2]):
        return None
    payload = parts[1]
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        claims = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):  # bad base64, bad UTF-8 and bad JSON are ValueErrors
        return None
    return claims if isinstance(claims, dict) else None


def connected_address(settings, id_token, *, now=None):
    """The verified, lowercased email address in ``id_token``, or raise ``GoogleOAuthError``.

    Failures are ``bad_response`` (not a token, wrong issuer or client, expired) or
    ``no_address`` (the token has no usable, verified address, for example because the
    ``email`` permission was unticked). Nothing from the token goes into the error.
    """
    if not isinstance(id_token, str) or not id_token:
        raise GoogleOAuthError(KIND_NO_ADDRESS)
    claims = _id_token_claims(id_token)
    if claims is None:
        raise GoogleOAuthError(KIND_BAD_RESPONSE)
    exp = claims.get("exp")
    current = time.time() if now is None else now
    iss, aud = claims.get("iss"), claims.get("aud")
    if (
        not isinstance(iss, str) or iss not in ID_TOKEN_ISSUERS
        or not isinstance(aud, str) or aud != settings.client_id
        or isinstance(exp, bool) or not isinstance(exp, (int, float))
        or not math.isfinite(exp) or not exp > current  # NaN and Infinity are valid JSON to Python
    ):
        raise GoogleOAuthError(KIND_BAD_RESPONSE)
    verified = claims.get("email_verified")
    email = claims.get("email")
    # ``1 == True`` in Python, so test the type: only the boolean or the string "true".
    if not (verified is True or verified == "true") or not isinstance(email, str):
        raise GoogleOAuthError(KIND_NO_ADDRESS)
    address, error = validate_email(email)
    if error is not None:
        raise GoogleOAuthError(KIND_NO_ADDRESS)
    return address


@dataclass(frozen=True)
class ConnectedAccount:
    """A checked connection: who connected, and the tokens that go with it."""

    address: str
    tokens: TokenResponse = field(repr=False)


def verify_connection(settings, tokens, *, now=None):
    """Check a ``TokenResponse``: ``gmail.send`` was granted, and say which address.

    Raises ``GoogleOAuthError`` with ``missing_scope``, ``bad_response`` or
    ``no_address``. The scope is checked first, so a person who withheld sending is
    told that, whatever else is wrong with the token.
    """
    if not has_send_scope(tokens.scope):
        raise GoogleOAuthError(KIND_MISSING_SCOPE)
    return ConnectedAccount(connected_address(settings, tokens.id_token, now=now), tokens)
