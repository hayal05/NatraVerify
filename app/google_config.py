"""Validation of the Google OAuth settings (Task 3.1.1).

Connecting Gmail needs three settings: ``GOOGLE_CLIENT_ID``, ``GOOGLE_CLIENT_SECRET``
and ``GOOGLE_REDIRECT_URI``. If any is missing or unusable, the "Connect" buttons stay
disabled and the page says so. The site itself keeps working, because everything
except sending needs no Google access (a hard failure at startup for production comes
with Task 6.2.3).

Two audiences get two messages:

* the person using the dashboard gets a short, generic one (``user_message``): they
  cannot fix it and should not see configuration names;
* the operator gets the names of what is missing or wrong (``operator_message``), in
  the startup log. Neither message ever contains a value, least of all the secret.
"""
import re
from dataclasses import dataclass, field
from typing import Optional, Tuple
from urllib.parse import urlsplit

from flask import current_app

CALLBACK_PATH = "/oauth/google/callback"  # the route added in Task 3.1.5
SETTING_NAMES = ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI")

USER_MESSAGE = (
    "Connecting Gmail is not available yet: Google sign-in has not been set up for this "
    "service. Please contact the administrator."
)

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_BAD_CHARS = re.compile(r"\s")  # any whitespace or control character inside a value


@dataclass(frozen=True)
class GoogleOAuthSettings:
    """Validated, whitespace-trimmed settings. ``client_secret`` is kept out of ``repr``."""

    client_id: str
    client_secret: str = field(repr=False)
    redirect_uri: str


@dataclass(frozen=True)
class GoogleConfigStatus:
    settings: Optional[GoogleOAuthSettings]
    missing: Tuple[str, ...] = ()
    invalid: Tuple[Tuple[str, str], ...] = ()  # (setting name, what is wrong); never a value

    @property
    def ok(self):
        return self.settings is not None

    @property
    def user_message(self):
        return None if self.ok else USER_MESSAGE

    @property
    def operator_message(self):
        if self.ok:
            return None
        parts = []
        if self.missing:
            parts.append("missing " + ", ".join(self.missing))
        if self.invalid:
            parts.append("invalid " + "; ".join(f"{name} ({why})" for name, why in self.invalid))
        return "Google OAuth is not configured: " + "; ".join(parts) + ". Gmail connections are disabled."


def _clean(value):
    return value.strip() if isinstance(value, str) else ""


def _redirect_uri_problem(uri):
    """Return what is wrong with a redirect URI, or None if it is usable."""
    if _BAD_CHARS.search(uri):
        return "must not contain whitespace"
    try:
        parts = urlsplit(uri)
        host = parts.hostname
        parts.port  # noqa: B018 - raises ValueError for a bad port
    except ValueError:
        return "is not a valid URL"
    if parts.scheme not in ("http", "https") or not host:
        return "must be an absolute http(s) URL"
    if parts.scheme == "http" and host not in _LOOPBACK_HOSTS:
        return "must use https (plain http is allowed only for localhost)"
    if parts.username is not None or parts.password is not None:
        return "must not contain credentials"
    if parts.fragment or "#" in uri:
        return "must not contain a fragment"
    if parts.query:
        return "must not contain a query string"
    if parts.path != CALLBACK_PATH:
        return f"path must be {CALLBACK_PATH}"
    return None


def check_google_config(config):
    """Check a mapping (usually ``app.config``) and return a ``GoogleConfigStatus``."""
    client_id = _clean(config.get("GOOGLE_CLIENT_ID"))
    client_secret = _clean(config.get("GOOGLE_CLIENT_SECRET"))
    redirect_uri = _clean(config.get("GOOGLE_REDIRECT_URI"))

    missing = tuple(
        name for name, value in zip(SETTING_NAMES, (client_id, client_secret, redirect_uri)) if not value
    )
    invalid = []
    if client_id and _BAD_CHARS.search(client_id):
        invalid.append(("GOOGLE_CLIENT_ID", "must not contain whitespace"))
    if client_secret and _BAD_CHARS.search(client_secret):
        invalid.append(("GOOGLE_CLIENT_SECRET", "must not contain whitespace"))
    if redirect_uri:
        problem = _redirect_uri_problem(redirect_uri)
        if problem:
            invalid.append(("GOOGLE_REDIRECT_URI", problem))

    if missing or invalid:
        return GoogleConfigStatus(settings=None, missing=missing, invalid=tuple(invalid))
    return GoogleConfigStatus(settings=GoogleOAuthSettings(client_id, client_secret, redirect_uri))


def google_status():
    """The status for the running app. Cheap, so it is checked per request, not cached."""
    return check_google_config(current_app.config)


def log_google_status(app):
    """At startup, tell the operator once if Gmail connections are disabled. Names only."""
    status = check_google_config(app.config)
    if not status.ok and not app.config.get("TESTING"):
        app.logger.warning(status.operator_message)
    return status
