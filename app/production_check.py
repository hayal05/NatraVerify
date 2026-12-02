"""Fail-fast checks for a production start (Task S.3).

Turned on by ``APP_ENV=production`` (set in ``render.yaml``). Anything else (local
development, tests) is untouched. ``production_problems`` is pure: it takes a config
mapping and returns two lists of short texts. The texts name the setting and what is wrong;
they never contain a value, least of all a secret.

* ``errors`` stop the start (``enforce_production_config`` raises ``RuntimeError``): a half
  configured production service is worse than one that refuses to boot, because the Render
  deploy log shows the reason at once.
* ``warnings`` are logged and the app starts.
"""
import logging
import re
from urllib.parse import urlsplit

from .google_config import check_google_config

log = logging.getLogger(__name__)

PRODUCTION = "production"
MIN_SECRET_KEY_LENGTH = 32
_SPLIT = re.compile(r"[,\s]+")


def is_production(config):
    value = config.get("APP_ENV")
    return isinstance(value, str) and value.strip().lower() == PRODUCTION


def _base_url_problem(value):
    if not (isinstance(value, str) and value.strip()):
        return "is required (the emailed links are built from it)"
    try:
        parts = urlsplit(value.strip())
        host = parts.hostname
        parts.port  # noqa: B018 - raises ValueError for a bad port
    except ValueError:
        return "is not a valid URL"
    if parts.scheme != "https":
        return "must start with https://"
    if not host:
        return "has no host name"
    if parts.username is not None or parts.password is not None:
        return "must not contain credentials"
    if parts.query or parts.fragment:
        return "must not contain a query or fragment"
    return None


def _host(value):
    try:
        return (urlsplit(value.strip()).hostname or "").lower()
    except (ValueError, AttributeError):
        return ""


def _has_admin(raw):
    if not isinstance(raw, str):
        return False
    return any("@" in item.strip("@") for item in _SPLIT.split(raw) if item)


def production_problems(config):
    """Return ``(errors, warnings)`` for a production config."""
    errors, warnings = [], []

    secret = config.get("SECRET_KEY")
    if not (isinstance(secret, str) and len(secret) >= MIN_SECRET_KEY_LENGTH):
        errors.append(f"SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters")

    problem = _base_url_problem(config.get("APP_BASE_URL"))
    if problem:
        errors.append(f"APP_BASE_URL {problem}")

    if not config.get("SESSION_COOKIE_SECURE", True):
        errors.append("SESSION_COOKIE_SECURE must not be switched off in production")

    google = check_google_config(config)
    if not google.ok:
        # Reuses the operator text of 3.1.1: names only, never values.
        errors.append(google.operator_message.removesuffix(" Gmail connections are disabled."))
    else:
        redirect_host = _host(google.settings.redirect_uri)
        base_host = _host(config.get("APP_BASE_URL") or "")
        if google.settings.redirect_uri.startswith("http://"):
            errors.append("GOOGLE_REDIRECT_URI must be https in production")
        elif base_host and redirect_host != base_host:
            errors.append("GOOGLE_REDIRECT_URI must be on the same host as APP_BASE_URL")

    backend = (config.get("SYSTEM_MAIL_BACKEND") or "disabled").strip()
    if backend in ("console", "memory"):
        errors.append(
            f"SYSTEM_MAIL_BACKEND={backend} is for development only "
            "(it would put password-reset links into the logs or drop them)"
        )
    elif backend == "disabled":
        warnings.append("SYSTEM_MAIL_BACKEND is 'disabled': password-reset emails will not be sent")
    elif backend == "gmail" and not _has_admin(config.get("ADMIN_EMAILS")):
        errors.append("ADMIN_EMAILS must list at least one admin when SYSTEM_MAIL_BACKEND=gmail "
                      "(nobody could connect the platform's Gmail sender)")

    support = config.get("SUPPORT_EMAIL")
    if not (isinstance(support, str) and "@" in support):
        warnings.append("SUPPORT_EMAIL is not set: the privacy policy and terms show no contact address "
                        "(Google's verification needs one)")

    return errors, warnings


def enforce_production_config(config):
    """Raise ``RuntimeError`` listing every error; log the warnings. No-op outside production."""
    if not is_production(config):
        return
    errors, warnings = production_problems(config)
    for text in warnings:
        log.warning("Production check: %s", text)
    if errors:
        raise RuntimeError(
            "Refusing to start in production: " + "; ".join(errors) + "."
        )
