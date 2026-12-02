"""API key authentication for ``/api/v1`` (Task 2.3.3).

Use ``@require_api_key`` on an API view. On success it sets ``g.api_key`` (the
``ApiKey`` row) and ``g.project`` (its ``Project``) and runs the view. Otherwise it
raises a standard ``ApiError`` (see ``app/api_errors.py``):

* no usable ``Authorization: Bearer <key>`` header -> ``missing_api_key`` (401)
* well-formed header but the key is unknown or wrong -> ``invalid_api_key`` (401)
* the key matches but was revoked -> ``key_revoked`` (401)
* the key matches but its project is disabled, or its owner's account is
  deactivated -> ``project_disabled`` (403)

How the key is checked: the public prefix in the key finds the candidate rows
(``api_keys.key_prefix`` is indexed, not unique), then the SHA-256 digest of the
presented key is compared to each stored digest with ``hmac.compare_digest``. The
plaintext key is never logged, stored, or put in an error message.

Only a key that is active, in an active project of an active account, is accepted. A revoked key and a
disabled project are only reported once the key itself has matched, so they cannot
be used to probe for keys that do not exist.
"""
import functools
import hmac
import logging
from datetime import datetime, timedelta, timezone

from flask import current_app, g, request
from sqlalchemy import select, text

from .api_errors import ApiError
from .api_keys import extract_prefix, hash_api_key
from .extensions import db
from .models import ApiKey, Project, User

_SCHEME = "bearer"
_log = logging.getLogger(__name__)

# One statement decides and writes, using the database clock, so concurrent
# requests cannot both write and the web server's clock does not matter. A losing
# request matches no row and changes nothing.
_TOUCH_SQL = text(
    "UPDATE api_keys SET last_used_at = now() "
    "WHERE id = :id AND (last_used_at IS NULL OR last_used_at < now() - make_interval(secs => :secs))"
)


def parse_bearer(header_value):
    """Return the token from ``Bearer <token>``, or None.

    The scheme is case-insensitive (RFC 7235). Anything else is rejected: another
    scheme, no token, extra parts, or whitespace inside the token.
    """
    if not isinstance(header_value, str):
        return None
    parts = header_value.strip().split(" ")
    if len(parts) != 2 or parts[0].lower() != _SCHEME or not parts[1]:
        return None
    return parts[1]


def find_api_key(raw_key):
    """Return ``(ApiKey, Project, owner_active)`` for a presented key, or None if no row matches.

    Matches regardless of status; the caller decides what a revoked key means.
    """
    prefix = extract_prefix(raw_key)
    if prefix is None:
        return None
    presented_hash = hash_api_key(raw_key)
    rows = db.session.execute(
        select(ApiKey, Project, User.is_active)
        .join(Project, ApiKey.project_id == Project.id)
        .join(User, Project.user_id == User.id)
        .where(ApiKey.key_prefix == prefix)
    ).all()
    match = None
    for api_key, project, owner_active in rows:  # no early exit: every candidate gets compared
        if hmac.compare_digest(api_key.key_hash, presented_hash):
            match = (api_key, project, owner_active)
    return match


def touch_last_used(api_key):
    """Record that ``api_key`` was just used, at most once per configured interval.

    Called only for requests that authenticated. Most calls return without any
    database work because the row already loaded for authentication shows recent
    use. The write runs on its own short connection, so it neither commits nor
    expires anything in the request's session. It can never fail the request: an
    error is logged (without the key) and the API call goes on.
    """
    interval = current_app.config["API_KEY_LAST_USED_INTERVAL_SECONDS"]
    last = api_key.last_used_at
    if last is not None and datetime.now(timezone.utc) - last < timedelta(seconds=interval):
        return
    try:
        with db.engine.begin() as conn:
            conn.execute(_TOUCH_SQL, {"id": api_key.id, "secs": float(interval)})
    except Exception:
        _log.warning("could not update last_used_at for api key %s", api_key.id, exc_info=False)


def authenticate_request():
    """Check the current request's key and return ``(ApiKey, Project)`` or raise ``ApiError``."""
    token = parse_bearer(request.headers.get("Authorization"))
    if token is None:
        raise ApiError("missing_api_key")
    found = find_api_key(token)
    if found is None:
        raise ApiError("invalid_api_key")
    api_key, project, owner_active = found
    if not api_key.is_active:
        raise ApiError("key_revoked")
    # A deactivated account cannot log in, so its projects stop working too. It is
    # reported as project_disabled: callers get no separate signal about the owner.
    if not project.is_active or not owner_active:
        raise ApiError("project_disabled")
    touch_last_used(api_key)  # only keys that got in; rejected requests never write
    return api_key, project


def require_api_key(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        g.api_key, g.project = authenticate_request()
        return view(*args, **kwargs)

    wrapper.requires_api_key = True  # lets a test prove no API endpoint is left open
    return wrapper
