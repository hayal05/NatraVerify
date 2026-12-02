"""OAuth ``state`` values for the Google connect flow (Task 3.1.3).

``state`` is the anti-CSRF value that goes to Google and comes back to the
callback. Here it is random, valid for 10 minutes, usable once, and bound to the
user who started the flow and to what they are connecting (a project's sender
slot, or the platform system sender). Only the SHA-256 of the value is stored
(``oauth_states.state_hash``), so a database leak yields nothing a callback would
accept.

Flow:

* Task 3.1.4 calls :func:`create_state` after checking that the user owns the
  project, and puts the returned value in the Google URL.
* Task 3.1.5 calls :func:`consume_state` with the ``state`` query parameter and
  the signed-in user, and gets back where the connection belongs. Every failure
  raises :class:`InvalidOAuthState`; callers show one generic message and must not
  reveal ``reason`` to the person (it is for logs and tests).
"""
import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from flask import current_app
from sqlalchemy import select

from .extensions import db
from .models import SENDER_SLOT_NAMES, OAuthState

DEFAULT_LIFETIME_MINUTES = 10
MAX_STATE_LENGTH = 100  # real values are 43 characters; skip the database for junk

# Why a state was refused. Internal only: never shown to the person or to Google.
REASON_INVALID = "invalid"  # unknown, malformed or tampered
REASON_EXPIRED = "expired"
REASON_USED = "used"
REASON_WRONG_USER = "wrong_user"


class InvalidOAuthState(Exception):
    """The state is not acceptable. The message is fixed and never has the value."""

    def __init__(self, reason):
        super().__init__("Invalid OAuth state")
        self.reason = reason


@dataclass(frozen=True)
class ConsumedState:
    """Where a successfully consumed state says the new connection belongs."""

    user_id: int
    project_id: "int | None"
    slot: "str | None"
    is_system: bool


def _now():
    return datetime.now(timezone.utc)


def hash_state(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _is_id(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value < 2**31


def _check_target(user_id, project_id, slot, system):
    """Reject anything that is not exactly one valid target (the database agrees)."""
    if not _is_id(user_id):
        raise ValueError("user_id must be a positive integer")
    if system:
        if project_id is not None or slot is not None:
            raise ValueError("a system state has no project and no slot")
        return
    if not _is_id(project_id):
        raise ValueError("project_id must be a positive integer")
    if slot not in SENDER_SLOT_NAMES:
        raise ValueError("slot must be one of: " + ", ".join(SENDER_SLOT_NAMES))


def create_state(user_id, project_id=None, slot=None, *, system=False, now=None):
    """Store a new state and return its plaintext value (43 URL-safe characters).

    The caller has already checked that ``user_id`` may connect this project; this
    helper only records the binding. The value is returned once and never stored.
    """
    _check_target(user_id, project_id, slot, system)
    now = now or _now()
    minutes = current_app.config.get("OAUTH_STATE_LIFETIME_MINUTES", DEFAULT_LIFETIME_MINUTES)
    value = secrets.token_urlsafe(32)
    db.session.add(
        OAuthState(
            state_hash=hash_state(value),
            user_id=user_id,
            project_id=None if system else project_id,
            slot=None if system else slot,
            is_system=bool(system),
            expires_at=now + timedelta(minutes=minutes),
        )
    )
    db.session.commit()
    return value


def consume_state(value, user_id, *, now=None):
    """Validate ``value`` for ``user_id`` and mark it used, or raise InvalidOAuthState.

    The row is locked (``FOR UPDATE``) for the whole check-and-update, so two
    simultaneous callbacks with one state cannot both succeed. Only a success marks
    the state used: a refusal (unknown, expired, used, another user's) changes
    nothing, so someone else presenting your state cannot burn it, and cannot use it.
    """
    now = now or _now()
    row = _find_for_update(value)
    if row is None:
        raise InvalidOAuthState(REASON_INVALID)
    try:
        if row.used_at is not None:
            raise InvalidOAuthState(REASON_USED)
        if row.expires_at <= now:
            raise InvalidOAuthState(REASON_EXPIRED)
        if row.user_id != user_id:
            raise InvalidOAuthState(REASON_WRONG_USER)
    except InvalidOAuthState:
        db.session.rollback()  # release the row lock
        raise
    row.used_at = now
    result = ConsumedState(row.user_id, row.project_id, row.slot, row.is_system)
    db.session.commit()
    return result


def _find_for_update(value):
    if not isinstance(value, str) or not value or len(value) > MAX_STATE_LENGTH:
        return None
    try:
        digest = hash_state(value)
    except UnicodeEncodeError:  # lone surrogates and the like can never be a real state
        return None
    return db.session.execute(
        select(OAuthState).filter_by(state_hash=digest).with_for_update()
    ).scalar_one_or_none()
