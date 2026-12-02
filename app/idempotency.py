"""Idempotency keys for the send endpoints (Task 4.1.8).

A customer's program that times out on ``POST /api/v1/otp/send`` cannot tell whether the
mail left. Retrying blindly may mail two codes; not retrying may mail none. With an
``Idempotency-Key`` header the retry is safe: the same key with the same request returns the
first answer and sends nothing again.

Rules (the API documentation of Task 6.3.2 repeats them):

* The header is optional. Without it nothing here runs and every request is new.
* A key is 1 to 255 visible ASCII characters (``!`` to ``~``, no spaces). It is scoped to the
  calling project, so two projects may use the same string.
* Same key and same request (``request_fingerprint``): the first answer again, ``201`` with
  the same ``verification_id``, ``status`` and ``expires_at``, plus ``Idempotent-Replayed:
  true``. Nothing is sent. ``status`` stays ``sent`` even if the code was verified since: it
  is the first answer, not the current state.
* Same key and a different request (other address, other purpose, or another endpoint):
  ``409 idempotency_conflict``.
* Same key while the first request is still being handled: ``409 idempotency_in_progress``
  with ``Retry-After``.
* A request whose mail was **not** sent (no sender, Gmail refused, our own fault) does not keep
  its key: the claim is deleted, so retrying with the same key tries again. Only a mail Gmail
  accepted is remembered. (A timeout can mean the mail left anyway; that rare duplicate is
  accepted, as ``app/gmail.py`` documents.)
* A key lasts 24 hours from the request that claimed it (``KEY_LIFETIME``). After that it is
  free again and the next request takes it over.

How: the key is **claimed before anything is saved or sent** with one
``INSERT ... ON CONFLICT DO NOTHING``, so two simultaneous requests with one key cannot both
get through. The claim has no ``verification_id`` yet; ``finish_key`` sets it after Gmail
accepted the mail. A claim whose request died (worker killed) would block its key, so one
older than ``IN_PROGRESS_TIMEOUT`` with no result is taken over by the next request. The
timeout is longer than the slowest legitimate send (about 30 s, see the 4.1.6 notes).
Takeovers, ``finish_key`` and ``release_key`` are conditional on the claim's own id and
timestamp, so an old request can never finish or delete a newer owner's claim.

The request fingerprint is a SHA-256 over the endpoint name and the *normalised* fields, so
``{"email": "A@x.com"}`` and ``{"email": " a@x.com "}`` are the same request, and a different
endpoint (the link endpoint of Task 4.4.3) never matches an OTP request. The raw body is not
stored.

Every function here commits or rolls back its own transaction and never leaves one open, so
no database connection is held while Google is called. Failures raise
``IdempotencyStoreError`` (fixed text, nothing from the SQL), except ``finish_key`` and
``release_key`` which are best effort and return a bool.
"""
import hashlib
import json
import logging
import re
from dataclasses import dataclass
from datetime import timedelta
from typing import Optional

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError

from .extensions import db
from .models import IdempotencyKey, Verification

_log = logging.getLogger(__name__)

HEADER_NAME = "Idempotency-Key"
KEY_MAX_LENGTH = 255
KEY_LIFETIME = timedelta(hours=24)
IN_PROGRESS_TIMEOUT = timedelta(seconds=120)
IN_PROGRESS_RETRY_AFTER_SECONDS = 2
_KEY_RE = re.compile(r"[\x21-\x7e]{1,255}")

OUTCOME_OWNED = "owned"            # the key is ours: go ahead and send
OUTCOME_REPLAY = "replay"          # an earlier request already sent this: answer again
OUTCOME_CONFLICT = "conflict"      # the key was used with a different request
OUTCOME_IN_PROGRESS = "in_progress"  # the first request is still running

_MAX_CLAIM_ATTEMPTS = 3


class IdempotencyStoreError(Exception):
    """The key could not be checked or saved. Fixed text: no SQL, no values."""

    def __init__(self):
        super().__init__("The idempotency key could not be processed.")


class InvalidIdempotencyKey(ValueError):
    """The header value is not an acceptable key. Fixed text: the value is never echoed."""

    def __init__(self):
        super().__init__(f"The {HEADER_NAME} header must be 1 to {KEY_MAX_LENGTH} visible characters, with no spaces.")


def validate_key(value):
    """The key itself if acceptable, else ``InvalidIdempotencyKey``.

    Visible ASCII only (``!`` to ``~``): no spaces, control characters or non-ASCII, so the
    value is safe in logs, headers and the database and means the same everywhere.
    ``fullmatch`` on a ``str`` so a trailing newline is not accepted.
    """
    if not isinstance(value, str) or not _KEY_RE.fullmatch(value):
        raise InvalidIdempotencyKey()
    return value


def request_fingerprint(endpoint, *fields):
    """SHA-256 hex of the endpoint name and the normalised request fields.

    JSON of a list keeps the parts apart (``["a", "bc"]`` is not ``["ab", "c"]``) and
    ``ensure_ascii`` makes it independent of the platform.
    """
    payload = json.dumps([endpoint, *fields], ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Claim:
    """Proof that this request owns a key. Passed back to ``finish_key`` / ``release_key``."""

    row_id: int
    claimed_at: object  # the ``created_at`` the claim was written with
    project_id: int

    def __repr__(self):  # the key is the customer's own string; keep it out of logs
        return f"<Claim {self.row_id}>"


@dataclass(frozen=True)
class Replay:
    """What the first request answered (``status`` is always what it said then: ``sent``)."""

    verification_id: str
    expires_at: object


@dataclass(frozen=True)
class ClaimResult:
    outcome: str
    claim: Optional[Claim] = None
    replay: Optional[Replay] = None


def _fail(project_id, exc):
    db.session.rollback()
    _log.error("Idempotency check for project %s failed (%s)", project_id, type(exc).__name__)  # class only
    raise IdempotencyStoreError() from None


def claim_key(project_id, key, request_hash):
    """Claim ``key`` for this request, or say what already happened to it. See the module text.

    ``key`` must come from ``validate_key`` and ``request_hash`` from ``request_fingerprint``.
    Returns a ``ClaimResult``; ``outcome`` is one of the ``OUTCOME_*`` values. Raises
    ``IdempotencyStoreError`` after a rollback if the database fails.
    """
    try:
        for _ in range(_MAX_CLAIM_ATTEMPTS):
            claim = _insert_claim(project_id, key, request_hash) or _take_over(project_id, key, request_hash)
            if claim is not None:
                db.session.commit()
                return ClaimResult(OUTCOME_OWNED, claim=claim)
            db.session.rollback()
            existing = _read_existing(project_id, key)
            db.session.rollback()
            if existing is None:  # deleted between our two statements: try the claim again
                continue
            stored_hash, verification_id, expires_at = existing
            if stored_hash != request_hash:
                return ClaimResult(OUTCOME_CONFLICT)
            if verification_id is not None:
                if expires_at is None:  # cannot happen (foreign key); never answer with a hole
                    raise IdempotencyStoreError()
                return ClaimResult(OUTCOME_REPLAY, replay=Replay(verification_id, expires_at))
            return ClaimResult(OUTCOME_IN_PROGRESS)
    except SQLAlchemyError as exc:
        _fail(project_id, exc)
    _log.error("Idempotency claim for project %s kept changing; giving up", project_id)
    raise IdempotencyStoreError()


def _insert_claim(project_id, key, request_hash):
    row = db.session.execute(
        pg_insert(IdempotencyKey)
        .values(project_id=project_id, key=key, request_hash=request_hash)
        .on_conflict_do_nothing(constraint="uq_idempotency_keys_project_id_key")
        .returning(IdempotencyKey.id, IdempotencyKey.created_at)
    ).first()
    return None if row is None else Claim(row[0], row[1], project_id)


def _take_over(project_id, key, request_hash):
    """Reuse a key whose 24 hours are over, or whose first request died without a result.

    One conditional ``UPDATE``: of two requests racing for the same stale row, the second
    waits for the first, re-reads the row, no longer matches, and finds a fresh claim.
    """
    now = func.now()
    row = db.session.execute(
        update(IdempotencyKey)
        .where(
            IdempotencyKey.project_id == project_id,
            IdempotencyKey.key == key,
            (IdempotencyKey.created_at < now - KEY_LIFETIME)
            | (IdempotencyKey.verification_id.is_(None) & (IdempotencyKey.created_at < now - IN_PROGRESS_TIMEOUT)),
        )
        .values(request_hash=request_hash, verification_id=None, created_at=now)
        .returning(IdempotencyKey.id, IdempotencyKey.created_at)
    ).first()
    return None if row is None else Claim(row[0], row[1], project_id)


def _read_existing(project_id, key):
    """``(request_hash, verification_id, expires_at)`` of the live claim, or None.

    Joined to the verification so a replay has the ``expires_at`` it needs; a claim that
    already has a ``verification_id`` always has that row (the foreign key cascades).
    """
    return db.session.execute(
        select(IdempotencyKey.request_hash, IdempotencyKey.verification_id, Verification.expires_at)
        .outerjoin(Verification, Verification.id == IdempotencyKey.verification_id)
        .where(IdempotencyKey.project_id == project_id, IdempotencyKey.key == key)
    ).first()


def finish_key(claim, verification_id):
    """Remember that the mail was accepted: attach ``verification_id`` to the claim.

    Conditional on the claim still being ours and unfinished. Returns True if it was
    recorded; False if the claim was taken over meanwhile (the request ran longer than
    ``IN_PROGRESS_TIMEOUT``) or the database failed. Either way the mail has already left,
    so the caller still answers success; at worst a retry sends a second mail.
    """
    try:
        changed = db.session.execute(
            update(IdempotencyKey)
            .where(
                IdempotencyKey.id == claim.row_id,
                IdempotencyKey.created_at == claim.claimed_at,
                IdempotencyKey.verification_id.is_(None),
            )
            .values(verification_id=verification_id)
        ).rowcount
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Saving the idempotency result for project %s failed (%s)", claim.project_id, type(exc).__name__)
        return False
    if changed != 1:
        _log.warning("Idempotency claim for project %s was taken over before it finished", claim.project_id)
    return changed == 1


def release_key(claim):
    """Give the key back after a request that sent nothing, so the same key can be retried.

    Deletes only this claim and only while it is unfinished. Best effort: a failure is
    logged and returns False (the key then stays claimed until ``IN_PROGRESS_TIMEOUT``).
    """
    try:
        db.session.execute(
            delete(IdempotencyKey).where(
                IdempotencyKey.id == claim.row_id,
                IdempotencyKey.created_at == claim.claimed_at,
                IdempotencyKey.verification_id.is_(None),
            )
        )
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Releasing the idempotency key for project %s failed (%s)", claim.project_id, type(exc).__name__)
        return False
    return True
