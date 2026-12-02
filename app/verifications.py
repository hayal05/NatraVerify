"""Creating and loading verification records (Task 4.1.5; sending is 4.1.6; loading is 4.2.2).

``create_otp_verification`` makes one ``pending`` OTP row and **commits it** before it
returns. The caller sends the mail only afterwards (Task 4.1.6), so a crash, a timeout or
a worker restart between the two can never leave a code in someone's inbox that the
database does not know about. The reverse (a row nobody mailed) is harmless: it stays
``pending`` and expires.

The plaintext code exists only in the returned ``NewOtp`` (hidden from ``repr``). It is
never stored, logged or put in a response; the row holds only the keyed hash from
``app/otp.py``.
"""
import logging
import math
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from flask import current_app
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError

from .extensions import db
from .models import (
    PROJECT_STATUS_ACTIVE,
    VERIFICATION_STATUS_EXPIRED,
    VERIFICATION_STATUS_FAILED,
    VERIFICATION_STATUS_LOCKED,
    VERIFICATION_STATUS_PENDING,
    VERIFICATION_STATUS_SENT,
    VERIFICATION_STATUS_VERIFIED,
    Project,
    User,
    Verification,
    new_verification_id,
)
from .links import (
    LinkBaseUrlError,
    generate_link_token,
    hash_link_token,
    is_valid_link_token_format,
    link_for,
)
from .otp import generate_otp, hash_otp, otp_matches

_log = logging.getLogger(__name__)

# How long a locked read waits for another request to finish with the same row (Task 4.2.3).
# Checking a code is a few statements, so a wait this long means something is stuck; failing
# beats holding a gunicorn worker (default timeout 30 s) while the caller waits.
LOCK_TIMEOUT_MS = 5000


class VerificationStoreError(Exception):
    """The row could not be saved. Fixed text: no SQL, no values."""

    def __init__(self):
        super().__init__("The verification could not be saved.")


class VerificationReadError(Exception):
    """The row could not be read. Fixed text: no SQL, no values."""

    def __init__(self):
        super().__init__("The verification could not be read.")


@dataclass(frozen=True)
class NewOtp:
    """A saved OTP verification plus its one-time plaintext code (``repr`` hides the code)."""

    verification_id: str
    expires_at: datetime
    status: str
    code: str = field(repr=False)


@dataclass(frozen=True)
class NewLink:
    """A saved link verification plus its one-time ``url`` (``repr`` hides the url)."""

    verification_id: str
    expires_at: datetime
    status: str
    url: str = field(repr=False)


def utcnow():
    """The clock for ``expires_at`` (a function so tests can replace it)."""
    return datetime.now(timezone.utc)


def create_otp_verification(project, email, purpose):
    """Insert a ``pending`` OTP row for ``project`` and commit it. Returns ``NewOtp``.

    ``email`` and ``purpose`` must already be validated (``app/api_validation.py``).
    Expiry and the attempt limit come from the project's settings and are copied onto the
    row, so a later settings change does not alter a request already issued.
    Raises ``VerificationStoreError`` (after a rollback) if the database refuses.
    """
    verification_id = new_verification_id()
    code = generate_otp()
    expires_at = utcnow() + timedelta(minutes=project.otp_expiry_minutes)
    row = Verification(
        id=verification_id,
        project_id=project.id,
        type="otp",
        recipient=email,
        purpose=purpose,
        code_hash=hash_otp(current_app.config["SECRET_KEY"], verification_id, code),
        expires_at=expires_at,
        max_attempts=project.otp_max_attempts,
        status=VERIFICATION_STATUS_PENDING,
    )
    try:
        db.session.add(row)
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Saving a verification failed (%s).", type(exc).__name__)  # class only: no SQL or values
        raise VerificationStoreError() from None
    return NewOtp(verification_id=verification_id, expires_at=expires_at,
                  status=VERIFICATION_STATUS_PENDING, code=code)


def create_link_verification(project, email, purpose):
    """Insert a ``pending`` link row for ``project`` and commit it. Returns ``NewLink`` (Task 4.4.3).

    Same promise as ``create_otp_verification``: committed before the caller mails anything.
    The token is generated here, only its SHA-256 is stored, and the mailed ``url`` is built
    from ``APP_BASE_URL`` BEFORE the row is added, so a server without it saves nothing and
    raises ``LinkBaseUrlError``. Expiry is the project's ``link_expiry_minutes`` and is copied
    onto the row. ``email`` and ``purpose`` must already be validated. Raises
    ``VerificationStoreError`` (after a rollback) if the database refuses.
    """
    verification_id = new_verification_id()
    token = generate_link_token()
    try:
        url = link_for(token)
    except LinkBaseUrlError:
        _log.error("A verification link cannot be built: APP_BASE_URL is not usable.")
        raise
    expires_at = utcnow() + timedelta(minutes=project.link_expiry_minutes)
    row = Verification(
        id=verification_id,
        project_id=project.id,
        type="link",
        recipient=email,
        purpose=purpose,
        token_hash=hash_link_token(token),
        expires_at=expires_at,
        status=VERIFICATION_STATUS_PENDING,
    )
    try:
        db.session.add(row)
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Saving a link verification failed (%s).", type(exc).__name__)  # class only
        raise VerificationStoreError() from None
    return NewLink(verification_id=verification_id, expires_at=expires_at,
                   status=VERIFICATION_STATUS_PENDING, url=url)


def get_project_otp_verification(project_id, verification_id, *, lock=False):
    """The OTP verification ``verification_id`` of project ``project_id``, or ``None`` (Task 4.2.2).

    The project is part of the query, not a check after it: a verification that belongs to
    another project, a link verification (``type = 'link'``) and an id that does not exist
    all come back as the same ``None``, so the caller cannot tell them apart and an id
    from one customer is worthless to another. ``verification_id`` must already have the
    format checked (``app/api_validation.py``).

    ``lock=True`` (Task 4.2.3) reads the row with ``SELECT ... FOR UPDATE``. The lock belongs
    to the current transaction and is released only by the caller's ``commit()`` or
    ``rollback()``, so the caller keeps the transaction open across the WHOLE check and
    update (read state, compare the code, change ``attempts`` or ``status``) and no second
    request can read the row in between. That is what stops N parallel requests with the
    right code from all succeeding, and parallel wrong codes from skipping the attempt
    limit. The row is re-read from the database (``populate_existing``), never from the
    session's memory. Only this one row is locked. The wait is capped by
    ``LOCK_TIMEOUT_MS`` (``SET LOCAL``, so it ends with the transaction): a request that
    cannot get the lock in time raises ``VerificationReadError`` instead of hanging. Nothing
    slow (no network call) may happen while the lock is held.

    Without ``lock`` this is a plain read. Raises ``VerificationReadError`` (after a
    rollback, which also releases any lock) if the database fails.
    """
    statement = select(Verification).where(
        Verification.id == verification_id,
        Verification.project_id == project_id,
        Verification.type == "otp",
    )
    try:
        if lock:
            db.session.execute(text(f"SET LOCAL lock_timeout = {int(LOCK_TIMEOUT_MS)}"))
            statement = statement.with_for_update().execution_options(populate_existing=True)
        return db.session.execute(statement).scalar_one_or_none()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Reading a verification failed (%s).", type(exc).__name__)  # class only
        raise VerificationReadError() from None


def get_link_verification(token, *, lock=False):
    """The usable link verification that ``token`` opens, or ``None`` (Task 4.4.4).

    The caller of the link endpoint has no API key: the token IS the credential, so the row is
    found by the SHA-256 of the token alone (``verifications.token_hash`` is indexed, not unique;
    256 random bits make a second match impossible in practice, and a second match would raise
    and be answered as an error, never as a success). ``type = 'link'`` is part of the query.

    ``None`` is the one answer for every case where the caller must learn nothing:

    * a value that is not shaped like a token (checked first, **no query is made**);
    * no row has that hash;
    * the row's project is disabled or its owner's account is deactivated (the same rule as
      ``@require_api_key``: a stopped project does not complete verifications). The row is left
      exactly as it was.

    ``lock=True`` reads the row with ``SELECT ... FOR UPDATE`` exactly like
    ``get_project_otp_verification``: the lock lasts until the caller's ``commit()`` or
    ``rollback()``, so two clicks on the same link cannot both read it as ``sent``, the row is
    re-read from the database (``populate_existing``), a wait is capped by ``LOCK_TIMEOUT_MS``
    (``SET LOCAL``) and nothing slow may happen while the lock is held. The project and owner are
    read with a second, plain query on the same transaction (only the verification row is
    locked). Raises ``VerificationReadError`` (after a rollback, which also releases the lock) if
    the database fails.
    """
    if not is_valid_link_token_format(token):
        return None
    statement = select(Verification).where(
        Verification.token_hash == hash_link_token(token),
        Verification.type == "link",
    )
    try:
        if lock:
            db.session.execute(text(f"SET LOCAL lock_timeout = {int(LOCK_TIMEOUT_MS)}"))
            statement = statement.with_for_update().execution_options(populate_existing=True)
        verification = db.session.execute(statement).scalar_one_or_none()
        if verification is None:
            return None
        owner = db.session.execute(
            select(Project.status, User.is_active)
            .select_from(Project)
            .join(User, Project.user_id == User.id)
            .where(Project.id == verification.project_id)
        ).one_or_none()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Reading a link verification failed (%s).", type(exc).__name__)  # class only
        raise VerificationReadError() from None
    if owner is None or owner.status != PROJECT_STATUS_ACTIVE or not owner.is_active:
        return None
    return verification


# What ``state_problem`` can answer (Task 4.2.4). Each maps to one API error code.
PROBLEM_ALREADY_VERIFIED = "already_verified"
PROBLEM_LOCKED = "too_many_attempts"
PROBLEM_EXPIRED = "expired"
PROBLEM_NOT_SENT = "not_sent"


def state_problem(verification, now):
    """Why ``verification`` cannot be checked against a code right now, or ``None`` (Task 4.2.4).

    Checks run in this order and the first that applies wins:

    1. ``verified``: already completed (a second success is never possible).
    2. ``locked``: too many wrong codes. The code is not looked at.
    3. ``expired``: the status says so, or the row is ``sent`` and ``expires_at`` is not in
       the future (``now >= expires_at``; the expiry instant itself is already too late).
       The caller must then call ``mark_expired`` so the stored status matches.
    4. ``pending`` or ``failed``: no code was delivered. A ``pending`` row is a send in
       progress (or one that died before mailing); a ``failed`` row had its send refused, but
       a timeout can mean Gmail delivered anyway (see ``otp_delivery.py``), so its code must
       never be accepted either.

    Only a ``sent`` row that is still in time passes. Time-based expiry applies to ``sent``
    rows only: marking a ``failed`` row ``expired`` would overwrite why it is unusable, and
    a ``pending`` row is still owned by the request that is sending it. Both stay refused as
    ``not_sent`` whatever the clock says. ``now`` must be timezone-aware.

    Pure: reads the row, changes nothing, makes no query.
    """
    status = verification.status
    if status == VERIFICATION_STATUS_VERIFIED:
        return PROBLEM_ALREADY_VERIFIED
    if status == VERIFICATION_STATUS_LOCKED:
        return PROBLEM_LOCKED
    if status == VERIFICATION_STATUS_EXPIRED:
        return PROBLEM_EXPIRED
    if status == VERIFICATION_STATUS_SENT:
        return PROBLEM_EXPIRED if now >= verification.expires_at else None
    # pending, failed, and any status this code does not know: nothing was delivered.
    return PROBLEM_NOT_SENT


def link_state_problem(verification, now):
    """Why the link of ``verification`` cannot be used right now, or ``None`` (Task 4.4.4).

    The answers are the vocabulary of ``state_problem`` (``already_verified``, ``expired``,
    ``not_sent``), in this order, the first that applies wins:

    1. ``verified``: the link was already used (a link works once).
    2. ``expired``: the status says so, or the row is ``sent`` and ``expires_at`` is not in the
       future (``now >= expires_at``; the expiry instant itself is too late). The caller must then
       call ``mark_expired`` so the stored status matches.
    3. everything else that is not ``sent``: ``not_sent``. That is ``pending`` (a send still in
       progress, or one that died before mailing), ``failed`` (the mail was refused, but a
       timeout can mean Gmail delivered it anyway, so its link must never work), and the
       statuses an OTP uses to count wrong codes (``locked``), which a link row never has: it
       is refused too, never answered as ``too_many_attempts``.

    Only a ``sent`` row that is still in time passes. As for codes, time-based expiry applies to
    ``sent`` rows only (a ``failed`` row keeps the reason it is unusable; a ``pending`` row still
    belongs to the request that is sending it). ``now`` must be timezone-aware. Pure: reads the
    row, changes nothing, makes no query.
    """
    status = verification.status
    if status == VERIFICATION_STATUS_VERIFIED:
        return PROBLEM_ALREADY_VERIFIED
    if status == VERIFICATION_STATUS_EXPIRED:
        return PROBLEM_EXPIRED
    if status == VERIFICATION_STATUS_SENT:
        return PROBLEM_EXPIRED if now >= verification.expires_at else None
    return PROBLEM_NOT_SENT


# Statuses an OTP may be resent from (Tasks 4.3.2 and 4.3.4): a code that was delivered and is
# still live (``sent``), a send that has not finished (``pending``), and a resend whose mail was
# refused (``failed``; the customer must be able to try again, and the old code is already
# replaced, so nothing stale can be verified). A ``failed`` row only ever has an id the client
# knows if it came from a resend: ``/otp/send`` answers an error, without an id, when its mail
# fails. One place, so the rule changes with one edit and one test.
RESENDABLE_STATUSES = (VERIFICATION_STATUS_PENDING, VERIFICATION_STATUS_SENT, VERIFICATION_STATUS_FAILED)


def resend_problem(verification, now):
    """Why ``verification`` cannot be resent right now, or ``None`` (Tasks 4.3.2 and 4.3.4).

    Same answers as ``state_problem`` so a caller sees one vocabulary, in this order:

    1. ``verified``: already completed (``already_verified``).
    2. ``locked``: too many wrong codes (``too_many_attempts``). A locked row is final; the
       customer starts again with ``/otp/send``.
    3. ``expired``: the status says so, or the row is ``sent`` or ``failed`` and ``expires_at``
       is not in the future (``now >= expires_at``). The caller must then call ``mark_expired``
       (which writes only for ``sent``; a ``failed`` row keeps its status). A resend does NOT
       revive an expired verification: the stored and the time-based case answer alike, so
       whether a row can be resent never depends on whether someone happened to call verify.
    4. any status this code does not know: no code was delivered (``not_sent``).

    ``pending``, ``sent`` and ``failed`` (the last two still in time) return ``None``. A
    ``pending`` row is still owned by the send that created it, so the clock does not expire it.
    The cooldown and the resend limit are ``resend_block``, the new code is ``begin_resend``.
    Pure: no query, no write.
    """
    status = verification.status
    if status == VERIFICATION_STATUS_VERIFIED:
        return PROBLEM_ALREADY_VERIFIED
    if status == VERIFICATION_STATUS_LOCKED:
        return PROBLEM_LOCKED
    if status == VERIFICATION_STATUS_EXPIRED:
        return PROBLEM_EXPIRED
    if status not in RESENDABLE_STATUSES:
        return PROBLEM_NOT_SENT
    if status in (VERIFICATION_STATUS_SENT, VERIFICATION_STATUS_FAILED) and now >= verification.expires_at:
        return PROBLEM_EXPIRED
    return None


# What ``resend_block`` can answer (Task 4.3.3). Each is an API error code.
BLOCK_LIMIT_REACHED = "resend_limit_reached"
BLOCK_COOLDOWN = "cooldown_active"


@dataclass(frozen=True)
class ResendBlock:
    """Why a resend is refused: an error ``code`` and, for the cooldown, the seconds to wait."""

    code: str
    retry_after: int | None = None


def resend_block(verification, *, cooldown_seconds, max_resends, now):
    """The limit or cooldown that stops a resend of ``verification`` right now, or ``None`` (Task 4.3.3).

    Call after ``resend_problem`` returned ``None``. Two checks, the first that applies wins:

    1. ``resend_count >= max_resends``: ``resend_limit_reached``. Checked first because it is
       permanent for this verification; telling the caller to "wait" would be a lie. A project
       with ``max_resends == 0`` has resend switched off and always answers this.
    2. fewer than ``cooldown_seconds`` since the last mail: ``cooldown_active`` with
       ``retry_after``, the whole seconds still to wait (rounded UP, at least 1, so a caller
       who waits exactly that long is never refused again). The clock starts at
       ``last_sent_at`` (the last time a send was started for this row: ``begin_resend`` sets
       it, and a delivery that Gmail accepts sets it again), or at
       ``created_at`` when nothing was ever delivered (a ``pending`` row: its first send may
       still be running, so an instant resend must not cross with it). The instant the
       cooldown ends is allowed (``elapsed >= cooldown``).

    The two numbers come from the project's CURRENT settings (the caller reads them at
    request time), not from the row, so a changed setting also applies to codes in flight.
    ``now`` must be timezone-aware. Pure: no query, no write.
    """
    if verification.resend_count >= max_resends:
        return ResendBlock(BLOCK_LIMIT_REACHED)
    started = verification.last_sent_at or verification.created_at
    waited = (now - started).total_seconds()
    if waited < cooldown_seconds:
        return ResendBlock(BLOCK_COOLDOWN, max(1, math.ceil(cooldown_seconds - waited)))
    return None


def begin_resend(verification, *, expiry_minutes, now):
    """Replace the code of a locked, resendable row and commit (Task 4.3.4). Returns ``NewOtp``.

    Call on a row that passed ``resend_problem`` and ``resend_block``, inside the caller's row
    lock. One UPDATE, one commit, which also releases the lock before anything slow happens:

    * a new code, and its keyed hash replaces the old one, so the old code can never be accepted
      again (a verify that arrives next finds the row ``pending`` and is refused as ``not_sent``);
    * ``expires_at`` becomes ``now + expiry_minutes`` (the project's current setting) and
      ``attempts`` goes back to 0, so a resend gives the recipient a fresh window;
    * ``resend_count`` goes up by one, counted when the resend starts, so a mail that fails
      still uses one resend (a caller cannot hammer Gmail through a failing sender);
    * ``last_sent_at`` becomes ``now``, which starts the cooldown at once. Two resends of the
      same row can therefore not overlap: the second one meets the cooldown (or ``pending``
      rows' cooldown) until the first has finished or the cooldown has run out;
    * ``status`` becomes ``pending``, the same "send in progress" state ``/otp/send`` uses, and
      the caller then mails the code with ``deliver_otp``, which moves the row to ``sent`` only
      after Gmail accepted the mail and to ``failed`` otherwise.

    The recipient is not touched: it stays what the row stored. ``now`` must be timezone-aware.
    The plaintext code exists only in the returned ``NewOtp``. Raises ``VerificationStoreError``
    after a rollback if the write fails, leaving the row as it was.
    """
    verification_id = verification.id  # the commit below expires the object
    code = generate_otp()
    expires_at = now + timedelta(minutes=expiry_minutes)
    try:
        verification.code_hash = hash_otp(current_app.config["SECRET_KEY"], verification_id, code)
        verification.expires_at = expires_at
        verification.attempts = 0
        verification.resend_count = verification.resend_count + 1
        verification.last_sent_at = now
        verification.status = VERIFICATION_STATUS_PENDING
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Starting a resend failed (%s).", type(exc).__name__)  # class only
        raise VerificationStoreError() from None
    return NewOtp(verification_id=verification_id, expires_at=expires_at,
                  status=VERIFICATION_STATUS_PENDING, code=code)


def mark_expired(verification):
    """Store ``expired`` on a locked row and commit (releases the lock). Task 4.2.4.

    Only a ``sent`` row changes; a row already ``expired`` is left alone (no write). Raises
    ``VerificationStoreError`` after a rollback if the database refuses.
    """
    if verification.status != VERIFICATION_STATUS_SENT:
        return
    try:
        verification.status = VERIFICATION_STATUS_EXPIRED
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Marking a verification expired failed (%s).", type(exc).__name__)  # class only
        raise VerificationStoreError() from None


def check_code(verification, code):
    """Compare ``code`` with the row's stored hash; count a miss; lock at the limit (4.2.5, 4.2.6).

    Call on a locked row that passed ``state_problem``. Returns ``None`` when the code is
    right (nothing is written: success is 4.2.7), otherwise the attempts still allowed:

    * a wrong code adds one to ``attempts``; when that reaches ``max_attempts`` the status
      becomes ``locked`` in the same write, so the count and the lock-out cannot be separated.
      The miss that locks still returns ``0`` (the caller answers ``invalid_code``); every later
      request is refused by ``state_problem`` as ``locked`` before any code is compared.
    * a row that is already at ``max_attempts`` but not marked ``locked`` (it should not
      exist; a repair for rows written by older code) is locked without comparing the code and
      ``-1`` is returned.

    Every write is **committed** here (the count must survive the caller's final rollback, and
    the commit releases the row lock). Raises ``VerificationStoreError`` after a rollback if
    the write fails.
    """
    already_out = verification.attempts >= verification.max_attempts
    if not already_out and otp_matches(
            current_app.config["SECRET_KEY"], verification.id, code, verification.code_hash):
        return None
    try:
        if already_out:
            remaining = -1
        else:
            verification.attempts += 1
            remaining = verification.max_attempts - verification.attempts
        if verification.attempts >= verification.max_attempts:
            verification.status = VERIFICATION_STATUS_LOCKED
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Counting a wrong code failed (%s).", type(exc).__name__)  # class only
        raise VerificationStoreError() from None
    return remaining


def mark_verified(verification):
    """Record a successful check on a locked row and commit (Task 4.2.7; also used for links, 4.4.4).

    Sets ``status = verified`` and ``verified_at`` and **clears ``code_hash``**, so the code is
    spent: it cannot be checked again, and a copy of the table no longer holds anything to
    brute-force for this row. (A link row has no ``code_hash``, so for a link this only sets the
    status and the time; its ``token_hash`` stays on purpose, so a second click can be told apart
    from an unknown link, and a 256-bit token's hash gives nothing to brute-force.) Everything happens in one UPDATE inside the caller's row lock;
    the caller has already seen the row as ``sent`` and in time under that same lock, so two
    parallel requests with the right code cannot both get here (the second one waits for the
    lock, then reads ``verified``). Returns ``verified_at``. Raises ``VerificationStoreError``
    after a rollback if the write fails, leaving the row as it was.
    """
    moment = utcnow()
    try:
        verification.status = VERIFICATION_STATUS_VERIFIED
        verification.verified_at = moment
        verification.code_hash = None
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        _log.error("Marking a verification verified failed (%s).", type(exc).__name__)  # class only
        raise VerificationStoreError() from None
    return moment
