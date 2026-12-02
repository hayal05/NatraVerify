"""The public JSON API, mounted at ``/api/v1`` (Task 2.3.1).

Callers are other programs, not browsers, and they authenticate with an API key
in the ``Authorization`` header (Task 2.3.3), never with the website's session
cookie. That is why the whole blueprint is exempt from CSRF protection: CSRF
attacks work by making a browser attach its cookies to a forged request, and this
API does not look at cookies. Requests under ``/api/`` also skip loading the
session user (see ``app/auth.py``), so no cookie can ever grant access here.

Errors under ``/api/`` are JSON (``{"error": {"code", "message"}}``), see
``app/api_errors.py``. Every endpoint here uses ``@require_api_key`` and works on
``g.project``, the project that owns the key: there is no way to name another one.

Endpoints:

* ``GET /api/v1/project`` (Task 2.3.6)
* ``POST /api/v1/otp/send`` (Tasks 4.1.5 to 4.1.8: checks the project has a usable primary
  sender, saves the request, then mails the code through that sender; an optional
  ``Idempotency-Key`` header makes a retry safe)
* ``POST /api/v1/links/send`` (Task 4.4.3: like ``/otp/send`` but mails a verification link;
  ``redirect_url`` is validated but not supported until 4.4.6)
* ``GET /api/v1/links/verify/<token>`` (Task 4.4.4): the ONE endpoint here without an API key. It
  is the address inside the mailed link, opened by the person who got the mail, so it has no
  ``Authorization`` header; the token in the path is the credential. See ``links_verify``.
* ``POST /api/v1/otp/verify`` (Task 4.2: validates the body, finds the verification in the
  calling project under a row lock, checks its state, compares the code, counts misses, locks
  at the limit, and on success marks it ``verified``: ``200``)
* ``POST /api/v1/otp/resend`` (Task 4.3: validates the body, finds the verification in the
  calling project under a row lock, checks it may be resent, enforces the resend limit and the
  cooldown, then replaces the code, restarts the expiry and attempts, and mails the new code:
  ``200``)
"""
from datetime import timezone

from flask import Blueprint, g, jsonify, request

from .api_auth import require_api_key
from .api_errors import ApiError
from .api_validation import (
    parse_idempotency_key,
    parse_links_send_request,
    parse_otp_resend_request,
    parse_otp_send_request,
    parse_otp_verify_request,
)
from .extensions import csrf, db
from .idempotency import (
    IN_PROGRESS_RETRY_AFTER_SECONDS,
    OUTCOME_CONFLICT,
    OUTCOME_IN_PROGRESS,
    OUTCOME_REPLAY,
    IdempotencyStoreError,
    claim_key,
    finish_key,
    release_key,
    request_fingerprint,
)
from .models import VERIFICATION_STATUS_SENT, VERIFICATION_STATUS_VERIFIED
from .link_pages import LINK_PAGES, page_response, wants_html
from .links import LinkBaseUrlError
from .otp_delivery import SenderReadError, deliver_link, deliver_otp, primary_sender_problem
from .verifications import (
    VerificationReadError,
    VerificationStoreError,
    begin_resend,
    check_code,
    create_link_verification,
    create_otp_verification,
    get_link_verification,
    get_project_otp_verification,
    link_state_problem,
    mark_expired,
    mark_verified,
    resend_block,
    resend_problem,
    state_problem,
    utcnow,
)

bp = Blueprint("api", __name__, url_prefix="/api/v1")

# Safe only because nothing in this blueprint authenticates by cookie.
csrf.exempt(bp)


def project_to_dict(project):
    """The public view of a project. An explicit allowlist: a column added to the
    model later (owner, internal flags) is not exposed until it is listed here."""
    return {
        "id": project.id,
        "name": project.name,
        "status": project.status,
        "settings": {
            "otp_expiry_minutes": project.otp_expiry_minutes,
            "otp_max_attempts": project.otp_max_attempts,
            "link_expiry_minutes": project.link_expiry_minutes,
        },
    }


@bp.get("/project")
@require_api_key
def get_project():
    response = jsonify(project_to_dict(g.project))
    response.headers["Cache-Control"] = "no-store"  # per-key data: never cached by a proxy
    return response


def iso_utc(moment):
    """``2026-12-02T09:30:15Z``: UTC, whole seconds (rounded down, so never later than the real expiry)."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _otp_sent_response(verification_id, expires_at, *, replayed=False, status_code=201):
    """The success answer of ``/otp/send`` (``201``) and ``/otp/resend`` (``200``): the id,
    ``sent`` and the expiry. Never the code."""
    response = jsonify({
        "verification_id": verification_id,
        "status": VERIFICATION_STATUS_SENT,
        "expires_at": iso_utc(expires_at),
    })
    response.status_code = status_code
    response.headers["Cache-Control"] = "no-store"
    if replayed:
        response.headers["Idempotent-Replayed"] = "true"
    return response


def _send_otp(project, project_id, expiry_minutes, fields):
    """Check the sender, save the row and mail the code. Returns ``NewOtp`` or raises ``ApiError``.

    ``project_id`` and ``expiry_minutes`` are plain values the caller read first: the key claim,
    the sender check and the commit inside ``create_otp_verification`` each end a transaction
    and expire the project, and none of them must be able to fail that read.
    """
    try:
        problem = primary_sender_problem(project_id)
    except SenderReadError:
        raise ApiError("internal_error") from None
    if problem:
        raise ApiError("no_sender_connected")
    try:
        created = create_otp_verification(project, fields["email"], fields["purpose"])
    except VerificationStoreError:
        raise ApiError("internal_error") from None
    delivery = deliver_otp(project_id, fields["email"], created, expiry_minutes)
    if not delivery.ok:
        if delivery.sender_missing:  # removed or flagged between the check and the send
            raise ApiError("no_sender_connected")
        raise ApiError("internal_error" if delivery.internal else "delivery_failed")
    return created


@bp.post("/otp/send")
@require_api_key
def otp_send():
    """Create an OTP request for ``g.project`` and mail the code (Tasks 4.1.5 to 4.1.8).

    Order: auth (401), body (400), ``Idempotency-Key`` header (400), the key itself (replay
    ``201``, ``409 idempotency_conflict`` or ``409 idempotency_in_progress``), then the sender
    check (``409 no_sender_connected``, nothing saved), then save and send.

    The row is saved and committed as ``pending``, then the code is mailed through the
    project's primary sender (``app/otp_delivery.py``) and the row becomes ``sent`` only after
    Gmail accepted the message, otherwise ``failed``. Answers ``201`` with ``verification_id``,
    ``status`` (``sent``) and ``expires_at``, never the code. If the mail did not leave the
    answer is ``502 delivery_failed`` (``409 no_sender_connected`` if the sender disappeared in
    the meantime; ``500 internal_error`` when the fault is ours); the failed row is never usable.

    With an ``Idempotency-Key`` (``app/idempotency.py`` has the rules) the key is claimed before
    anything is saved. A request that sent nothing gives the key back, so the same key can be
    retried; only a mail Gmail accepted is remembered, and a repeat of that request gets the
    first answer again with ``Idempotent-Replayed: true`` and sends nothing. The final response
    shape is settled in 4.1.9.
    """
    fields = parse_otp_send_request()
    key = parse_idempotency_key()
    project_id = g.project.id
    expiry_minutes = g.project.otp_expiry_minutes
    claim = None
    if key is not None:
        fingerprint = request_fingerprint("otp.send", fields["email"], fields["purpose"])
        try:
            result = claim_key(project_id, key, fingerprint)
        except IdempotencyStoreError:
            raise ApiError("internal_error") from None
        if result.outcome == OUTCOME_REPLAY:
            return _otp_sent_response(result.replay.verification_id, result.replay.expires_at, replayed=True)
        if result.outcome == OUTCOME_CONFLICT:
            raise ApiError("idempotency_conflict")
        if result.outcome == OUTCOME_IN_PROGRESS:
            raise ApiError("idempotency_in_progress",
                           headers={"Retry-After": str(IN_PROGRESS_RETRY_AFTER_SECONDS)})
        claim = result.claim
    try:
        created = _send_otp(g.project, project_id, expiry_minutes, fields)
    except BaseException:  # nothing was sent: give the key back (``release_key`` never raises)
        if claim is not None:
            release_key(claim)
        raise
    if claim is not None:
        finish_key(claim, created.verification_id)
    return _otp_sent_response(created.verification_id, created.expires_at)


def _send_link(project, project_id, expiry_minutes, fields):
    """Check the sender, save the row and mail the link. Returns ``NewLink`` or raises ``ApiError``.

    Same shape and same reasons for plain values as ``_send_otp``. A server without a usable
    ``APP_BASE_URL`` answers ``internal_error`` before a row is saved.
    """
    try:
        problem = primary_sender_problem(project_id)
    except SenderReadError:
        raise ApiError("internal_error") from None
    if problem:
        raise ApiError("no_sender_connected")
    try:
        created = create_link_verification(project, fields["email"], fields["purpose"])
    except (VerificationStoreError, LinkBaseUrlError):
        raise ApiError("internal_error") from None
    delivery = deliver_link(project_id, fields["email"], created, expiry_minutes)
    if not delivery.ok:
        if delivery.sender_missing:
            raise ApiError("no_sender_connected")
        raise ApiError("internal_error" if delivery.internal else "delivery_failed")
    return created


@bp.post("/links/send")
@require_api_key
def links_send():
    """Create a link verification for ``g.project`` and mail the link (Task 4.4.3).

    The same flow, order, answers and ``Idempotency-Key`` rules as ``/otp/send``: auth (401),
    body (400), key header (400), the key (replay ``201``, ``409 idempotency_conflict`` or
    ``409 idempotency_in_progress``), sender check (``409 no_sender_connected``, nothing
    saved), then the row is saved as ``pending`` and committed, the link is mailed through the
    primary sender, and the row becomes ``sent`` only after Gmail accepted it, otherwise
    ``failed`` (``502 delivery_failed``; ``500 internal_error`` when the fault is ours, which
    includes a missing ``APP_BASE_URL``, found before anything is saved). Answers ``201`` with
    ``verification_id``, ``status`` (``sent``) and ``expires_at``: never the token or the link.
    The link expires after the project's ``link_expiry_minutes``. The idempotency fingerprint
    names this endpoint, so a key used for ``/otp/send`` conflicts here.

    TEMPORARY (until Task 4.4.6): a ``redirect_url`` is valid in shape but nothing can honour
    it yet (no allowlist, nowhere to store it), so it is refused with ``400 validation_error``
    instead of being silently ignored.
    """
    fields = parse_links_send_request()
    if fields["redirect_url"] is not None:
        raise ApiError("validation_error", "'redirect_url' is not supported yet.")
    key = parse_idempotency_key()
    project_id = g.project.id
    expiry_minutes = g.project.link_expiry_minutes
    claim = None
    if key is not None:
        fingerprint = request_fingerprint("links.send", fields["email"], fields["purpose"])
        try:
            result = claim_key(project_id, key, fingerprint)
        except IdempotencyStoreError:
            raise ApiError("internal_error") from None
        if result.outcome == OUTCOME_REPLAY:
            return _otp_sent_response(result.replay.verification_id, result.replay.expires_at, replayed=True)
        if result.outcome == OUTCOME_CONFLICT:
            raise ApiError("idempotency_conflict")
        if result.outcome == OUTCOME_IN_PROGRESS:
            raise ApiError("idempotency_in_progress",
                           headers={"Retry-After": str(IN_PROGRESS_RETRY_AFTER_SECONDS)})
        claim = result.claim
    try:
        created = _send_link(g.project, project_id, expiry_minutes, fields)
    except BaseException:  # nothing was sent: give the key back (``release_key`` never raises)
        if claim is not None:
            release_key(claim)
        raise
    if claim is not None:
        finish_key(claim, created.verification_id)
    return _otp_sent_response(created.verification_id, created.expires_at)


# What the person who clicked a link is told (Task 4.4.4). Fixed texts about the link, not about a
# "code" (the standard messages in ``ERROR_CODES`` are written for ``/otp/verify``). Nothing here
# varies with the token, the recipient or the project.
LINK_VERIFY_MESSAGES = {
    "not_found": "This verification link is not valid.",
    "already_verified": "This verification link has already been used.",
    "expired": "This verification link has expired. Ask for a new one.",
    "not_sent": "This verification link cannot be used. Ask for a new one.",
    "method_not_allowed": "This link can only be opened with a normal page request.",
}

# The token is in the URL, so nothing about this answer may be cached or leak to another site
# through the ``Referer`` header (the result pages of ``app/link_pages.py`` repeat both).
_LINK_PRIVATE_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def _link_error(code, **extra_headers):
    return ApiError(code, LINK_VERIFY_MESSAGES.get(code), headers={**_LINK_PRIVATE_HEADERS, **extra_headers})


def _consume_link(token):
    """Find the link, lock it, check its state and mark it verified. Returns ``verified_at``.

    Every refusal is an ``ApiError`` (with the private headers), so the caller decides whether it is
    shown as JSON or as a page. The ``finally`` ends the transaction on every path: after the commit
    it is a no-op, otherwise it releases the row lock and the connection.
    """
    try:
        try:
            verification = get_link_verification(token, lock=True)
        except VerificationReadError:
            raise ApiError("internal_error", headers=_LINK_PRIVATE_HEADERS) from None
        if verification is None:
            raise _link_error("not_found")
        problem = link_state_problem(verification, utcnow())
        if problem is not None:
            if problem == "expired":
                try:
                    mark_expired(verification)  # commits; only a ``sent`` row is written
                except VerificationStoreError:
                    raise ApiError("internal_error", headers=_LINK_PRIVATE_HEADERS) from None
            raise _link_error(problem)
        try:
            return mark_verified(verification)  # commits, which releases the lock
        except VerificationStoreError:
            raise ApiError("internal_error", headers=_LINK_PRIVATE_HEADERS) from None
    finally:
        db.session.rollback()  # no-op after a commit; releases the lock and the connection


@bp.get("/links/verify/<token>")
def links_verify(token):
    """Complete a link verification: the address in the mailed link (Tasks 4.4.4 and 4.4.5).

    **No API key.** The person who clicks is not the customer's program and has no key; the
    43-character random token in the path is the only credential, and it opens exactly one
    verification (its SHA-256 is looked up; ``app/links.py`` explains why a plain hash is enough).
    The route is therefore marked ``public_by_token`` instead of ``requires_api_key``, and
    ``tests/test_api_auth_matrix.py`` lists it as the single allowed exception. It still never
    reads a cookie or an ``Authorization`` header (``load_current_user`` skips ``/api/``), so
    nothing the browser attaches can change the result.

    Order (``_consume_link``): the token is looked up and the row **locked** (``SELECT ... FOR
    UPDATE``, held until the transaction ends) by its hash: ``404 not_found`` for a malformed token
    (no query is made), an unknown one, and a link of a disabled project or deactivated account, all
    with the same body and headers. Then ``link_state_problem``: ``409 already_verified`` (a link
    works once), ``410 expired`` (a ``sent`` row past ``expires_at`` is stored as ``expired``
    first), ``409 not_sent`` (``pending`` or ``failed``). Only then the row becomes ``verified``
    with ``verified_at`` set, in one commit that also releases the lock, and the answer is ``200``.
    Because the status is read and changed under one lock, N parallel clicks give exactly one
    ``200`` and N-1 ``409``. A failed write is ``500 internal_error`` with the row unchanged, so
    the same link works when tried again.

    **Two kinds of answer, same status and same private headers (4.4.5).** A client that prefers
    HTML (every browser: ``app/link_pages.py``, ``wants_html``) gets a small result page; anything
    else (no ``Accept`` header, ``*/*``, ``application/json``) gets the JSON ``{status,
    verified_at}`` or ``{error: {code, message}}``. The page and the JSON are chosen only AFTER the
    outcome is known, so what the client asks for can never change what happens to the link.

    The answer carries no ``verification_id``, ``recipient`` or ``purpose``: whoever has the link is
    not necessarily the customer. Every answer, success or refusal, sends ``Cache-Control: no-store``
    and ``Referrer-Policy: no-referrer``. The token is never logged or put in a message or a page.

    ``HEAD`` is refused (``405``) without any database access: link scanners and some mail clients
    probe with HEAD and must not use the link up. A plain ``GET`` from a scanner still would
    (decided in Task 4.4.7: accepted and documented in ``docs/link-scanners.md``; a confirm page is Later L.2). ``redirect_url`` (4.4.6) is not stored yet, so
    nothing redirects.
    """
    if request.method == "HEAD":
        raise _link_error("method_not_allowed", Allow="GET")
    html = wants_html(request.accept_mimetypes)
    try:
        verified_at = _consume_link(token)
    except ApiError as exc:
        if html and exc.code in LINK_PAGES:
            return page_response(exc.code, exc.status)
        raise
    if html:
        return page_response("verified", 200)
    response = jsonify({"status": VERIFICATION_STATUS_VERIFIED, "verified_at": iso_utc(verified_at)})
    response.headers.update(_LINK_PRIVATE_HEADERS)
    return response


links_verify.public_by_token = True  # the one /api/v1 view that is open without a key (see above)


# The documented answers of ``POST /api/v1/otp/verify`` (Task 4.2.8): (HTTP status, code, meaning).
# ``docs/otp-verify.md`` shows the same table and ``tests/test_otp_verify_responses.py`` fails if
# the two, ``ERROR_CODES`` or the real behaviour disagree. Change all of them together.
OTP_VERIFY_RESPONSES = (
    (200, "verified", "The code was right; the verification is now ``verified``."),
    (400, "invalid_code", "Wrong code. The error carries ``attempts_remaining``; 0 means it is now locked."),
    (400, "validation_error", "The body is not valid (nothing was read or counted)."),
    (404, "not_found", "No such verification for this project (also another project's id)."),
    (409, "already_verified", "The verification was already completed; a code works only once."),
    (409, "not_sent", "No code was delivered (still ``pending`` or ``failed``). Request a new code."),
    (410, "expired", "The code has expired. Request a new code."),
    (429, "too_many_attempts", "Locked after too many wrong codes. Request a new code."),
)


@bp.post("/otp/verify")
@require_api_key
def otp_verify():
    """Check a code against an OTP verification of ``g.project`` (Task 4.2, in progress).

    Order: auth (401), body (400), then the verification is loaded and **locked** (Task 4.2.3,
    ``SELECT ... FOR UPDATE``, held until the transaction ends) by id **and** the key's
    project (``404 not_found`` for a missing id, another project's id and a link
    verification alike: one answer, nothing to tell them apart). The code is not checked
    yet (4.2.5 to 4.2.7). Task 4.2.4 checks the state, in this order: ``409 already_verified``,
    ``429 too_many_attempts`` (locked), ``410 expired`` (a ``sent`` row past ``expires_at`` is
    stored as ``expired`` first), ``409 not_sent`` (``pending`` or ``failed``). Then the
    code (4.2.5): compared with ``hmac.compare_digest`` on the keyed hash; a wrong code adds one
    to ``attempts``, commits, and answers ``400 invalid_code`` with ``attempts_remaining``. A
    right code (4.2.7) marks the row ``verified``, sets ``verified_at``, clears ``code_hash`` (the
    code is spent) in one commit and answers ``200 {verification_id, status, verified_at}``;
    the row lock makes a second parallel success impossible (it reads ``verified``: 409).
    The transaction is ended before answering.
    """
    fields = parse_otp_verify_request()
    # The row is locked (``FOR UPDATE``) until this request's transaction ends. Every later
    # step of the check (4.2.4 to 4.2.7) happens inside this ``try`` and finishes with a
    # ``commit()`` when it changed something; ``finally`` ends the transaction otherwise.
    try:
        try:
            verification = get_project_otp_verification(g.project.id, fields["verification_id"], lock=True)
        except VerificationReadError:
            raise ApiError("internal_error") from None
        if verification is None:
            raise ApiError("not_found")
        problem = state_problem(verification, utcnow())
        if problem is not None:
            if problem == "expired":
                try:
                    mark_expired(verification)  # commits; a row already ``expired`` is not written
                except VerificationStoreError:
                    raise ApiError("internal_error") from None
            raise ApiError(problem)
        try:
            remaining = check_code(verification, fields["code"])  # a miss is counted and committed
        except VerificationStoreError:
            raise ApiError("internal_error") from None
        if remaining == -1:  # no attempts left; the lock-out itself is 4.2.6
            raise ApiError("too_many_attempts")
        if remaining is not None:
            raise ApiError("invalid_code", details={"attempts_remaining": remaining})
        try:
            verified_at = mark_verified(verification)  # spends the code; commits
        except VerificationStoreError:
            raise ApiError("internal_error") from None
        response = jsonify({
            "verification_id": verification.id,
            "status": VERIFICATION_STATUS_VERIFIED,
            "verified_at": iso_utc(verified_at),
        })
        response.headers["Cache-Control"] = "no-store"
        return response
    finally:
        db.session.rollback()  # no-op after a commit; releases the lock and the connection


@bp.post("/otp/resend")
@require_api_key
def otp_resend():
    """Resend the code of an OTP verification of ``g.project`` with a NEW code (Task 4.3).

    Order: auth (401), body (400: only ``verification_id``), then the verification is loaded
    and **locked** by id **and** the key's project and type (``404 not_found``: the same answer
    for a missing id, another project's id and a link verification, exactly as in ``/otp/verify``).
    Then the state (``resend_problem``): ``409 already_verified``, ``429 too_many_attempts``
    (locked), ``410 expired`` (a ``sent`` or ``failed`` row past ``expires_at``; a ``sent`` one is
    stored as ``expired`` first) and ``409 not_sent`` (an unknown status). ``pending``, ``sent``
    and ``failed`` rows in time pass. Then (4.3.3, ``resend_block``, with the project's settings
    read at the start of the request): ``409 resend_limit_reached`` when ``resend_count`` has
    reached ``otp_max_resends`` (0 = resend off), else ``429 cooldown_active`` with
    ``Retry-After`` and ``retry_after_seconds`` while less than ``otp_resend_cooldown_seconds``
    have passed since the last send was started. Then the project's primary sender is checked
    (``409 no_sender_connected``, nothing changed, the resend is not used up).

    Only now does anything change (4.3.4, ``begin_resend``, one commit under the same lock): a new
    code and hash replace the old one, ``expires_at`` restarts from the project's expiry setting,
    ``attempts`` goes back to 0, ``resend_count`` goes up by one, ``last_sent_at`` is set (the
    cooldown starts) and the status is ``pending``. The commit releases the row lock; the code is
    then mailed to the **stored** recipient (never one from the request) through the primary
    sender (``deliver_otp``, as in ``/otp/send``), which marks the row ``sent`` only after Gmail
    accepted the mail and ``failed`` otherwise. Success is ``200`` with ``verification_id``,
    ``status`` (``sent``) and the new ``expires_at``, never the code. A mail that did not leave is
    ``502 delivery_failed`` (``409 no_sender_connected`` if the sender vanished in the meantime,
    ``500 internal_error`` when the fault is ours); that resend stays counted, the old code is
    already dead, and the caller may resend again once the cooldown has passed.
    The transaction is ended before answering.
    """
    fields = parse_otp_resend_request()
    # Plain values, read before anything can commit and expire the project object.
    project_id = g.project.id
    cooldown_seconds = g.project.otp_resend_cooldown_seconds
    max_resends = g.project.otp_max_resends
    expiry_minutes = g.project.otp_expiry_minutes
    try:
        try:
            verification = get_project_otp_verification(project_id, fields["verification_id"], lock=True)
        except VerificationReadError:
            raise ApiError("internal_error") from None
        if verification is None:
            raise ApiError("not_found")
        problem = resend_problem(verification, utcnow())
        if problem is not None:
            if problem == "expired":
                try:
                    mark_expired(verification)  # commits; only a ``sent`` row is written
                except VerificationStoreError:
                    raise ApiError("internal_error") from None
            raise ApiError(problem)
        block = resend_block(
            verification, cooldown_seconds=cooldown_seconds, max_resends=max_resends, now=utcnow())
        if block is not None:
            if block.retry_after is None:
                raise ApiError(block.code)
            raise ApiError(block.code, headers={"Retry-After": str(block.retry_after)},
                           details={"retry_after_seconds": block.retry_after})
        try:  # still inside the lock: a customer-side problem must not use up a resend
            sender_problem = primary_sender_problem(project_id, keep_transaction=True)
        except SenderReadError:
            raise ApiError("internal_error") from None
        if sender_problem:
            raise ApiError("no_sender_connected")
        recipient = verification.recipient  # read before the commit expires the row
        try:
            created = begin_resend(verification, expiry_minutes=expiry_minutes, now=utcnow())
        except VerificationStoreError:
            raise ApiError("internal_error") from None
        # The lock is released. The mail (slow, over the network) goes out without it.
        delivery = deliver_otp(project_id, recipient, created, expiry_minutes)
        if not delivery.ok:
            if delivery.sender_missing:  # removed or flagged between the check and the send
                raise ApiError("no_sender_connected")
            raise ApiError("internal_error" if delivery.internal else "delivery_failed")
        return _otp_sent_response(created.verification_id, created.expires_at, status_code=200)
    finally:
        db.session.rollback()  # no-op after a commit; releases the lock and the connection
