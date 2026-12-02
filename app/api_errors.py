"""Standard JSON errors for the public API (Task 2.3.2).

Every error under ``/api/`` has this shape and nothing else::

    {"error": {"code": "invalid_api_key", "message": "The API key is not valid."}}

``code`` is stable and meant for programs to branch on. ``message`` is for humans
and may change. Messages never contain secrets, codes, tokens, SQL or stack traces.

Error codes
-----------
=====================  ======  ===============================================
code                   status  meaning
=====================  ======  ===============================================
missing_api_key        401     No ``Authorization: Bearer`` header (or it is
                               malformed).
invalid_api_key        401     The key is unknown or does not match.
key_revoked            401     The key was revoked.
project_disabled       403     The key's project is disabled.
validation_error       400     The request body or parameters are invalid.
rate_limited           429     Too many requests; see ``Retry-After``.
not_found              404     The resource or path does not exist.
internal_error         500     Unexpected server error.
delivery_failed        502     The verification email could not be sent (4.1.6).
no_sender_connected    409     The project has no usable primary Gmail sender
                               (none connected, or it needs reconnecting) (4.1.7).
idempotency_conflict   409     The ``Idempotency-Key`` was already used with a
                               different request (4.1.8).
idempotency_in_progress 409    A request with this ``Idempotency-Key`` is still
                               being handled; see ``Retry-After`` (4.1.8).
bad_request            400     Generic: the request could not be understood.
forbidden              403     Generic: access denied.
method_not_allowed     405     Generic: wrong HTTP method for this path.
unsupported_media_type 415     A request with a body must be sent as
                               ``Content-Type: application/json`` (4.1.3).
payload_too_large      413     The request body is larger than the endpoint
                               accepts (4.1.3).
invalid_code           400     The code is wrong (``/otp/verify``, 4.2.5). The
                               error also carries ``attempts_remaining``.
already_verified       409     The verification was already completed
                               (``/otp/verify``, 4.2.4).
too_many_attempts      429     The verification is locked after too many wrong
                               codes (``/otp/verify``, 4.2.4).
expired                410     The code has expired (``/otp/verify``, 4.2.4).
not_sent               409     No code was delivered for this verification
                               (still ``pending``, or sending ``failed``)
                               (``/otp/verify``, 4.2.4; ``/otp/resend`` answers it for
                               a ``failed`` row, 4.3.2).
cooldown_active        429     A resend came before the project's cooldown ended
                               (``/otp/resend``, 4.3.3). The error carries
                               ``retry_after_seconds`` and the response a
                               ``Retry-After`` header.
resend_limit_reached   409     The verification was already resent as often as the
                               project allows, or resend is switched off (limit 0)
                               (``/otp/resend``, 4.3.3). Retrying will not help.
=====================  ======  ===============================================

``not_found``, ``already_verified``, ``expired`` and ``not_sent`` also answer
``GET /api/v1/links/verify/<token>`` (4.4.4), the link a person clicks, with their own fixed
messages about "this verification link" (``LINK_VERIFY_MESSAGES`` in ``app/api.py``); the status
and code are the ones in the table.

The first eight are the documented API codes. ``delivery_failed`` is the first endpoint
code (Task 4.1.6): the request was valid and was saved, but the email did not leave through
the project's sender. ``no_sender_connected`` (4.1.7) means nothing was saved or sent because
the customer has not connected a usable sender yet. ``idempotency_conflict`` and
``idempotency_in_progress`` (4.1.8) answer a reused ``Idempotency-Key`` (``app/idempotency.py``
has the rules). The last three are generic HTTP errors produced by the framework
(``app/errors.py``). Later tasks add endpoint codes (``no_sender_connected``,
``invalid_code`` and so on) by extending ``ERROR_CODES`` here, so this file stays the one
list.

Usage in a view::

    from .api_errors import ApiError
    raise ApiError("validation_error", "email must be a valid address")

or, when returning directly::

    return error_response("not_found")
"""
from flask import jsonify

# code -> (HTTP status, default message)
ERROR_CODES = {
    "missing_api_key": (401, "An API key is required. Send it as 'Authorization: Bearer <key>'."),
    "invalid_api_key": (401, "The API key is not valid."),
    "key_revoked": (401, "This API key has been revoked."),
    "project_disabled": (403, "This project is disabled."),
    "validation_error": (400, "The request is not valid."),
    "rate_limited": (429, "Too many requests. Try again later."),
    "not_found": (404, "The requested resource was not found."),
    "internal_error": (500, "An unexpected error occurred. Please try again in a moment."),
    "delivery_failed": (502, "The verification email could not be sent. Please try again in a moment."),
    "no_sender_connected": (
        409, "No working Gmail sender is connected for this project. Connect or reconnect one in the dashboard, then try again."),
    "idempotency_conflict": (
        409, "This Idempotency-Key was already used with a different request. Use a new key for a new request."),
    "idempotency_in_progress": (
        409, "A request with this Idempotency-Key is still being processed. Try again in a moment."),
    # Generic HTTP errors raised by the framework.
    "bad_request": (400, "The request could not be understood."),
    "forbidden": (403, "You do not have access to this resource."),
    "method_not_allowed": (405, "This endpoint does not accept that HTTP method."),
    "unsupported_media_type": (415, "Send the request body as JSON with 'Content-Type: application/json'."),
    "payload_too_large": (413, "The request body is too large."),
    "invalid_code": (400, "The code is not correct."),
    "already_verified": (409, "This verification has already been completed."),
    "too_many_attempts": (429, "Too many incorrect codes. Request a new code."),
    "expired": (410, "This code has expired. Request a new code."),
    "not_sent": (409, "No code was delivered for this verification. Request a new code."),
    "cooldown_active": (429, "A code was sent a moment ago. Wait before requesting it again."),
    "resend_limit_reached": (409, "This code cannot be resent again. Request a new code."),
}


class ApiError(Exception):
    """Raise from any API view to return a standard JSON error.

    ``status`` and ``message`` default to the registered values for ``code``.
    ``headers`` is for things like ``Retry-After``.
    """

    def __init__(self, code, message=None, status=None, headers=None, details=None):
        if code not in ERROR_CODES:
            raise ValueError(f"unknown API error code: {code!r}")
        default_status, default_message = ERROR_CODES[code]
        super().__init__(code)
        self.code = code
        self.message = message or default_message
        self.status = status or default_status
        self.headers = dict(headers or {})
        self.details = dict(details or {})  # extra fields inside ``error`` (``attempts_remaining``)
        # Authentication and authorization failures (Task 2.3.4): a 401 must say how
        # to authenticate (RFC 6750), and neither may be stored by a cache or proxy.
        if self.status == 401:
            self.headers.setdefault("WWW-Authenticate", 'Bearer realm="evaas"')
        if self.status in (401, 403):
            self.headers.setdefault("Cache-Control", "no-store")


def error_body(code, message, details=None):
    """The JSON body, as a plain dict. ``details`` adds fields next to ``code`` and ``message``."""
    return {"error": {"code": code, "message": message, **(details or {})}}


def error_response(code, message=None, status=None, headers=None, details=None):
    """Build ``(response, status)`` for a registered error code."""
    exc = ApiError(code, message, status, headers, details)
    resp = jsonify(error_body(exc.code, exc.message, exc.details))
    for name, value in exc.headers.items():
        resp.headers[name] = value
    return resp, exc.status
