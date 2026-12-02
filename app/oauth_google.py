"""Google OAuth callback (Task 3.1.5).

Google sends the person's browser back here after the consent screen, with either
``code`` and ``state`` or ``error`` and ``state``. This route does the checks that
come first:

1. someone must be signed in (the session user is the second half of the binding);
2. ``state`` must be known, unexpired, unused and created by that same user
   (``consume_state``, single use under a row lock);
3. the project it names must still exist and belong to that user;
4. Google's answer is looked at: ``error=access_denied`` is a cancel and gets a
   friendly message, other errors a generic one, and a missing ``code`` is an error.

5. ``code`` is exchanged for tokens (Task 3.1.6) and a response without a refresh
   token is a failure;
6. the granted scopes must include ``gmail.send`` (the person can untick it on
   Google's screen) and the id_token must name a verified address (Task 3.1.7).
7. the refresh token is encrypted and saved for the project's slot (Task 3.2.5:
   ``_complete_connection``, an upsert, so reconnecting replaces the old token).

A state marked ``system`` (Task 3.3.8) is the platform sender: it is accepted only for an admin
(``ADMIN_EMAILS``, checked again here), is saved to ``system_senders`` by
``_complete_system_connection``, and returns to the admin page. For anyone else it is refused
like any other bad state.

Rules for everything below: the person never sees which check failed (one message
for every bad state), Google's ``error`` and ``error_description`` are never shown or
logged as received, and ``code`` and ``state`` are never logged, stored or put in a
redirect. Every response is uncacheable and sends no Referer, because this URL
carries the authorization code.
"""
import logging

from flask import Blueprint, current_app, flash, g, redirect, request, url_for

from sqlalchemy.exc import IntegrityError

from .admin import is_admin
from .extensions import db
from .google_config import CALLBACK_PATH, google_status
from .google_oauth import (
    DEFAULT_TIMEOUT_SECONDS,
    KIND_MISSING_SCOPE,
    KIND_NETWORK,
    KIND_NO_ADDRESS,
    KIND_NO_REFRESH_TOKEN,
    KIND_REJECTED,
    KIND_UNAVAILABLE,
    GoogleOAuthError,
    exchange_code,
    verify_connection,
)
from .models import SENDER_STATUS_CONNECTED, EmailSender, Project, SystemSender
from .oauth_state import InvalidOAuthState, consume_state

bp = Blueprint("oauth_google", __name__)

MSG_SIGN_IN = "Please log in, then start connecting Gmail again."
MSG_INVALID = (
    "That Gmail connection attempt is not valid or has expired. "
    "Please start again from the Senders tab of your project."
)
MSG_CANCELLED = "Gmail connection cancelled. Nothing was changed."
MSG_GOOGLE_ERROR = "Google could not complete the connection. Please try again."
MSG_NETWORK = "Could not reach Google. Please try again in a few minutes."
MSG_NO_REFRESH_TOKEN = "Google did not allow EVaaS to keep sending access. Please try connecting again."
MSG_MISSING_SCOPE = (
    "Gmail was not connected because permission to send email was not granted. "
    "Please try again and leave the permission to send email ticked."
)
MSG_NO_ADDRESS = (
    "Google did not tell EVaaS which Gmail address was connected. "
    "Please try again and allow EVaaS to see your email address."
)
# Problems the person cannot fix by trying again (Task 3.1.8): our Google setup is wrong
# or Google refuses the app. They get a different message and the log gets an ERROR.
MSG_OPERATOR = (
    "Connecting Gmail is not working right now because of a problem with the service's "
    "setup. Please contact the administrator."
)
# Problems with the person's own Google account or browser, which they can act on.
MSG_ADMIN_POLICY = (
    "Your Google account's administrator does not allow this connection. "
    "Try a different Gmail account, or ask your administrator."
)
MSG_BROWSER = (
    "Google does not allow signing in from this kind of window. "
    "Open EVaaS in your regular web browser and try again."
)
# Chosen by the kind of failure; everything else gets MSG_GOOGLE_ERROR.
EXCHANGE_MESSAGES = {
    KIND_NETWORK: MSG_NETWORK,
    KIND_UNAVAILABLE: MSG_NETWORK,
    KIND_NO_REFRESH_TOKEN: MSG_NO_REFRESH_TOKEN,
    KIND_MISSING_SCOPE: MSG_MISSING_SCOPE,
    KIND_NO_ADDRESS: MSG_NO_ADDRESS,
}
MSG_CONNECTED = "Gmail account connected."
MSG_SYSTEM_CONNECTED = "Platform sender connected."
MSG_SAVE_FAILED = "Google accepted the request, but the connection could not be saved. Please try again."

# Error codes Google documents. Anything else is logged as "other", so nothing the
# caller controls ever reaches the log.
KNOWN_GOOGLE_ERRORS = frozenset({
    "access_denied", "admin_policy_enforced", "disallowed_useragent", "invalid_client",
    "invalid_request", "invalid_scope", "org_internal", "server_error",
    "temporarily_unavailable", "unauthorized_client", "unsupported_response_type",
})
# Google errors (from the redirect or the token endpoint) that mean our own setup is
# wrong: bad client, redirect URI, scope or grant type. Trying again cannot help.
OPERATOR_ERRORS = frozenset({
    "invalid_client", "invalid_scope", "unauthorized_client", "unsupported_response_type",
    "unsupported_grant_type", "redirect_uri_mismatch",
})
# Google's redirect ``error`` values that get their own message.
GOOGLE_ERROR_MESSAGES = {
    "admin_policy_enforced": MSG_ADMIN_POLICY,
    "org_internal": MSG_ADMIN_POLICY,
    "disallowed_useragent": MSG_BROWSER,
}
MAX_CODE_LENGTH = 2048


def _failure_message(exc):
    """The person's message for a ``GoogleOAuthError``; fixed text, chosen by kind."""
    if exc.kind == KIND_REJECTED and exc.google_error in OPERATOR_ERRORS:
        return MSG_OPERATOR
    return EXCHANGE_MESSAGES.get(exc.kind, MSG_GOOGLE_ERROR)


def _done(message, category, endpoint, **values):
    """Flash and redirect, with headers that keep the callback URL's data out of caches."""
    flash(message, category)
    response = redirect(url_for(endpoint, **values))
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _save_sender(project, slot, account):
    """Insert or update the (project, slot) sender with the checked account. No commit."""
    sender = db.session.execute(
        db.select(EmailSender).filter_by(project_id=project.id, slot=slot).with_for_update()
    ).scalar_one_or_none()
    if sender is None:
        sender = EmailSender(project_id=project.id, slot=slot)
        db.session.add(sender)
    sender.gmail_address = account.address
    sender.set_refresh_token(account.tokens.refresh_token)  # replaces any earlier ciphertext
    # A fresh connection starts clean: connected, never tested, no old error.
    sender.status = SENDER_STATUS_CONNECTED
    sender.last_tested_at = None
    sender.last_error = None


def _run_save(save, subject):
    """Run ``save`` and commit; True on success, False (after a rollback and a log line) on failure.

    Two callbacks racing for a new row may both try to insert: the loser hits the unique
    constraint, rolls back and runs ``save`` again, which then updates the winner's row.
    Failures log only the exception's class name (its text could carry a token).
    """
    try:
        for attempt in (1, 2):
            try:
                save()
                db.session.commit()
                break
            except IntegrityError:
                db.session.rollback()
                if attempt == 2:
                    raise
    except Exception as exc:  # noqa: BLE001 - nothing may put a token in a log or a page
        db.session.rollback()
        current_app.logger.error("Saving the Gmail sender failed for %s (%s)", subject, type(exc).__name__)
        return False
    return True


def _complete_connection(project, slot, account):
    """Save the checked connection and return ``(message, category)`` for the person.

    Stores ``account.tokens.refresh_token`` encrypted, with ``account.address``, for
    (``project``, ``slot``); an existing sender in that slot is updated (reconnect).
    """
    saved = _run_save(lambda: _save_sender(project, slot, account), f"project {project.id} slot {slot}")
    return (MSG_CONNECTED, "success") if saved else (MSG_SAVE_FAILED, "error")


def _save_system_sender(user, account):
    """Insert or update the one platform sender (Task 3.3.8). No commit."""
    sender = db.session.execute(
        db.select(SystemSender).filter_by(id=SystemSender.SINGLETON_ID).with_for_update()
    ).scalar_one_or_none()
    if sender is None:
        sender = SystemSender(id=SystemSender.SINGLETON_ID)
        db.session.add(sender)
    sender.gmail_address = account.address
    sender.set_refresh_token(account.tokens.refresh_token)  # replaces any earlier ciphertext
    sender.connected_by = user.id
    # A fresh connection starts clean: connected, never tested, no old error.
    sender.status = SENDER_STATUS_CONNECTED
    sender.last_tested_at = None
    sender.last_error = None


def _complete_system_connection(user, account):
    saved = _run_save(lambda: _save_system_sender(user, account), "the system sender")
    return (MSG_SYSTEM_CONNECTED, "success") if saved else (MSG_SAVE_FAILED, "error")


def _refuse(user_id, reason):
    current_app.logger.warning("Google OAuth callback refused for user %s (%s)", user_id, reason)
    return _done(MSG_INVALID, "error", "projects.index")


@bp.get(CALLBACK_PATH)
def callback():
    user = g.get("user")
    if user is None:
        # Nothing from the callback travels to the login page (no ``next``): the
        # person starts again after signing in.
        return _done(MSG_SIGN_IN, "error", "auth.login")

    try:
        consumed = consume_state(request.args.get("state"), user.id)
    except InvalidOAuthState as exc:
        return _refuse(user.id, exc.reason)

    if consumed.is_system:
        # Admin status is checked again here: it may have been removed since the click.
        if not is_admin(user):
            return _refuse(user.id, "target")
        project, subject = None, "the system sender"
        back = {"endpoint": "admin.system_sender"}
    else:
        project = db.session.get(Project, consumed.project_id) if consumed.project_id else None
        if project is None or project.user_id != user.id:
            return _refuse(user.id, "target")
        subject = f"project {project.id}"
        back = {"endpoint": "projects.detail", "project_id": project.id, "tab": "senders"}

    error = request.args.get("error")
    if error is not None:
        if error == "access_denied":  # the person pressed Cancel or Deny
            return _done(MSG_CANCELLED, "info", **back)
        known = error in KNOWN_GOOGLE_ERRORS
        level = logging.ERROR if error in OPERATOR_ERRORS else logging.WARNING
        current_app.logger.log(
            level, "Google OAuth callback error from Google for %s (%s)",
            subject, error if known else "other",
        )
        if error in OPERATOR_ERRORS:
            return _done(MSG_OPERATOR, "error", **back)
        return _done(GOOGLE_ERROR_MESSAGES.get(error, MSG_GOOGLE_ERROR), "error", **back)

    code = request.args.get("code")
    if not code or len(code) > MAX_CODE_LENGTH:
        current_app.logger.warning("Google OAuth callback without a usable code for %s", subject)
        return _done(MSG_GOOGLE_ERROR, "error", **back)

    google = google_status()
    if not google.ok:  # settings were removed after the person left for Google
        current_app.logger.warning("Google OAuth callback while Google is not configured (%s)", subject)
        return _done(MSG_GOOGLE_ERROR, "error", **back)
    try:
        tokens = exchange_code(
            google.settings, code,
            timeout=current_app.config.get("GOOGLE_HTTP_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS),
        )
        account = verify_connection(google.settings, tokens)
    except GoogleOAuthError as exc:
        operator = exc.kind == KIND_REJECTED and exc.google_error in OPERATOR_ERRORS
        current_app.logger.log(
            logging.ERROR if operator else logging.WARNING,
            "Google OAuth connection failed for %s (%s%s)",
            subject, exc.kind, f": {exc.google_error}" if exc.google_error else "",
        )
        return _done(_failure_message(exc), "error", **back)
    except Exception as exc:  # noqa: BLE001 - nothing unexpected may put a token in a log or a page
        # Only the class name is logged: an exception's text or traceback could carry
        # the code or a token. The person gets the generic message.
        current_app.logger.error(
            "Google OAuth connection failed for %s (unexpected %s)", subject, type(exc).__name__,
        )
        return _done(MSG_GOOGLE_ERROR, "error", **back)

    if consumed.is_system:
        message, category = _complete_system_connection(user, account)
    else:
        message, category = _complete_connection(project, consumed.slot, account)
    return _done(message, category, **back)
