"""Forgotten-password flow: request a link, then set a new password with it.

Tokens are random, single-use and valid for one hour. Only the SHA-256 of a
token is stored, so a database leak does not yield usable reset links.
"""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)
from sqlalchemy import select, update
from werkzeug.security import generate_password_hash

from .extensions import db
from .mailer import send_system_email
from .models import PasswordReset, User
from .validation import validate_email, validate_password

bp = Blueprint("password_reset", __name__)

# Same wording whether or not the account exists (no account enumeration).
REQUEST_ACCEPTED = "If an account exists for that email, a password reset link has been sent."
MAX_TOKEN_LENGTH = 100  # real tokens are 43 characters; skip the database for junk


def _now():
    return datetime.now(timezone.utc)


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _invalidate_active_resets(user_id, now):
    db.session.execute(
        update(PasswordReset)
        .where(PasswordReset.user_id == user_id, PasswordReset.used_at.is_(None))
        .values(used_at=now)
    )


def _reset_link(token):
    base = current_app.config.get("APP_BASE_URL")
    if base:
        return base + url_for("password_reset.reset_password", token=token)
    return url_for("password_reset.reset_password", token=token, _external=True)


def _send_reset_email(user, token):
    minutes = current_app.config["PASSWORD_RESET_LIFETIME_MINUTES"]
    body = (
        "Someone asked to reset the password for your EVaaS account.\n\n"
        f"Open this link to choose a new password (valid for {minutes} minutes, one use):\n"
        f"{_reset_link(token)}\n\n"
        "If you did not ask for this, ignore this email; your password stays the same."
    )
    send_system_email(user.email, "Reset your EVaaS password", body)


def _find_usable_reset(token, lock=False):
    """The reset row for this token if it is unused and unexpired, else None."""
    if not token or len(token) > MAX_TOKEN_LENGTH:
        return None
    stmt = select(PasswordReset).filter_by(token_hash=hash_token(token))
    if lock:
        stmt = stmt.with_for_update()  # serialize concurrent uses of one token
    row = db.session.execute(stmt).scalar_one_or_none()
    if row is None or row.used_at is not None or row.expires_at <= _now():
        return None
    return row


def _page(template, status, **context):
    """Render a token page with headers that keep the token out of Referer and caches."""
    response = make_response(render_template(template, **context), status)
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if g.user is not None:
        return redirect(url_for("main.dashboard"))
    if request.method == "GET":
        return render_template("auth/forgot_password.html", email="", error=None)

    email, error = validate_email(request.form.get("email"))
    if error:
        return render_template("auth/forgot_password.html", email=email, error=error), 400

    user = db.session.execute(select(User).filter_by(email=email)).scalar_one_or_none()
    if user is not None and user.is_active:
        now = _now()
        token = secrets.token_urlsafe(32)
        _invalidate_active_resets(user.id, now)  # only the newest link works
        db.session.add(
            PasswordReset(
                user_id=user.id,
                token_hash=hash_token(token),
                expires_at=now + timedelta(minutes=current_app.config["PASSWORD_RESET_LIFETIME_MINUTES"]),
            )
        )
        db.session.commit()
        try:
            _send_reset_email(user, token)
        except Exception as exc:  # noqa: BLE001 - the response must not reveal the failure
            current_app.logger.error("Password reset email failed (%s)", type(exc).__name__)

    flash(REQUEST_ACCEPTED, "success")
    return redirect(url_for("auth.login"))


@bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    row = _find_usable_reset(token, lock=request.method == "POST")
    user = db.session.get(User, row.user_id) if row else None
    if row is None or user is None or not user.is_active:
        return _page("auth/reset_invalid.html", 400)

    if request.method == "GET":
        return _page("auth/reset_password.html", 200, token=token, errors={})

    password = request.form.get("password") or ""
    confirm = request.form.get("confirm_password") or ""
    errors = {}
    password_error = validate_password(password)
    if password_error:
        errors["password"] = password_error
    elif password != confirm:
        errors["confirm_password"] = "Passwords do not match."
    if errors:
        return _page("auth/reset_password.html", 400, token=token, errors=errors)

    user.password_hash = generate_password_hash(password)
    _invalidate_active_resets(user.id, _now())  # spends this token and any other open ones
    db.session.commit()
    flash("Your password has been changed. Log in with your new password.", "success")
    return redirect(url_for("auth.login"))
