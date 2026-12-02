"""Registration, login, logout, and the login_required decorator."""
import functools

from flask import (
    Blueprint,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import db
from .models import User
from .validation import normalize_email, validate_email, validate_password

bp = Blueprint("auth", __name__)

GENERIC_LOGIN_ERROR = "Invalid email or password."
DUPLICATE_EMAIL_ERROR = "An account with this email already exists."

# Checked when the email is unknown so that response time does not reveal
# whether an account exists.
_DUMMY_HASH = generate_password_hash("not-a-real-password")


def safe_next(target):
    """Return target only if it is a same-site relative path, else None."""
    if not target or not target.startswith("/"):
        return None
    if target.startswith("//") or "\\" in target or "\n" in target or "\r" in target:
        return None
    return target


def _start_session(user):
    session.clear()  # drop anything an earlier session left behind
    session["user_id"] = user.id
    session.permanent = True


@bp.before_app_request
def load_current_user():
    g.user = None
    # The JSON API authenticates by API key only (Task 2.3). Never read the
    # session there: no cookie may grant access, and it saves a query per call.
    if request.path.startswith("/api/"):
        return
    user_id = session.get("user_id")
    if user_id is None:
        return
    user = db.session.get(User, user_id)
    if user is None or not user.is_active:
        session.clear()  # account removed or disabled: end the session
        return
    g.user = user


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            flash("Please log in to continue.", "error")
            nxt = request.full_path.rstrip("?") if request.method == "GET" else None
            return redirect(url_for("auth.login", next=nxt) if nxt else url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user is not None:
        return redirect(url_for("main.dashboard"))
    if request.method == "GET":
        return render_template("auth/register.html", errors={}, email="")

    email, email_error = validate_email(request.form.get("email"))
    password = request.form.get("password") or ""
    confirm = request.form.get("confirm_password") or ""

    errors = {}
    if email_error:
        errors["email"] = email_error
    password_error = validate_password(password)
    if password_error:
        errors["password"] = password_error
    elif password != confirm:
        errors["confirm_password"] = "Passwords do not match."

    if not errors and db.session.execute(select(User.id).filter_by(email=email)).first():
        errors["email"] = DUPLICATE_EMAIL_ERROR

    if not errors:
        user = User(email=email, password_hash=generate_password_hash(password))
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:  # lost a race with a concurrent registration
            db.session.rollback()
            errors["email"] = DUPLICATE_EMAIL_ERROR
        else:
            _start_session(user)
            flash("Welcome! Your account has been created.", "success")
            return redirect(url_for("main.dashboard"))

    return render_template("auth/register.html", errors=errors, email=email), 400


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(safe_next(request.args.get("next")) or url_for("main.dashboard"))

    next_url = safe_next(request.values.get("next"))
    if request.method == "GET":
        return render_template("auth/login.html", email="", next_url=next_url)

    email = normalize_email(request.form.get("email"))
    password = request.form.get("password") or ""

    user = db.session.execute(select(User).filter_by(email=email)).scalar_one_or_none()
    password_ok = check_password_hash(user.password_hash if user else _DUMMY_HASH, password)

    if user is None or not user.is_active or not password_ok:
        # One message for every failure: unknown email, wrong password, disabled account.
        flash(GENERIC_LOGIN_ERROR, "error")
        return render_template("auth/login.html", email=email, next_url=next_url), 401

    _start_session(user)
    return redirect(next_url or url_for("main.dashboard"))


@bp.post("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("auth.login"))
