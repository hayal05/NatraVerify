"""Platform administration: the system sender page (Task 3.3.8).

The system sender is the Gmail account EVaaS itself sends platform email from (password
resets today). Only an admin may connect it.

Who is an admin: a signed-in, active user whose email is listed in the ``ADMIN_EMAILS``
setting (comma- or space-separated, compared in lower case). An empty or missing setting
means nobody is an admin. Everyone else, including signed-in customers, gets the same 404
as for any address that does not exist, so the page's existence is not advertised.

Registration does not verify email addresses yet, so register the admin account(s)
before the service is public: whoever registers a listed address first becomes its admin.

Connecting reuses the Task 3.1 flow with a state marked ``system`` (no project, no slot);
``oauth_google.callback`` re-checks admin status when Google sends the person back.
"""
import functools
import re

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, url_for
from sqlalchemy import select

from .auth import login_required
from .extensions import db
from .google_config import google_status
from .google_oauth import build_auth_url
from .models import SystemSender
from .oauth_state import create_state
from .sender_views import system_card

bp = Blueprint("admin", __name__, url_prefix="/admin")

_SPLIT = re.compile(r"[,\s;]+")


def admin_emails(config=None):
    """The configured admin emails as a frozenset of lower-case strings (junk entries dropped)."""
    raw = (config if config is not None else current_app.config).get("ADMIN_EMAILS") or ""
    if not isinstance(raw, str):
        return frozenset()
    return frozenset(item.lower() for item in _SPLIT.split(raw) if "@" in item.strip("@"))


def is_admin(user):
    """True only for an active user whose email is in ``ADMIN_EMAILS``."""
    if user is None or not getattr(user, "is_active", False):
        return False
    email = getattr(user, "email", None)
    return isinstance(email, str) and email.strip().lower() in admin_emails()


def admin_required(view):
    """Signed-out users go to login (``login_required`` runs first); non-admins get a 404."""

    @functools.wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not is_admin(g.user):
            abort(404)
        return view(*args, **kwargs)

    return wrapped


@bp.app_context_processor
def _inject_is_admin():
    return {"is_admin": is_admin(g.get("user"))}


def get_system_sender():
    return db.session.execute(
        select(SystemSender).where(SystemSender.id == SystemSender.SINGLETON_ID)
    ).scalar_one_or_none()


@bp.get("/system-sender")
@admin_required
def system_sender():
    return render_template(
        "admin/system_sender.html", card=system_card(get_system_sender()), google=google_status()
    )


@bp.post("/system-sender/connect")
@admin_required
def connect_system_sender():
    """Start connecting (or reconnecting) the system sender: POST only, with CSRF.

    Sends the admin to Google with a ``system`` state bound to them; like the project
    connect route, the redirect is uncacheable and sends no Referer.
    """
    google = google_status()
    if not google.ok:
        flash(google.user_message, "error")
        return redirect(url_for("admin.system_sender"))
    state = create_state(g.user.id, system=True)
    response = redirect(build_auth_url(google.settings, state))
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
