"""Top-level pages."""
from flask import Blueprint, g, redirect, render_template, url_for
from sqlalchemy import func, select

from .auth import login_required
from .extensions import db
from .models import API_KEY_STATUS_ACTIVE, ApiKey, Project

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    if g.user is not None:
        return redirect(url_for("main.dashboard"))
    # Public homepage: Google's app review needs a page that explains the service
    # and can be opened without signing in.
    return render_template("site/home.html")


@bp.get("/dashboard")
@login_required
def dashboard():
    # "Projects" is real (Task 2.1.10) and so is "Active API keys" (Task 2.2.9).
    # The others stay at zero until Task 5.3.
    project_count = db.session.scalar(
        select(func.count()).select_from(Project).where(Project.user_id == g.user.id)
    )
    # Keys whose status is active, across the user's own projects. A disabled
    # project's key still counts: it is shown as Active on the project's API key
    # tab, and the counter matches what that tab shows.
    active_key_count = db.session.scalar(
        select(func.count())
        .select_from(ApiKey)
        .join(Project, ApiKey.project_id == Project.id)
        .where(Project.user_id == g.user.id, ApiKey.status == API_KEY_STATUS_ACTIVE)
    )
    stats = [
        {"label": "Projects", "value": project_count},
        {"label": "Active API keys", "value": active_key_count},
        {"label": "Emails sent", "value": 0},
        {"label": "Verified", "value": 0},
    ]
    return render_template("dashboard.html", stats=stats, project_count=project_count)
