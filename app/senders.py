"""The Email Senders page (Task 3.3.1): every project's primary and backup sender at a glance.

Connecting still happens through each project's Senders tab (the cards link there).
"""
from flask import Blueprint, g, render_template
from sqlalchemy import select

from .auth import login_required
from .extensions import db
from .google_config import google_status
from .models import Project
from .projects import SENDER_SLOTS
from .sender_views import sender_cards

bp = Blueprint("senders", __name__)


@bp.get("/senders")
@login_required
def index():
    projects = db.session.scalars(
        select(Project).where(Project.user_id == g.user.id).order_by(Project.created_at.desc(), Project.id.desc())
    ).all()
    cards = sender_cards([p.id for p in projects], SENDER_SLOTS)
    return render_template("senders/index.html", projects=projects, cards=cards, google=google_status())
