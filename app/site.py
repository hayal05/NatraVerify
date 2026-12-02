"""Public pages: privacy policy, terms, and the Gmail access explanation (Task 6.3.2).

Open to everyone, no sign-in. Google's app review needs these at stable public URLs,
and the homepage (``main.index`` for signed-out visitors) links to all three.
``SITE_NAME`` and ``SUPPORT_EMAIL`` come from settings so the text never hardcodes them.
"""
from datetime import date

from flask import Blueprint, current_app, render_template

bp = Blueprint("site", __name__)

# Bump when the text of a policy page changes in substance.
POLICY_UPDATED = date(2026, 12, 3)


@bp.app_context_processor
def _inject_site():
    return {
        "site_name": current_app.config.get("SITE_NAME") or "EVaaS",
        "support_email": current_app.config.get("SUPPORT_EMAIL") or "",
        "policy_updated": POLICY_UPDATED.strftime("%B %-d, %Y"),
    }


@bp.get("/privacy")
def privacy():
    return render_template("site/privacy.html")


@bp.get("/terms")
def terms():
    return render_template("site/terms.html")


@bp.get("/gmail-access")
def gmail_access():
    return render_template("site/gmail_access.html")
