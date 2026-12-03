"""Public pages: privacy, terms, Gmail access, and domain verification."""
from datetime import date

from flask import Blueprint, current_app, render_template

bp = Blueprint("site", __name__)

# Bump when the text of a policy page changes in substance.
POLICY_UPDATED = date(2026, 12, 3)
GOOGLE_VERIFICATION_FILE = "googleff19c7fdad59d6da.html"


@bp.app_context_processor
def _inject_site():
    return {
        "site_name": current_app.config.get("SITE_NAME") or "NatraVerify",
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


@bp.get("/googleff19c7fdad59d6da.html")
def google_site_verification():
    # Search Console requires this exact file at the domain root, not /static/.
    return current_app.send_static_file(GOOGLE_VERIFICATION_FILE)
