"""Projects: access helper and pages.

Every route that works on a single project must load it through
``get_owned_project_or_404`` so that ownership is checked in exactly one place.
"""
import logging
from datetime import timezone

from flask import Blueprint, abort, current_app, flash, g, make_response, redirect, render_template, request, url_for
from sqlalchemy import delete as sql_delete
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from .api_keys import generate_api_key
from .auth import login_required
from .crypto import TokenCryptoNotConfigured, TokenDecryptionError
from .extensions import db
from .gmail import revoke_refresh_token
from .google_config import google_status
from .google_oauth import DEFAULT_TIMEOUT_SECONDS, build_auth_url
from .models import (
    API_KEY_STATUS_ACTIVE,
    API_KEY_STATUS_REVOKED,
    PROJECT_STATUS_ACTIVE,
    PROJECT_STATUS_DISABLED,
    SENDER_SLOT_NAMES,
    ApiKey,
    EmailSender,
    Project,
)
from .oauth_state import create_state
from .sender_check import MSG_UNEXPECTED, SETUP_PROBLEM, UNREADABLE, check_connection, send_test_email
from .sender_views import sender_cards
from .validation import (
    PROJECT_SETTINGS,
    validate_int_setting,
    validate_project_description,
    validate_project_name,
)

bp = Blueprint("projects", __name__)
logger = logging.getLogger(__name__)

# ``projects.id`` is a 32-bit serial column. A larger number in a URL can never
# match a row, and sending it to PostgreSQL would raise an error (a 500).
_MAX_PROJECT_ID = 2**31 - 1

# Tabs on the project detail page: (key, label). The first is the default.
# Content for each arrives in later tasks (API key 2.2, Senders 3.3,
# Settings 2.1.7, Usage 5.3); until then they show a placeholder.
PROJECT_TABS = (
    ("api-key", "API key"),
    ("senders", "Senders"),
    ("settings", "Settings"),
    ("usage", "Usage"),
)
DEFAULT_TAB = PROJECT_TABS[0][0]


def get_owned_project_or_404(project_id):
    """Return the signed-in user's project, or abort with 404.

    A project that belongs to someone else gets the same 404 as one that does
    not exist, so the response never reveals which project ids are in use.
    The same applies when nobody is signed in: routes should also use
    ``login_required``, but this helper never returns a project without an owner.
    """
    user = g.get("user")
    if user is None:
        abort(404)
    if isinstance(project_id, bool) or not isinstance(project_id, int):
        abort(404)
    if not 1 <= project_id <= _MAX_PROJECT_ID:
        abort(404)
    project = db.session.execute(
        select(Project).where(Project.id == project_id, Project.user_id == user.id)
    ).scalar_one_or_none()
    if project is None:
        abort(404)
    return project


@bp.get("/projects")
@login_required
def index():
    projects = db.session.scalars(
        select(Project)
        .where(Project.user_id == g.user.id)
        .order_by(Project.created_at.desc(), Project.id.desc())
    ).all()
    return render_template("projects/index.html", projects=projects)


@bp.route("/projects/new", methods=["GET", "POST"])
@login_required
def new():
    if request.method == "GET":
        return render_template("projects/new.html", errors={}, name="", description="")

    name, name_error = validate_project_name(request.form.get("name"))
    description, description_error = validate_project_description(request.form.get("description"))
    errors = {}
    if name_error:
        errors["name"] = name_error
    if description_error:
        errors["description"] = description_error

    if errors:
        return (
            render_template("projects/new.html", errors=errors, name=name, description=description or ""),
            400,
        )

    project = Project(user_id=g.user.id, name=name, description=description)
    db.session.add(project)
    db.session.commit()
    flash(f"Project \u201c{project.name}\u201d created.", "success")
    return redirect(url_for("projects.detail", project_id=project.id))


def _settings_values(project):
    """Current values of the Settings form fields, for pre-filling it."""
    values = {"name": project.name, "description": project.description or ""}
    for field in PROJECT_SETTINGS:
        values[field] = getattr(project, field)
    return values


# Most keys shown on the API key tab (regenerating leaves revoked keys behind).
API_KEY_LIST_LIMIT = 25


def _utc_text(moment):
    """A timestamp as ``YYYY-MM-DD HH:MM`` in UTC, or None."""
    if moment is None:
        return None
    if moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M")


def _api_key_rows(project):
    """The project's keys, newest first, as plain dicts for the template.

    Only display fields are copied: the hash is never read into the page.
    Returns (rows, has_active, truncated).
    """
    keys = db.session.scalars(
        select(ApiKey)
        .where(ApiKey.project_id == project.id)
        .order_by(ApiKey.created_at.desc(), ApiKey.id.desc())
        .limit(API_KEY_LIST_LIMIT + 1)
    ).all()
    truncated = len(keys) > API_KEY_LIST_LIMIT
    keys = keys[:API_KEY_LIST_LIMIT]
    rows = [
        {
            "id": k.id,
            "prefix": k.key_prefix,
            "status": k.status,
            "is_active": k.is_active,
            "created": _utc_text(k.created_at),
            "last_used": _utc_text(k.last_used_at),
            "revoked": _utc_text(k.revoked_at),
        }
        for k in keys
    ]
    # Computed with a query, not from the (possibly truncated) rows.
    has_active = bool(
        db.session.scalar(
            select(func.count())
            .select_from(ApiKey)
            .where(ApiKey.project_id == project.id, ApiKey.status == API_KEY_STATUS_ACTIVE)
        )
    )
    return rows, has_active, truncated


# The two Gmail sender slots of a project (Phase 3). The primary is tried first, the
# backup only when the primary fails (Task 5.1).
SENDER_SLOTS = (
    ("primary", "Primary sender", "Used first for every email."),
    ("backup", "Backup sender", "Used only if the primary sender fails."),
)


@bp.post("/projects/<int:project_id>/senders/<slot>/connect")
@login_required
def connect_sender(project_id, slot):
    """Start connecting a Gmail account to one of the project's sender slots (Task 3.1.4).

    POST only (with CSRF): it creates a state row and sends the person to Google, so
    a plain link or an image tag on another site must not be able to trigger it. The
    project is loaded through ``get_owned_project_or_404`` first, then the slot is
    checked, so another user's project, a missing one and an unknown slot all give
    the same 404. The ``state`` binds the attempt to this user, project and slot
    (see ``app/oauth_state.py``); the callback (3.1.5) reads the binding from it.
    The redirect carries the state in its URL, so it is marked uncacheable and sends
    no Referer.
    """
    project = get_owned_project_or_404(project_id)
    if slot not in SENDER_SLOT_NAMES:
        abort(404)
    google = google_status()
    if not google.ok:
        flash(google.user_message, "error")
        return redirect(url_for("projects.detail", project_id=project.id, tab="senders"))
    state = create_state(g.user.id, project.id, slot)
    response = redirect(build_auth_url(google.settings, state))
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


MSG_NO_SENDER = "No Gmail account is connected to that sender yet."
MSG_TEST_CHANGED = "This sender was changed while it was being tested. Please test it again."


def _run_sender_action(project_id, slot, action):
    """Shared by the sender actions below. ``action(settings, refresh, saved_address, timeout)``
    returns a ``ConnectionResult``; everything else is here. Test connection (Task 3.3.4): refresh the stored token, confirm the account's address.

    POST only (with CSRF). Ownership and slot are checked like the connect route (the same
    404 for another user's project, a missing one and an unknown slot). Nothing is read from
    the form. No database connection is held open while Google is called; the result is then
    written with one conditional UPDATE that only applies if the stored token is still the one
    that was tested, so a reconnect made meanwhile is never overwritten by an old result.
    Sets ``last_tested_at`` on every completed test and ``last_error`` to a fixed safe text
    (or NULL on success); the status follows ``app/sender_check.py``. The person sees one
    fixed message, never anything from Google.
    """
    project = get_owned_project_or_404(project_id)
    if slot not in SENDER_SLOT_NAMES:
        abort(404)
    back = redirect(url_for("projects.detail", project_id=project.id, tab="senders"))
    google = google_status()
    if not google.ok:
        flash(google.user_message, "error")
        return back
    sender = db.session.execute(
        select(EmailSender).where(EmailSender.project_id == project.id, EmailSender.slot == slot)
    ).scalar_one_or_none()
    if sender is None:
        flash(MSG_NO_SENDER, "error")
        return back
    sender_id, saved_address, saved_value = sender.id, sender.gmail_address, sender.encrypted_refresh_token
    try:
        refresh = sender.get_refresh_token()
    except TokenDecryptionError:
        result = UNREADABLE
    except TokenCryptoNotConfigured:
        result = SETUP_PROBLEM
    else:
        db.session.rollback()  # release the connection before the (slow) Google calls
        try:
            result = action(
                google.settings,
                refresh,
                saved_address,
                current_app.config.get("GOOGLE_HTTP_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS),
            )
        except Exception as exc:  # a bug must not turn into a 500 or leak text; class name only
            logger.error("Sender action for project %s slot %s failed unexpectedly (%s)",
                         project_id, slot, type(exc).__name__)
            flash(MSG_UNEXPECTED, "error")
            return back
        finally:
            del refresh
    values = {"last_tested_at": func.now(), "last_error": None if result.ok else result.message}
    if result.status is not None:
        values["status"] = result.status
    try:
        changed = db.session.execute(
            update(EmailSender)
            .where(EmailSender.id == sender_id, EmailSender.encrypted_refresh_token == saved_value)
            .values(**values)
        ).rowcount
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        logger.error("Sender action for project %s slot %s could not be saved (%s)",
                     project_id, slot, type(exc).__name__)
        flash(MSG_UNEXPECTED, "error")
        return back
    if not changed:
        flash(MSG_TEST_CHANGED, "info")
        return back
    logger.log(logging.INFO if result.ok else logging.WARNING,
               "Sender action for project %s slot %s: %s", project_id, slot, result.reason)
    flash(result.message, "success" if result.ok else "error")
    return back


@bp.post("/projects/<int:project_id>/senders/<slot>/test")
@login_required
def check_sender(project_id, slot):
    """Test connection (Task 3.3.4); see ``_run_sender_action``."""
    return _run_sender_action(
        project_id, slot,
        lambda settings, refresh, address, timeout: check_connection(settings, refresh, address, timeout=timeout),
    )


@bp.post("/projects/<int:project_id>/senders/<slot>/send-test")
@login_required
def send_test_email_route(project_id, slot):
    """Send a fixed test email from the sender to the signed-in owner's account address (3.3.5).

    Same rules as Test connection (it also refreshes and records the result). The recipient is
    always the signed-in user's own address, never taken from the request, so it cannot be used
    to send mail to anyone else.
    """
    get_owned_project_or_404(project_id)
    if slot not in SENDER_SLOT_NAMES:
        abort(404)
    owner_address = g.user.email
    return _run_sender_action(
        project_id, slot,
        lambda settings, refresh, address, timeout: send_test_email(
            settings, refresh, address, owner_address, timeout=timeout),
    )


MSG_DISCONNECTED = "Gmail account disconnected. EVaaS can no longer use it, and its access at Google was removed."
MSG_DISCONNECTED_KEPT = (
    "Gmail account disconnected from EVaaS. Its access at Google was not removed; "
    "you can remove EVaaS under your Google account\u2019s third-party apps."
)
MSG_DISCONNECT_CHANGED = "This sender was changed while it was being disconnected. Nothing was removed. Please try again."
MSG_DISCONNECT_FAILED = "The Gmail account could not be disconnected. Please try again."


@bp.route("/projects/<int:project_id>/senders/<slot>/disconnect", methods=["GET", "POST"])
@login_required
def disconnect_sender(project_id, slot):
    """Confirmation page (GET) and the disconnect itself (POST) (Task 3.3.6).

    Ownership and slot are checked like the other sender routes (the same 404 for another
    user's project, a missing one and an unknown slot). A slot with no sender just says so
    (GET and POST alike), so repeating a disconnect is harmless. Nothing is read from the form.

    POST order, chosen so that a failure never leaves a token we meant to remove and a Google
    problem never blocks the disconnect: (1) decrypt the stored token in memory (if it cannot
    be decrypted there is nothing to revoke, and the row is still removed); (2) delete the row
    with one conditional ``DELETE ... WHERE id = :id AND encrypted_refresh_token = :seen`` and
    commit, so a reconnect made meanwhile is never deleted and the encrypted token is gone from
    the database before Google is called; (3) only then, with no database transaction open,
    ask Google to revoke the token (best effort, ``revoke_refresh_token``). Google ends its
    whole grant for the account when a refresh token is revoked, so the revoke is skipped while
    any other sender row (this project, another project, another user) uses the same Gmail
    address; the person sees the same \u201cnot removed\u201d text as for a Google failure, so the
    page never tells one user about another's senders. Google is not needed to disconnect, so
    this route works when Google is not configured.
    """
    project = get_owned_project_or_404(project_id)
    if slot not in SENDER_SLOT_NAMES:
        abort(404)
    back = redirect(url_for("projects.detail", project_id=project.id, tab="senders"))
    sender = db.session.execute(
        select(EmailSender).where(EmailSender.project_id == project.id, EmailSender.slot == slot)
    ).scalar_one_or_none()
    if sender is None:
        flash(MSG_NO_SENDER, "info")
        return back
    if request.method == "GET":
        labels = {name: label for name, label, _hint in SENDER_SLOTS}
        return render_template(
            "projects/disconnect_sender.html", project=project, slot=slot,
            slot_label=labels[slot], address=sender.gmail_address,
        )

    sender_id, address, seen_value = sender.id, sender.gmail_address, sender.encrypted_refresh_token
    try:
        refresh = sender.get_refresh_token()
    except (TokenDecryptionError, TokenCryptoNotConfigured):
        refresh = None  # nothing usable to revoke; the row is still removed below
    try:
        removed = db.session.execute(
            sql_delete(EmailSender).where(
                EmailSender.id == sender_id, EmailSender.encrypted_refresh_token == seen_value)
        ).rowcount
        shared = bool(removed) and db.session.scalar(
            select(func.count()).select_from(EmailSender).where(EmailSender.gmail_address == address)
        ) > 0
        db.session.commit()
    except SQLAlchemyError as exc:
        db.session.rollback()
        logger.error("Sender disconnect for project %s slot %s could not be saved (%s)",
                     project_id, slot, type(exc).__name__)
        flash(MSG_DISCONNECT_FAILED, "error")
        return back
    if not removed:
        # Gone already (a simultaneous disconnect) or replaced by a reconnect: tell the two apart.
        still_there = db.session.scalar(
            select(func.count()).select_from(EmailSender).where(EmailSender.id == sender_id)
        )
        db.session.rollback()
        if still_there:
            flash(MSG_DISCONNECT_CHANGED, "info")
        else:
            flash(MSG_NO_SENDER, "info")
        return back

    revoked, outcome = False, "no_token"
    if refresh is not None and shared:
        outcome = "kept_shared"
    elif refresh is not None:
        try:
            revoked = revoke_refresh_token(
                refresh, timeout=current_app.config.get("GOOGLE_HTTP_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS))
            outcome = "revoked" if revoked else "not_revoked"
        except Exception as exc:  # a bug must not turn into a 500 or leak text; class name only
            outcome = "revoke_failed"
            logger.error("Sender disconnect for project %s slot %s: revoke failed unexpectedly (%s)",
                         project_id, slot, type(exc).__name__)
    refresh = None  # drop our only copy of the token
    logger.info("Sender disconnected for project %s slot %s: %s", project_id, slot, outcome)
    if revoked:
        flash(MSG_DISCONNECTED, "success")
    else:
        flash(MSG_DISCONNECTED_KEPT, "info")
    return back


def _render_detail(project, tab, form=None, errors=None, status=200):
    if tab not in dict(PROJECT_TABS):
        tab = DEFAULT_TAB
    context = {}
    if tab == "api-key":
        rows, has_active, truncated = _api_key_rows(project)
        context = {
            "api_keys": rows,
            "has_active_key": has_active,
            "keys_truncated": truncated,
            "key_list_limit": API_KEY_LIST_LIMIT,
        }
    if tab == "senders":
        context = {
            "google": google_status(),
            "sender_cards": sender_cards([project.id], SENDER_SLOTS)[project.id],
        }
    return (
        render_template(
            "projects/detail.html",
            project=project,
            tabs=PROJECT_TABS,
            active_tab=tab,
            form=form if form is not None else _settings_values(project),
            errors=errors or {},
            settings_bounds=PROJECT_SETTINGS,
            **context,
        ),
        status,
    )


@bp.get("/projects/<int:project_id>")
@login_required
def detail(project_id):
    project = get_owned_project_or_404(project_id)
    return _render_detail(project, request.args.get("tab", DEFAULT_TAB))


@bp.post("/projects/<int:project_id>/settings")
@login_required
def update_settings(project_id):
    project = get_owned_project_or_404(project_id)

    name, name_error = validate_project_name(request.form.get("name"))
    description, description_error = validate_project_description(request.form.get("description"))
    errors = {}
    if name_error:
        errors["name"] = name_error
    if description_error:
        errors["description"] = description_error

    # Submitted values, echoed back on error. Status, owner and everything else
    # are never read from the form.
    form = {"name": name, "description": description or ""}
    numbers = {}
    for field, (label, minimum, maximum) in PROJECT_SETTINGS.items():
        raw = request.form.get(field, "")
        form[field] = raw.strip()[:12]
        value, error = validate_int_setting(raw, label, minimum, maximum)
        if error:
            errors[field] = error
        else:
            numbers[field] = value

    if errors:
        return _render_detail(project, "settings", form=form, errors=errors, status=400)

    project.name = name
    project.description = description
    for field, value in numbers.items():
        setattr(project, field, value)
    db.session.commit()
    flash("Settings saved.", "success")
    return redirect(url_for("projects.detail", project_id=project.id, tab="settings"))


def _set_status(project_id, status, message):
    """Set a project's status. Idempotent: repeating it just shows the same message."""
    project = get_owned_project_or_404(project_id)
    project.status = status
    db.session.commit()
    flash(message.format(name=project.name), "success")
    # Stay on the tab the person was looking at; ignore anything that is not a real tab.
    tab = request.form.get("tab", "")
    if tab not in dict(PROJECT_TABS):
        tab = DEFAULT_TAB
    return redirect(url_for("projects.detail", project_id=project.id, tab=tab))


@bp.post("/projects/<int:project_id>/disable")
@login_required
def disable(project_id):
    return _set_status(project_id, PROJECT_STATUS_DISABLED, "Project \u201c{name}\u201d disabled.")


@bp.post("/projects/<int:project_id>/enable")
@login_required
def enable(project_id):
    return _set_status(project_id, PROJECT_STATUS_ACTIVE, "Project \u201c{name}\u201d enabled.")


@bp.route("/projects/<int:project_id>/delete", methods=["GET", "POST"])
@login_required
def delete(project_id):
    """Confirmation page (GET) and the deletion itself (POST).

    The person must type the project's exact name. Child rows (API keys,
    senders, verifications, ...) are removed by the database through the
    ``ON DELETE CASCADE`` foreign keys, so this route does not list them.
    """
    project = get_owned_project_or_404(project_id)
    if request.method == "GET":
        return render_template("projects/delete.html", project=project, error=None)

    if request.form.get("confirm_name", "").strip() != project.name:
        error = "That does not match the project name. Nothing was deleted."
        return render_template("projects/delete.html", project=project, error=error), 400

    name = project.name
    db.session.delete(project)
    db.session.commit()
    flash(f"Project \u201c{name}\u201d deleted.", "success")
    return redirect(url_for("projects.index"))


@bp.post("/projects/<int:project_id>/api-key/generate")
@login_required
def generate_key(project_id):
    """Create the project's first API key and show it once (Task 2.2.4, rule 2.2.8).

    Only the prefix and the SHA-256 hash are stored. The plaintext key is rendered
    directly in this response: no redirect, so it never travels in a URL, a flash
    message or the session cookie, and the response is marked uncacheable and
    sends no Referer. Reloading the page does not show it again (a GET here is 405).

    A project has at most one active key. If one exists nothing is created: the
    person is sent back to the tab with a message pointing at Regenerate. The
    project row is locked first so two simultaneous requests cannot both pass the
    check; the partial unique index ``uq_api_keys_one_active_per_project`` is the
    backstop if anything ever gets past it.
    """
    project = get_owned_project_or_404(project_id)
    key = generate_api_key()
    try:
        db.session.execute(select(Project.id).where(Project.id == project.id).with_for_update())
        has_active = db.session.scalar(
            select(func.count())
            .select_from(ApiKey)
            .where(ApiKey.project_id == project.id, ApiKey.status == API_KEY_STATUS_ACTIVE)
        )
        if not has_active:
            db.session.add(ApiKey(project_id=project.id, key_prefix=key.prefix, key_hash=key.key_hash))
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        has_active = True
    if has_active:
        flash("This project already has an active API key. Regenerate it to get a new one.", "error")
        return redirect(url_for("projects.detail", project_id=project.id, tab="api-key"))
    return _key_created_response(project, key.plaintext)


def _key_created_response(project, plaintext, regenerated=False):
    """The one-time page that shows a new key, with headers that keep it out of caches and Referer."""
    response = make_response(
        render_template(
            "projects/api_key_created.html",
            project=project,
            plaintext_key=plaintext,
            regenerated=regenerated,
        )
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def get_project_key_or_404(project, key_id):
    """Return one of ``project``'s API keys, or abort with 404.

    The key is looked up by id *and* project, so a key id from another project
    (even the same owner's) gives the same 404 as one that does not exist.
    """
    if isinstance(key_id, bool) or not isinstance(key_id, int) or not 1 <= key_id <= _MAX_PROJECT_ID:
        abort(404)
    key = db.session.execute(
        select(ApiKey).where(ApiKey.id == key_id, ApiKey.project_id == project.id)
    ).scalar_one_or_none()
    if key is None:
        abort(404)
    return key


@bp.route("/projects/<int:project_id>/api-key/<int:key_id>/revoke", methods=["GET", "POST"])
@login_required
def revoke_key(project_id, key_id):
    """Confirmation page (GET) and the revocation itself (POST) (Task 2.2.5).

    Revoking is permanent: a revoked key is never re-activated. It is idempotent:
    repeating it changes nothing (``revoked_at`` keeps the first time) and shows
    the same result. The update only touches a row that is still active, so two
    simultaneous requests cannot overwrite each other's timestamp.
    """
    project = get_owned_project_or_404(project_id)
    key = get_project_key_or_404(project, key_id)
    if request.method == "GET":
        return render_template("projects/revoke_key.html", project=project, key=key)

    db.session.execute(
        update(ApiKey)
        .where(ApiKey.id == key.id, ApiKey.status == API_KEY_STATUS_ACTIVE)
        .values(status=API_KEY_STATUS_REVOKED, revoked_at=func.now())
    )
    db.session.commit()
    flash("API key revoked. Requests using it will now be rejected.", "success")
    return redirect(url_for("projects.detail", project_id=project.id, tab="api-key"))


@bp.route("/projects/<int:project_id>/api-key/regenerate", methods=["GET", "POST"])
@login_required
def regenerate_key(project_id):
    """Replace the project's key (Task 2.2.6): confirmation page (GET), then POST.

    POST revokes every active key of the project and creates the new one in a
    single transaction: either both happen or neither does, so a failure never
    leaves the project without its old key and without a new one. The project
    row is locked first (``FOR UPDATE``), so two simultaneous regenerations run
    one after the other and the project ends with exactly one active key.
    Already-revoked keys keep their original ``revoked_at``. If the project has
    no active key this just creates one. The new key is shown once, as in
    ``generate_key``.
    """
    project = get_owned_project_or_404(project_id)
    if request.method == "GET":
        has_active = db.session.scalar(
            select(func.count())
            .select_from(ApiKey)
            .where(ApiKey.project_id == project.id, ApiKey.status == API_KEY_STATUS_ACTIVE)
        )
        return render_template("projects/regenerate_key.html", project=project, has_active=bool(has_active))

    key = generate_api_key()
    try:
        db.session.execute(select(Project.id).where(Project.id == project.id).with_for_update())
        db.session.execute(
            update(ApiKey)
            .where(ApiKey.project_id == project.id, ApiKey.status == API_KEY_STATUS_ACTIVE)
            .values(status=API_KEY_STATUS_REVOKED, revoked_at=func.now())
        )
        db.session.add(ApiKey(project_id=project.id, key_prefix=key.prefix, key_hash=key.key_hash))
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    return _key_created_response(project, key.plaintext, regenerated=True)
