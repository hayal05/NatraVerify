"""Task 2.1 sweep (Task 2.1.11): the whole project lifecycle, and ownership on every route.

The ownership test reads the route table, so a new ``/projects/<id>/...`` route
fails it until the route is given sample data here and shown to return 404 to
other users.
"""
import re
from urllib.parse import unquote

from app.extensions import db
from app.models import ApiKey, EmailSender, OAuthState, Project, User

PASSWORD = "correct horse battery"

# Expected project routes that take a project id: (path template, method).
# Sample form data is valid on purpose: even a perfect request must get 404.
OWNED_ROUTES = {
    ("/projects/{id}", "GET"): None,
    ("/projects/{id}/api-key/generate", "POST"): {},
    ("/projects/{id}/api-key/regenerate", "GET"): None,
    ("/projects/{id}/api-key/regenerate", "POST"): {},
    ("/projects/{id}/api-key/{key}/revoke", "GET"): None,
    ("/projects/{id}/api-key/{key}/revoke", "POST"): {},
    ("/projects/{id}/delete", "GET"): None,
    ("/projects/{id}/delete", "POST"): {"confirm_name": "Alice project"},
    ("/projects/{id}/disable", "POST"): {},
    ("/projects/{id}/enable", "POST"): {},
    ("/projects/{id}/senders/{slot}/connect", "POST"): {},
    ("/projects/{id}/senders/{slot}/disconnect", "GET"): None,
    ("/projects/{id}/senders/{slot}/disconnect", "POST"): {},
    ("/projects/{id}/senders/{slot}/send-test", "POST"): {},
    ("/projects/{id}/senders/{slot}/test", "POST"): {},
    ("/projects/{id}/settings", "POST"): {
        "name": "Hijacked",
        "description": "Hijacked",
        "otp_expiry_minutes": "1",
        "otp_max_attempts": "1",
        "link_expiry_minutes": "5",
        "otp_resend_cooldown_seconds": "10",
        "otp_max_resends": "0",
    },
}


def signed_in(app, email):
    client = app.test_client()
    resp = client.post(
        "/register",
        data={"email": email, "password": PASSWORD, "confirm_password": PASSWORD},
    )
    assert resp.status_code == 302
    client.get("/dashboard")  # shows (and so clears) the one-time "Account created" flash
    return client


def add_project(app, email, name, **kw):
    with app.app_context():
        user = db.session.query(User).filter_by(email=email).one()
        project = Project(user_id=user.id, name=name, **kw)
        db.session.add(project)
        db.session.commit()
        return project.id


def add_key(app, project_id):
    with app.app_context():
        key = ApiKey(project_id=project_id, key_prefix="abcd1234", key_hash="a" * 64)
        db.session.add(key)
        db.session.commit()
        return key.id


def add_sender(app, project_id, slot="primary"):
    """A sender row for the ownership checks. The ciphertext is a placeholder: no route in this
    sweep may get as far as decrypting it for anyone but the owner."""
    with app.app_context():
        sender = EmailSender(project_id=project_id, slot=slot, gmail_address="alice@gmail.com",
                             encrypted_refresh_token="not-a-real-ciphertext")
        db.session.add(sender)
        db.session.commit()
        return sender.id


def all_rows(app):
    with app.app_context():
        projects = [
            (p.id, p.user_id, p.name, p.description, p.status,
             p.otp_expiry_minutes, p.otp_max_attempts, p.link_expiry_minutes,
             p.otp_resend_cooldown_seconds, p.otp_max_resends)
            for p in db.session.query(Project).order_by(Project.id)
        ]
        keys = [
            (k.id, k.project_id, k.key_prefix, k.key_hash, k.status, k.revoked_at)
            for k in db.session.query(ApiKey).order_by(ApiKey.id)
        ]
        states = [(o.id, o.user_id, o.project_id, o.slot) for o in db.session.query(OAuthState).order_by(OAuthState.id)]
        senders = [
            (e.id, e.project_id, e.slot, e.gmail_address, e.status, e.encrypted_refresh_token)
            for e in db.session.query(EmailSender).order_by(EmailSender.id)
        ]
        return projects, keys, states, senders


def projects_only(app):
    return all_rows(app)[0]


def call(client, method, path, data):
    return client.get(path) if method == "GET" else client.post(path, data=data or {})


# ---- Route table ------------------------------------------------------------------


def test_every_project_route_with_an_id_is_covered_by_this_sweep(make_app):
    """Fails when a new /projects/<id>... route is added without being listed above."""
    app = make_app()
    found = set()
    for rule in app.url_map.iter_rules():
        if rule.endpoint.startswith("projects.") and "<int:project_id>" in rule.rule:
            path = rule.rule.replace("<int:project_id>", "{id}").replace("<int:key_id>", "{key}").replace("<slot>", "{slot}")
            for method in rule.methods - {"HEAD", "OPTIONS"}:
                found.add((path, method))
    assert found == set(OWNED_ROUTES)


def test_signed_out_users_are_sent_to_login_on_every_project_route(make_app):
    client = make_app().test_client()
    for (template, method), data in OWNED_ROUTES.items():
        path = template.format(id=1, key=1, slot="primary")
        resp = call(client, method, path, data)
        assert resp.status_code == 302, (method, path)
        assert unquote(resp.headers["Location"]).startswith("/login"), (method, path)


# ---- Ownership (real PostgreSQL) -------------------------------------------------


def test_user_b_gets_404_on_every_route_of_user_a_and_nothing_changes(migrated_app):
    signed_in(migrated_app, "alice@example.com")
    bob = signed_in(migrated_app, "bob@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Alice project", description="mine")
    key_id = add_key(migrated_app, pid)
    add_sender(migrated_app, pid, "primary")  # so a route that deleted or changed it would show
    before = all_rows(migrated_app)

    for (template, method), data in OWNED_ROUTES.items():
        theirs = call(bob, method, template.format(id=pid, key=key_id, slot="primary"), data)
        missing = call(bob, method, template.format(id=999999, key=key_id, slot="primary"), data)
        assert theirs.status_code == 404, (method, template)
        assert missing.status_code == 404, (method, template)
        # Same page either way, so the response never reveals which ids exist.
        assert theirs.get_data() == missing.get_data(), (method, template)
        assert "Alice project" not in theirs.get_data(as_text=True), (method, template)
        assert all_rows(migrated_app) == before, (method, template)


def test_owner_still_reaches_every_route_after_the_sweep(migrated_app):
    alice = signed_in(migrated_app, "alice@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Alice project")
    key_id = add_key(migrated_app, pid)
    add_sender(migrated_app, pid, "primary")
    for path in (f"/projects/{pid}", f"/projects/{pid}/delete", f"/projects/{pid}/api-key/{key_id}/revoke",
                 f"/projects/{pid}/senders/primary/disconnect"):
        assert alice.get(path).status_code == 200


def test_user_b_never_sees_user_a_projects_in_list_or_counter(migrated_app):
    signed_in(migrated_app, "alice@example.com")
    bob = signed_in(migrated_app, "bob@example.com")
    add_project(migrated_app, "alice@example.com", "Alice project")
    assert "Alice project" not in bob.get("/projects").get_data(as_text=True)
    assert "No projects yet" in bob.get("/projects").get_data(as_text=True)
    assert re.search(r'class="stat-value">0</div>\s*<div class="stat-label">Projects<', bob.get("/dashboard").get_data(as_text=True))


# ---- Lifecycle (real PostgreSQL) -------------------------------------------------


def test_full_project_lifecycle(migrated_app):
    client = signed_in(migrated_app, "alice@example.com")

    # create
    resp = client.post("/projects/new", data={"name": "Lifecycle", "description": "first"})
    assert resp.status_code == 302
    detail = resp.headers["Location"]
    assert re.fullmatch(r"/projects/\d+", detail)
    pid = int(detail.rsplit("/", 1)[1])
    page = client.get(detail).get_data(as_text=True)
    assert "created." in page and "Lifecycle" in page

    # list
    listing = client.get("/projects").get_data(as_text=True)
    assert "Lifecycle" in listing and f'href="/projects/{pid}"' in listing

    # rename and change settings
    resp = client.post(f"/projects/{pid}/settings", data={
        "name": "Renamed", "description": "second",
        "otp_expiry_minutes": "20", "otp_max_attempts": "4", "link_expiry_minutes": "30",
        "otp_resend_cooldown_seconds": "45", "otp_max_resends": "6"})
    assert resp.status_code == 302
    assert projects_only(migrated_app) == [(pid, 1, "Renamed", "second", "active", 20, 4, 30, 45, 6)]
    listing = client.get("/projects").get_data(as_text=True)
    assert "Renamed" in listing and "Lifecycle" not in listing

    # disable, then enable
    client.post(f"/projects/{pid}/disable")
    assert projects_only(migrated_app)[0][4] == "disabled"
    assert 'class="status-badge disabled"' in client.get("/projects").get_data(as_text=True)
    client.post(f"/projects/{pid}/enable")
    assert projects_only(migrated_app)[0][4] == "active"
    assert 'class="status-badge active"' in client.get("/projects").get_data(as_text=True)

    # delete (wrong name first, then the right one)
    assert client.post(f"/projects/{pid}/delete", data={"confirm_name": "Lifecycle"}).status_code == 400
    assert len(projects_only(migrated_app)) == 1
    assert client.post(f"/projects/{pid}/delete", data={"confirm_name": "Renamed"}).status_code == 302
    assert projects_only(migrated_app) == []
    assert client.get(f"/projects/{pid}").status_code == 404
    assert "No projects yet" in client.get("/projects").get_data(as_text=True)
