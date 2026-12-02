"""Dashboard counters: Projects (Task 2.1.10) and Active API keys (Task 2.2.9)."""
import re

from app.extensions import db
from app.api_keys import generate_api_key
from app.models import ApiKey, Project, User

PASSWORD = "correct horse battery"


def signed_in(app, email="alice@example.com"):
    client = app.test_client()
    resp = client.post(
        "/register",
        data={"email": email, "password": PASSWORD, "confirm_password": PASSWORD},
    )
    assert resp.status_code == 302
    return client


def add_project(app, email, name, **kw):
    with app.app_context():
        user = db.session.query(User).filter_by(email=email).one()
        project = Project(user_id=user.id, name=name, **kw)
        db.session.add(project)
        db.session.commit()
        return project.id


def add_key(app, project_id, revoked=False):
    key = generate_api_key()
    with app.app_context():
        row = ApiKey(project_id=project_id, key_prefix=key.prefix, key_hash=key.key_hash)
        if revoked:
            row.status = "revoked"
            row.revoked_at = db.func.now()
        db.session.add(row)
        db.session.commit()


def stats(html):
    """Return {label: value} for the dashboard counters."""
    pairs = re.findall(
        r'class="stat-value">(\d+)</div>\s*<div class="stat-label">([^<]+)</div>', html
    )
    return {label: int(value) for value, label in pairs}


def dashboard(client):
    return client.get("/dashboard").get_data(as_text=True)


def test_zero_projects_shows_zero_and_empty_state(migrated_app):
    html = dashboard(signed_in(migrated_app))
    assert stats(html)["Projects"] == 0
    assert "No projects yet" in html and 'href="/projects/new"' in html


def test_counter_counts_all_own_projects_including_disabled(migrated_app):
    client = signed_in(migrated_app)
    add_project(migrated_app, "alice@example.com", "A")
    add_project(migrated_app, "alice@example.com", "B", status="disabled")
    html = dashboard(client)
    assert stats(html)["Projects"] == 2
    assert "No projects yet" not in html and 'href="/projects"' in html


def test_other_users_projects_are_not_counted(migrated_app):
    alice = signed_in(migrated_app, "alice@example.com")
    signed_in(migrated_app, "bob@example.com")
    add_project(migrated_app, "bob@example.com", "B1")
    add_project(migrated_app, "bob@example.com", "B2")
    add_project(migrated_app, "alice@example.com", "A1")
    assert stats(dashboard(alice))["Projects"] == 1


def test_counter_follows_create_and_delete(migrated_app):
    client = signed_in(migrated_app)
    client.post("/projects/new", data={"name": "One"})
    client.post("/projects/new", data={"name": "Two"})
    assert stats(dashboard(client))["Projects"] == 2
    client.post("/projects/1/delete", data={"confirm_name": "One"})
    assert stats(dashboard(client))["Projects"] == 1
    client.post("/projects/2/delete", data={"confirm_name": "Two"})
    html = dashboard(client)
    assert stats(html)["Projects"] == 0 and "No projects yet" in html


def test_counter_unaffected_by_disable(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "A")
    client.post(f"/projects/{pid}/disable")
    assert stats(dashboard(client))["Projects"] == 1


def test_emails_and_verified_counters_still_zero(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "A")
    add_key(migrated_app, pid)
    s = stats(dashboard(client))
    assert (s["Emails sent"], s["Verified"]) == (0, 0)


# ---- Active API keys (2.2.9) ---------------------------------------------------------


def test_active_keys_zero_without_keys(migrated_app):
    client = signed_in(migrated_app)
    assert stats(dashboard(client))["Active API keys"] == 0  # no projects
    add_project(migrated_app, "alice@example.com", "A")
    assert stats(dashboard(client))["Active API keys"] == 0  # a project, no key


def test_active_keys_counts_one_per_project_with_a_key(migrated_app):
    client = signed_in(migrated_app)
    a = add_project(migrated_app, "alice@example.com", "A")
    b = add_project(migrated_app, "alice@example.com", "B")
    add_project(migrated_app, "alice@example.com", "C")  # no key
    add_key(migrated_app, a)
    add_key(migrated_app, b)
    assert stats(dashboard(client))["Active API keys"] == 2


def test_revoked_keys_are_not_counted(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "A")
    add_key(migrated_app, pid, revoked=True)
    add_key(migrated_app, pid, revoked=True)
    assert stats(dashboard(client))["Active API keys"] == 0
    add_key(migrated_app, pid)
    assert stats(dashboard(client))["Active API keys"] == 1


def test_other_users_keys_are_not_counted(migrated_app):
    alice = signed_in(migrated_app, "alice@example.com")
    signed_in(migrated_app, "bob@example.com")
    add_key(migrated_app, add_project(migrated_app, "bob@example.com", "B"))
    add_key(migrated_app, add_project(migrated_app, "alice@example.com", "A"))
    assert stats(dashboard(alice))["Active API keys"] == 1


def test_active_keys_of_a_disabled_project_still_count(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "A")
    add_key(migrated_app, pid)
    client.post(f"/projects/{pid}/disable")
    assert stats(dashboard(client))["Active API keys"] == 1


def test_active_keys_follows_generate_revoke_regenerate_and_delete(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "A")
    client.post(f"/projects/{pid}/api-key/generate")
    assert stats(dashboard(client))["Active API keys"] == 1
    client.post(f"/projects/{pid}/api-key/regenerate")
    assert stats(dashboard(client))["Active API keys"] == 1  # old one revoked, new one active
    key_id = int(re.search(r"/api-key/(\d+)/revoke", client.get(f"/projects/{pid}?tab=api-key").get_data(as_text=True)).group(1))
    client.post(f"/projects/{pid}/api-key/{key_id}/revoke")
    assert stats(dashboard(client))["Active API keys"] == 0
    client.post(f"/projects/{pid}/api-key/generate")
    assert stats(dashboard(client))["Active API keys"] == 1
    client.post(f"/projects/{pid}/delete", data={"confirm_name": "A"})
    assert stats(dashboard(client))["Active API keys"] == 0  # keys go with the project
