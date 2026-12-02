"""Projects list page (Task 2.1.4)."""
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

from app.extensions import db
from app.models import Project, User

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


# ---- No database needed -------------------------------------------------------


def test_projects_redirects_when_logged_out(make_app):
    resp = make_app().test_client().get("/projects")
    assert resp.status_code == 302
    assert unquote(resp.headers["Location"]) == "/login?next=/projects"


def test_projects_rejects_post(make_app):
    # Creation arrives in 2.1.5; until then the URL is read-only.
    resp = make_app().test_client().post("/projects")
    assert resp.status_code == 405


# ---- Real PostgreSQL ------------------------------------------------------------


def test_empty_state(migrated_app):
    html = signed_in(migrated_app).get("/projects").get_data(as_text=True)
    assert "No projects yet" in html
    assert "<table" not in html


def test_projects_nav_entry_is_enabled_and_active(migrated_app):
    html = signed_in(migrated_app).get("/projects").get_data(as_text=True)
    link = re.search(r'<a class="nav-link[^"]*" href="/projects"[^>]*>', html)
    assert link, "Projects entry should be a real link"
    assert "active" in link.group(0) and 'aria-current="page"' in link.group(0)
    # Projects no longer carries the "Soon" badge; the entries still to come do.
    assert re.search(r"Projects\s*<span class=\"badge\">", html) is None
    assert html.count('class="badge">Soon<') == 3  # Email Senders is enabled since 3.3.1


def test_dashboard_links_to_projects(migrated_app):
    html = signed_in(migrated_app).get("/dashboard").get_data(as_text=True)
    assert 'href="/projects"' in html
    dash = re.search(r'<a class="nav-link[^"]*" href="/dashboard"[^>]*>', html).group(0)
    projects = re.search(r'<a class="nav-link[^"]*" href="/projects"[^>]*>', html).group(0)
    assert "active" in dash and "active" not in projects


def test_lists_own_projects_newest_first(migrated_app):
    client = signed_in(migrated_app)
    first = add_project(migrated_app, "alice@example.com", "Older project")
    second = add_project(migrated_app, "alice@example.com", "Newer project")
    with migrated_app.app_context():
        now = datetime.now(timezone.utc)
        db.session.get(Project, first).created_at = now - timedelta(days=2)
        db.session.get(Project, second).created_at = now - timedelta(days=1)
        db.session.commit()
    html = client.get("/projects").get_data(as_text=True)
    assert "No projects yet" not in html
    assert html.index("Newer project") < html.index("Older project")


def test_other_users_projects_are_not_listed(migrated_app):
    alice = signed_in(migrated_app, "alice@example.com")
    signed_in(migrated_app, "bob@example.com")
    add_project(migrated_app, "alice@example.com", "Alice secret app")
    add_project(migrated_app, "bob@example.com", "Bob secret app")
    html = alice.get("/projects").get_data(as_text=True)
    assert "Alice secret app" in html
    assert "Bob secret app" not in html


def test_status_badges(migrated_app):
    client = signed_in(migrated_app)
    add_project(migrated_app, "alice@example.com", "Live one")
    add_project(migrated_app, "alice@example.com", "Paused one", status="disabled")
    html = client.get("/projects").get_data(as_text=True)
    assert 'status-badge active">Active<' in html
    assert 'status-badge disabled">Disabled<' in html


def test_names_and_descriptions_are_escaped(migrated_app):
    client = signed_in(migrated_app)
    add_project(
        migrated_app, "alice@example.com", "<script>alert(1)</script>",
        description="<img src=x onerror=alert(2)>",
    )
    html = client.get("/projects").get_data(as_text=True)
    assert "<script>alert(1)" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;alert(1)" in html


def test_long_description_is_shortened(migrated_app):
    client = signed_in(migrated_app)
    add_project(migrated_app, "alice@example.com", "Big", description="word " * 200)
    html = client.get("/projects").get_data(as_text=True)
    assert html.count("word") < 60
