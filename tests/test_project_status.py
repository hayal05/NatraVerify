"""Disable / enable a project (Task 2.1.8)."""
import re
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


def snapshot(app, pid):
    with app.app_context():
        p = db.session.get(Project, pid)
        return (p.user_id, p.name, p.description, p.otp_expiry_minutes,
                p.otp_max_attempts, p.link_expiry_minutes)


def status_of(app, pid):
    with app.app_context():
        return db.session.get(Project, pid).status


# ---- No database needed -------------------------------------------------------


def test_logged_out_posts_redirect_to_login(make_app):
    client = make_app().test_client()
    for action in ("disable", "enable"):
        resp = client.post(f"/projects/1/{action}")
        assert resp.status_code == 302 and unquote(resp.headers["Location"]).startswith("/login")


def test_get_is_not_allowed(make_app):
    client = make_app().test_client()
    for action in ("disable", "enable"):
        assert client.get(f"/projects/1/{action}").status_code in (302, 405)


def test_posts_require_csrf_token(make_app):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    for action in ("disable", "enable"):
        assert client.post(f"/projects/1/{action}").status_code == 400


# ---- Real PostgreSQL ------------------------------------------------------------


def test_signed_in_get_is_405_and_changes_nothing(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    assert client.get(f"/projects/{pid}/disable").status_code == 405
    assert status_of(migrated_app, pid) == "active"


def test_disable_then_enable(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "My app")
    resp = client.post(f"/projects/{pid}/disable")
    assert resp.status_code == 302 and resp.headers["Location"] == f"/projects/{pid}?tab=api-key"
    assert status_of(migrated_app, pid) == "disabled"
    html = client.get(resp.headers["Location"]).get_data(as_text=True)
    assert "disabled." in html and 'class="status-badge disabled"' in html
    assert "Enable project" in html and "Disable project" not in html
    assert "This project is disabled" in html

    resp = client.post(f"/projects/{pid}/enable")
    assert status_of(migrated_app, pid) == "active"
    html = client.get(resp.headers["Location"]).get_data(as_text=True)
    assert "enabled." in html and 'class="status-badge active"' in html
    assert "Disable project" in html and "Enable project" not in html
    assert "This project is disabled" not in html


def test_repeating_either_action_is_harmless(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    assert client.post(f"/projects/{pid}/enable").status_code == 302
    assert status_of(migrated_app, pid) == "active"
    client.post(f"/projects/{pid}/disable")
    assert client.post(f"/projects/{pid}/disable").status_code == 302
    assert status_of(migrated_app, pid) == "disabled"


def test_other_fields_are_untouched(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Keep", description="d",
                      otp_expiry_minutes=7, otp_max_attempts=4, link_expiry_minutes=90)
    before = snapshot(migrated_app, pid)
    client.post(f"/projects/{pid}/disable")
    client.post(f"/projects/{pid}/enable")
    assert snapshot(migrated_app, pid) == before


def test_returns_to_the_same_tab_and_ignores_bad_tab_values(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    resp = client.post(f"/projects/{pid}/disable", data={"tab": "settings"})
    assert resp.headers["Location"] == f"/projects/{pid}?tab=settings"
    for bad in ("nope", "", "//evil.example", "https://evil.example"):
        resp = client.post(f"/projects/{pid}/enable", data={"tab": bad})
        assert resp.headers["Location"] == f"/projects/{pid}?tab=api-key"


def test_form_cannot_set_other_fields(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    client.post(f"/projects/{pid}/disable", data={"name": "hacked", "status": "active", "user_id": "9"})
    assert snapshot(migrated_app, pid)[:2] == (1, "P")
    assert status_of(migrated_app, pid) == "disabled"


def test_other_users_project_gets_404_and_is_untouched(migrated_app):
    signed_in(migrated_app, "alice@example.com")
    bob = signed_in(migrated_app, "bob@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Secret")
    assert bob.post(f"/projects/{pid}/disable").status_code == 404
    assert status_of(migrated_app, pid) == "active"
    add_project(migrated_app, "alice@example.com", "Off", status="disabled")
    assert bob.post(f"/projects/{pid + 1}/enable").status_code == 404
    assert status_of(migrated_app, pid + 1) == "disabled"
    for bad in (99999, 99999999999999999999):
        assert bob.post(f"/projects/{bad}/disable").status_code == 404


def test_detail_buttons_post_with_csrf_token_and_current_tab(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    html = client.get(f"/projects/{pid}?tab=usage").get_data(as_text=True)
    form = re.search(rf'<form method="post" action="/projects/{pid}/disable">(.*?)</form>', html, re.S)
    assert form and 'name="csrf_token"' in form.group(1) and 'name="tab" value="usage"' in form.group(1)


def test_badges_on_list_and_detail(migrated_app):
    client = signed_in(migrated_app)
    on = add_project(migrated_app, "alice@example.com", "On")
    off = add_project(migrated_app, "alice@example.com", "Off", status="disabled")
    listing = client.get("/projects").get_data(as_text=True)
    assert 'class="status-badge active"' in listing and 'class="status-badge disabled"' in listing
    assert 'class="status-badge active"' in client.get(f"/projects/{on}").get_data(as_text=True)
    assert 'class="status-badge disabled"' in client.get(f"/projects/{off}").get_data(as_text=True)
    client.post(f"/projects/{on}/disable")
    listing = client.get("/projects").get_data(as_text=True)
    assert listing.count('class="status-badge disabled"') == 2


def test_flash_escapes_the_project_name(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "<b>x</b>")
    html = client.post(f"/projects/{pid}/disable", follow_redirects=True).get_data(as_text=True)
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html


def test_settings_still_editable_while_disabled(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    client.post(f"/projects/{pid}/disable")
    resp = client.post(f"/projects/{pid}/settings", data={
        "name": "Renamed", "description": "", "otp_expiry_minutes": "10",
        "otp_max_attempts": "5", "link_expiry_minutes": "60",
        "otp_resend_cooldown_seconds": "60", "otp_max_resends": "3"})
    assert resp.status_code == 302
    assert status_of(migrated_app, pid) == "disabled"
