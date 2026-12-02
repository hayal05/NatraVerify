"""Delete a project with typed-name confirmation (Task 2.1.9)."""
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


def project_names(app):
    with app.app_context():
        return [p.name for p in db.session.query(Project).order_by(Project.id)]


def confirm(client, pid, typed):
    return client.post(f"/projects/{pid}/delete", data={"confirm_name": typed})


# ---- No database needed -------------------------------------------------------


def test_logged_out_get_and_post_redirect_to_login(make_app):
    client = make_app().test_client()
    resp = client.get("/projects/1/delete")
    assert resp.status_code == 302 and unquote(resp.headers["Location"]) == "/login?next=/projects/1/delete"
    resp = client.post("/projects/1/delete", data={"confirm_name": "x"})
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_post_requires_csrf_token(make_app):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    assert client.post("/projects/1/delete", data={"confirm_name": "x"}).status_code == 400


# ---- Real PostgreSQL ------------------------------------------------------------


def test_confirmation_page_renders_and_deletes_nothing(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "My app")
    resp = client.get(f"/projects/{pid}/delete")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "My app" in html and 'name="confirm_name"' in html and 'name="csrf_token"' in html
    assert f'action="/projects/{pid}/delete"' in html
    assert f'href="/projects/{pid}?tab=settings"' in html  # cancel
    assert project_names(migrated_app) == ["My app"]


def test_correct_name_deletes_and_redirects_to_list(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "My app")
    resp = confirm(client, pid, "My app")
    assert resp.status_code == 302 and resp.headers["Location"] == "/projects"
    assert project_names(migrated_app) == []
    html = client.get("/projects").get_data(as_text=True)
    assert "deleted." in html and "No projects yet" in html
    assert client.get(f"/projects/{pid}").status_code == 404
    assert client.get(f"/projects/{pid}/delete").status_code == 404


def test_surrounding_whitespace_in_the_typed_name_is_ignored(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "My app")
    assert confirm(client, pid, "  My app \n").status_code == 302
    assert project_names(migrated_app) == []


def test_wrong_names_are_rejected_and_nothing_is_deleted(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "My app")
    for typed in ("", "my app", "MY APP", "My ap", "My app!", "My  app", "My app extra", "delete", "x" * 5000):
        resp = confirm(client, pid, typed)
        assert resp.status_code == 400, typed
        assert "does not match" in resp.get_data(as_text=True)
        assert project_names(migrated_app) == ["My app"], typed
    assert client.post(f"/projects/{pid}/delete", data={}).status_code == 400
    assert project_names(migrated_app) == ["My app"]


def test_error_page_does_not_echo_the_typed_value(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "My app")
    html = confirm(client, pid, "<script>alert(1)</script>").get_data(as_text=True)
    assert "<script>alert(1)" not in html and "alert(1)" not in html


def test_only_the_chosen_project_is_deleted(migrated_app):
    client = signed_in(migrated_app)
    a = add_project(migrated_app, "alice@example.com", "Same")
    b = add_project(migrated_app, "alice@example.com", "Same")
    c = add_project(migrated_app, "alice@example.com", "Other")
    assert confirm(client, b, "Same").status_code == 302
    with migrated_app.app_context():
        assert sorted(p.id for p in db.session.query(Project)) == [a, c]


def test_other_users_project_gets_404_and_survives(migrated_app):
    signed_in(migrated_app, "alice@example.com")
    bob = signed_in(migrated_app, "bob@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Secret")
    assert bob.get(f"/projects/{pid}/delete").status_code == 404
    assert confirm(bob, pid, "Secret").status_code == 404
    assert confirm(bob, 99999, "x").status_code == 404
    assert confirm(bob, 99999999999999999999, "x").status_code == 404
    assert project_names(migrated_app) == ["Secret"]


def test_deleting_twice_gives_404_the_second_time(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    assert confirm(client, pid, "P").status_code == 302
    assert confirm(client, pid, "P").status_code == 404


def test_disabled_project_can_be_deleted(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Off", status="disabled")
    assert confirm(client, pid, "Off").status_code == 302
    assert project_names(migrated_app) == []


def test_special_character_names_work_and_are_escaped(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", '<b>x</b> & "q" \u00e9\u4e2d')
    html = client.get(f"/projects/{pid}/delete").get_data(as_text=True)
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html
    assert confirm(client, pid, '<b>x</b> & "q" \u00e9\u4e2d').status_code == 302
    assert project_names(migrated_app) == []


def test_settings_tab_links_to_the_confirmation_page(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    html = client.get(f"/projects/{pid}?tab=settings").get_data(as_text=True)
    assert f'href="/projects/{pid}/delete"' in html
    other = client.get(f"/projects/{pid}?tab=usage").get_data(as_text=True)
    assert f'href="/projects/{pid}/delete"' not in other


def test_deleting_a_project_leaves_the_user_account_intact(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    confirm(client, pid, "P")
    with migrated_app.app_context():
        assert db.session.query(User).filter_by(email="alice@example.com").count() == 1
    assert client.get("/dashboard").status_code == 200
