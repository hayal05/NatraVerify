"""Create-project form (Task 2.1.5)."""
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


def all_projects(app):
    with app.app_context():
        return [
            (p.user_id, p.name, p.description, p.status)
            for p in db.session.query(Project).order_by(Project.id)
        ]


# ---- No database needed -------------------------------------------------------


def test_new_redirects_when_logged_out(make_app):
    client = make_app().test_client()
    resp = client.get("/projects/new")
    assert resp.status_code == 302
    assert unquote(resp.headers["Location"]) == "/login?next=/projects/new"


def test_post_when_logged_out_redirects_and_creates_nothing(make_app):
    resp = make_app().test_client().post("/projects/new", data={"name": "x"})
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_post_requires_csrf_token(make_app):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    resp = client.post("/projects/new", data={"name": "x"})
    assert resp.status_code == 400


# ---- Real PostgreSQL ------------------------------------------------------------


def test_form_renders_with_csrf_token_and_limits(migrated_app):
    html = signed_in(migrated_app).get("/projects/new").get_data(as_text=True)
    assert 'name="name"' in html and 'maxlength="100"' in html
    assert 'name="description"' in html and 'maxlength="500"' in html
    assert 'name="csrf_token"' in html
    assert 'href="/projects"' in html  # cancel link and active nav entry


def test_create_project_with_defaults(migrated_app):
    client = signed_in(migrated_app)
    resp = client.post(
        "/projects/new",
        data={"name": "  My app ", "description": "Sign-up checks"},
        follow_redirects=True,
    )
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "created." in html and "My app" in html
    assert all_projects(migrated_app) == [(1, "My app", "Sign-up checks", "active")]
    with migrated_app.app_context():
        p = db.session.query(Project).one()
        assert (p.otp_expiry_minutes, p.otp_max_attempts, p.link_expiry_minutes) == (10, 5, 60)
        assert (p.otp_resend_cooldown_seconds, p.otp_max_resends) == (60, 3)


def test_create_redirects_to_detail_page(migrated_app):
    resp = signed_in(migrated_app).post("/projects/new", data={"name": "A"})
    assert resp.status_code == 302 and resp.headers["Location"] == "/projects/1"


def test_description_is_optional(migrated_app):
    signed_in(migrated_app).post("/projects/new", data={"name": "No desc", "description": "  "})
    assert all_projects(migrated_app) == [(1, "No desc", None, "active")]


def test_project_belongs_to_the_signed_in_user(migrated_app):
    signed_in(migrated_app, "alice@example.com")
    bob = signed_in(migrated_app, "bob@example.com")
    bob.post("/projects/new", data={"name": "Bob's"})
    with migrated_app.app_context():
        bob_id = db.session.query(User).filter_by(email="bob@example.com").one().id
    assert all_projects(migrated_app) == [(bob_id, "Bob's", None, "active")]


def test_cannot_set_owner_or_status_from_the_form(migrated_app):
    client = signed_in(migrated_app)
    client.post(
        "/projects/new",
        data={"name": "Sneaky", "user_id": "999", "status": "disabled", "otp_max_attempts": "1000",
              "otp_max_resends": "10", "otp_resend_cooldown_seconds": "10"},
    )
    with migrated_app.app_context():
        p = db.session.query(Project).one()
        assert p.user_id != 999 and p.status == "active" and p.otp_max_attempts == 5
        assert (p.otp_resend_cooldown_seconds, p.otp_max_resends) == (60, 3)


def test_missing_name_rejected_and_description_kept(migrated_app):
    resp = signed_in(migrated_app).post(
        "/projects/new", data={"name": "   ", "description": "keep me"}
    )
    html = resp.get_data(as_text=True)
    assert resp.status_code == 400
    assert "Enter a project name." in html and "keep me" in html
    assert all_projects(migrated_app) == []


def test_name_too_long_rejected(migrated_app):
    resp = signed_in(migrated_app).post("/projects/new", data={"name": "a" * 101})
    assert resp.status_code == 400
    assert "at most 100 characters" in resp.get_data(as_text=True)
    assert all_projects(migrated_app) == []


def test_name_at_limit_accepted(migrated_app):
    signed_in(migrated_app).post("/projects/new", data={"name": "a" * 100})
    assert len(all_projects(migrated_app)) == 1


def test_description_too_long_rejected_and_name_kept(migrated_app):
    resp = signed_in(migrated_app).post(
        "/projects/new", data={"name": "Keep name", "description": "d" * 501}
    )
    html = resp.get_data(as_text=True)
    assert resp.status_code == 400
    assert "at most 500 characters" in html and 'value="Keep name"' in html
    assert all_projects(migrated_app) == []


def test_nul_byte_is_a_validation_error_not_a_server_error(migrated_app):
    client = signed_in(migrated_app)
    assert client.post("/projects/new", data={"name": "bad\x00name"}).status_code == 400
    assert client.post("/projects/new", data={"name": "ok", "description": "x\x00y"}).status_code == 400
    assert all_projects(migrated_app) == []


def test_missing_fields_do_not_crash(migrated_app):
    assert signed_in(migrated_app).post("/projects/new", data={}).status_code == 400


def test_name_is_escaped_in_form_and_flash(migrated_app):
    client = signed_in(migrated_app)
    bad = client.post("/projects/new", data={"name": "<b>x</b>", "description": "y" * 501})
    assert "<b>x</b>" not in bad.get_data(as_text=True)
    ok = client.post("/projects/new", data={"name": "<i>z</i>"}, follow_redirects=True)
    html = ok.get_data(as_text=True)
    assert "<i>z</i>" not in html and "&lt;i&gt;z&lt;/i&gt;" in html


def test_list_page_links_to_the_form(migrated_app):
    html = signed_in(migrated_app).get("/projects").get_data(as_text=True)
    assert 'href="/projects/new"' in html


def test_duplicate_names_are_allowed(migrated_app):
    client = signed_in(migrated_app)
    client.post("/projects/new", data={"name": "Same"})
    client.post("/projects/new", data={"name": "Same"})
    assert len(all_projects(migrated_app)) == 2
