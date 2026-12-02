"""Settings tab: rename, description, OTP, link and OTP-resend settings (Tasks 2.1.7, 4.3.1)."""
import re
from urllib.parse import unquote

from app.extensions import db
from app.models import Project, User

PASSWORD = "correct horse battery"
FIELDS = (
    "otp_expiry_minutes", "otp_max_attempts", "link_expiry_minutes",
    "otp_resend_cooldown_seconds", "otp_max_resends",
)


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
        return (p.user_id, p.name, p.description, p.status) + tuple(getattr(p, f) for f in FIELDS)


def good(**over):
    data = {
        "name": "Renamed",
        "description": "New text",
        "otp_expiry_minutes": "15",
        "otp_max_attempts": "3",
        "link_expiry_minutes": "120",
        "otp_resend_cooldown_seconds": "30",
        "otp_max_resends": "2",
    }
    data.update(over)
    return data


def post(client, pid, **over):
    return client.post(f"/projects/{pid}/settings", data=good(**over))


# ---- No database needed -------------------------------------------------------


def test_post_when_logged_out_redirects(make_app):
    resp = make_app().test_client().post("/projects/1/settings", data=good())
    assert resp.status_code == 302
    assert unquote(resp.headers["Location"]).startswith("/login")


def test_get_not_allowed(make_app):
    assert make_app().test_client().get("/projects/1/settings").status_code in (302, 405)


def test_post_requires_csrf_token(make_app):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    assert client.post("/projects/1/settings", data=good()).status_code == 400


# ---- Real PostgreSQL ------------------------------------------------------------


def test_form_is_prefilled_with_current_values_and_bounds(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "My app", description="Desc",
                      otp_expiry_minutes=7, otp_max_attempts=4, link_expiry_minutes=90)
    html = client.get(f"/projects/{pid}?tab=settings").get_data(as_text=True)
    assert 'name="csrf_token"' in html
    assert re.search(r'id="name"[^>]*value="My app"', html)
    assert ">Desc</textarea>" in html
    assert re.search(r'id="otp_expiry_minutes"[^>]*min="1" max="60"[^>]*value="7"', html)
    assert re.search(r'id="otp_max_attempts"[^>]*min="1" max="10"[^>]*value="4"', html)
    assert re.search(r'id="link_expiry_minutes"[^>]*min="5" max="1440"[^>]*value="90"', html)


def test_resend_fields_show_defaults_bounds_and_hints(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Fresh")
    html = client.get(f"/projects/{pid}?tab=settings").get_data(as_text=True)
    assert re.search(r'id="otp_resend_cooldown_seconds"[^>]*min="10" max="600"[^>]*value="60"', html)
    assert re.search(r'id="otp_max_resends"[^>]*min="0" max="10"[^>]*value="3"', html)
    assert "Resend cooldown (seconds)" in html and "Maximum resends per code" in html
    assert "Use 0 to turn resend off." in html


def test_resend_fields_show_saved_values(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Custom",
                      otp_resend_cooldown_seconds=45, otp_max_resends=0)
    html = client.get(f"/projects/{pid}?tab=settings").get_data(as_text=True)
    assert re.search(r'id="otp_resend_cooldown_seconds"[^>]*value="45"', html)
    assert re.search(r'id="otp_max_resends"[^>]*value="0"', html)


def test_form_only_on_settings_tab(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    for tab in ("api-key", "senders", "usage"):
        html = client.get(f"/projects/{pid}?tab={tab}").get_data(as_text=True)
        assert "otp_expiry_minutes" not in html
        assert "otp_resend_cooldown_seconds" not in html and "otp_max_resends" not in html


def test_save_updates_everything_and_redirects_to_settings_tab(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Old", description="old")
    resp = post(client, pid)
    assert resp.status_code == 302
    assert resp.headers["Location"] == f"/projects/{pid}?tab=settings"
    assert snapshot(migrated_app, pid) == (1, "Renamed", "New text", "active", 15, 3, 120, 30, 2)
    html = client.get(resp.headers["Location"]).get_data(as_text=True)
    assert "Settings saved." in html


def test_name_is_trimmed_and_description_can_be_cleared(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Old", description="old")
    post(client, pid, name="  Spaced  ", description="   ")
    snap = snapshot(migrated_app, pid)
    assert snap[1] == "Spaced" and snap[2] is None


def test_boundary_values_are_accepted(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    post(client, pid, otp_expiry_minutes="1", otp_max_attempts="1", link_expiry_minutes="5",
         otp_resend_cooldown_seconds="10", otp_max_resends="0")
    assert snapshot(migrated_app, pid)[4:] == (1, 1, 5, 10, 0)
    post(client, pid, otp_expiry_minutes="60", otp_max_attempts="10", link_expiry_minutes="1440",
         otp_resend_cooldown_seconds="600", otp_max_resends="10")
    assert snapshot(migrated_app, pid)[4:] == (60, 10, 1440, 600, 10)


def test_out_of_range_and_bad_numbers_are_rejected_and_nothing_changes(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Keep", description="keep")
    before = snapshot(migrated_app, pid)
    bad = {
        "otp_expiry_minutes": ["0", "61", "-1", "abc", "", "5.5", "+5", "9" * 5000],
        "otp_max_attempts": ["0", "11", "ten", ""],
        "link_expiry_minutes": ["4", "1441", "1e3", " ", "\u0665"],
        "otp_resend_cooldown_seconds": ["0", "9", "601", "-30", "1.5", "sixty", "", " ", "\u0665\u0660"],
        "otp_max_resends": ["-1", "11", "three", "", "0.0", "+1", "\u0663"],
    }
    for field, values in bad.items():
        for value in values:
            resp = post(client, pid, **{field: value})
            assert resp.status_code == 400, (field, value)
            assert 'class="field-error"' in resp.get_data(as_text=True)
            assert snapshot(migrated_app, pid) == before, (field, value)


def test_resend_settings_can_be_turned_off_and_back_on(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    assert post(client, pid, otp_max_resends="0").status_code == 302
    assert snapshot(migrated_app, pid)[-1] == 0
    html = client.get(f"/projects/{pid}?tab=settings").get_data(as_text=True)
    assert re.search(r'id="otp_max_resends"[^>]*value="0"', html)
    assert post(client, pid, otp_max_resends="4").status_code == 302
    assert snapshot(migrated_app, pid)[-1] == 4


def test_resend_errors_name_the_field_and_the_bounds(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    html = post(client, pid, otp_resend_cooldown_seconds="5", otp_max_resends="11").get_data(as_text=True)
    assert "Resend cooldown (seconds) must be between 10 and 600." in html
    assert "Maximum resends per code must be between 0 and 10." in html
    html = post(client, pid, otp_max_resends="x").get_data(as_text=True)
    assert "Maximum resends per code must be a whole number." in html


def test_each_resend_field_is_required_on_its_own(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Keep")
    before = snapshot(migrated_app, pid)
    for field in ("otp_resend_cooldown_seconds", "otp_max_resends"):
        data = good()
        del data[field]
        resp = client.post(f"/projects/{pid}/settings", data=data)
        assert resp.status_code == 400, field
        assert "Enter a value for" in resp.get_data(as_text=True)
    assert snapshot(migrated_app, pid) == before


def test_error_rerenders_form_with_submitted_values_and_old_title(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Original")
    resp = post(client, pid, name="New name", otp_expiry_minutes="999")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 400
    assert "OTP expiry (minutes) must be between 1 and 60." in html
    assert re.search(r'id="name"[^>]*value="New name"', html)
    assert re.search(r'id="otp_expiry_minutes"[^>]*value="999"', html)
    assert 'class="project-title">Original<' in html  # header not changed by a failed save
    assert 'class="tab active"' in html and "Settings</a>" in html


def test_name_and_description_validation(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Keep")
    before = snapshot(migrated_app, pid)
    for over in ({"name": ""}, {"name": "x" * 101}, {"name": "a\x00b"}, {"name": "a\nb"},
                 {"description": "y" * 501}, {"description": "bell\x07"}):
        assert post(client, pid, **over).status_code == 400, over
    assert snapshot(migrated_app, pid) == before


def test_missing_fields_do_not_crash(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Keep")
    before = snapshot(migrated_app, pid)
    assert client.post(f"/projects/{pid}/settings", data={}).status_code == 400
    assert snapshot(migrated_app, pid) == before


def test_form_cannot_change_status_owner_or_id(migrated_app):
    client = signed_in(migrated_app)
    bob = signed_in(migrated_app, "bob@example.com")  # user id 2
    pid = add_project(migrated_app, "alice@example.com", "P")
    resp = client.post(
        f"/projects/{pid}/settings",
        data=good(status="disabled", user_id="2", id="999", created_at="2000-01-01"),
    )
    assert resp.status_code == 302
    snap = snapshot(migrated_app, pid)
    assert snap[0] == 1 and snap[3] == "active"
    assert bob.get(f"/projects/{pid}").status_code == 404


def test_other_users_project_gets_404_and_is_untouched(migrated_app):
    signed_in(migrated_app, "alice@example.com")
    bob = signed_in(migrated_app, "bob@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Secret")
    before = snapshot(migrated_app, pid)
    assert post(bob, pid).status_code == 404
    assert post(bob, 99999).status_code == 404
    assert post(bob, 99999999999999999999).status_code == 404
    assert snapshot(migrated_app, pid) == before


def test_disabled_project_settings_can_still_be_edited(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Off", status="disabled")
    assert post(client, pid).status_code == 302
    snap = snapshot(migrated_app, pid)
    assert snap[1] == "Renamed" and snap[3] == "disabled"


def test_values_are_escaped_in_the_form(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "<b>x</b>", description="</textarea><i>y</i>")
    html = client.get(f"/projects/{pid}?tab=settings").get_data(as_text=True)
    assert "<b>x</b>" not in html and "<i>y</i>" not in html
    bad = post(client, pid, name="<u>z</u>", otp_expiry_minutes="<s>1</s>")
    body = bad.get_data(as_text=True)
    assert "<u>z</u>" not in body and "<s>1</s>" not in body
