"""Project detail page shell (Task 2.1.6)."""
import re
from urllib.parse import unquote

from app.extensions import db
from app.models import Project, User

PASSWORD = "correct horse battery"
TABS = ["api-key", "senders", "settings", "usage"]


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


def active_tab_labels(html):
    return re.findall(r'<a class="tab active"[^>]*>([^<]+)</a>', html)


# ---- No database needed -------------------------------------------------------


def test_detail_redirects_when_logged_out(make_app):
    resp = make_app().test_client().get("/projects/1")
    assert resp.status_code == 302
    assert unquote(resp.headers["Location"]) == "/login?next=/projects/1"


def test_non_numeric_id_is_404(make_app):
    client = make_app().test_client()
    assert client.get("/projects/abc").status_code == 404


# ---- Real PostgreSQL ------------------------------------------------------------


def test_owner_sees_detail_with_all_tabs(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "My app", description="Sign-up checks")
    resp = client.get(f"/projects/{pid}")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "My app" in html and "Sign-up checks" in html
    for key in TABS:
        assert f'href="/projects/{pid}?tab={key}"' in html
    assert "Active" in html  # status badge


def test_default_tab_is_api_key(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    html = client.get(f"/projects/{pid}").get_data(as_text=True)
    assert active_tab_labels(html) == ["API key"]
    assert 'id="tab-api-key"' in html


def test_each_tab_renders_its_placeholder(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    labels = {"api-key": "API key", "senders": "Senders", "settings": "Settings", "usage": "Usage"}
    for key, label in labels.items():
        resp = client.get(f"/projects/{pid}?tab={key}")
        html = resp.get_data(as_text=True)
        assert resp.status_code == 200
        assert active_tab_labels(html) == [label]
        assert f'id="tab-{key}"' in html
        if key == "settings":  # a real form since 2.1.7
            assert 'name="otp_expiry_minutes"' in html
        elif key == "api-key":  # a generate button since 2.2.4
            assert f'action="/projects/{pid}/api-key/generate"' in html
        elif key == "senders":  # two sender slots since 3.1.1
            assert 'id="sender-primary"' in html and 'id="sender-backup"' in html
        else:
            assert "coming soon" in html


def test_unknown_tab_falls_back_to_default(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    for bad in ["nope", "", "<script>", "API KEY"]:
        resp = client.get(f"/projects/{pid}", query_string={"tab": bad})
        html = resp.get_data(as_text=True)
        assert resp.status_code == 200
        assert active_tab_labels(html) == ["API key"]
        assert "<script>" not in html


def test_other_users_project_is_404_same_as_missing(migrated_app):
    alice = signed_in(migrated_app, "alice@example.com")
    bob = signed_in(migrated_app, "bob@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Secret")
    bob.get("/dashboard")  # shows (and so clears) the one-time "Account created" flash
    theirs = bob.get(f"/projects/{pid}")
    missing = bob.get("/projects/99999")
    assert theirs.status_code == missing.status_code == 404
    assert theirs.get_data() == missing.get_data()
    assert "Secret" not in theirs.get_data(as_text=True)
    assert alice.get(f"/projects/{pid}").status_code == 200


def test_huge_id_is_404_not_500(migrated_app):
    client = signed_in(migrated_app)
    assert client.get("/projects/99999999999999999999").status_code == 404


def test_disabled_project_is_still_shown_with_badge(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Off", status="disabled")
    html = client.get(f"/projects/{pid}").get_data(as_text=True)
    assert 'class="status-badge disabled"' in html


def test_name_and_description_are_escaped(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "<b>x</b>", description="<i>y</i>")
    html = client.get(f"/projects/{pid}").get_data(as_text=True)
    assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html
    assert "<i>y</i>" not in html and "&lt;i&gt;y&lt;/i&gt;" in html


def test_projects_nav_stays_active_on_detail(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    html = client.get(f"/projects/{pid}").get_data(as_text=True)
    link = re.search(r'<a class="nav-link[^"]*" href="/projects"[^>]*>', html).group(0)
    assert "active" in link


def test_list_page_links_to_detail(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "Linked")
    html = client.get("/projects").get_data(as_text=True)
    assert f'href="/projects/{pid}"' in html


def test_creating_a_project_lands_on_its_detail_page(migrated_app):
    client = signed_in(migrated_app)
    resp = client.post("/projects/new", data={"name": "Fresh"}, follow_redirects=True)
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "created." in html and 'class="tabs"' in html
