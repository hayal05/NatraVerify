"""Layout, static assets, flash messages and error pages (Task 1.5)."""
import re

PASSWORD = "correct horse battery"


def signed_in_client(app, email="alice@example.com"):
    client = app.test_client()
    resp = client.post(
        "/register",
        data={"email": email, "password": PASSWORD, "confirm_password": PASSWORD},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    return client, resp


# ---- No database needed ------------------------------------------------------


def test_static_assets_are_served(make_app):
    client = make_app().test_client()
    css = client.get("/static/css/app.css")
    js = client.get("/static/js/app.js")
    assert css.status_code == 200 and "text/css" in css.content_type
    assert js.status_code == 200 and "javascript" in js.content_type


def test_login_page_renders_with_stylesheet_and_viewport(make_app):
    html = make_app().test_client().get("/login").get_data(as_text=True)
    assert 'name="viewport"' in html
    assert "/static/css/app.css" in html
    assert "<form" in html


def test_dashboard_redirects_when_logged_out(make_app):
    resp = make_app().test_client().get("/dashboard")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_404_page_is_html(make_app):
    resp = make_app().test_client().get("/no-such-page")
    assert resp.status_code == 404
    assert "text/html" in resp.content_type
    assert "Page not found" in resp.get_data(as_text=True)


def test_404_under_api_is_json(make_app):
    resp = make_app().test_client().get("/api/v1/nothing")
    assert resp.status_code == 404
    assert resp.get_json() == {"error": {"code": "not_found", "message": "The page you are looking for does not exist."}}


def test_405_page(make_app):
    resp = make_app().test_client().get("/logout")
    assert resp.status_code == 405
    assert "Method not allowed" in resp.get_data(as_text=True)


def test_500_page_hides_details(make_app):
    app = make_app(PROPAGATE_EXCEPTIONS=False)

    @app.get("/boom")
    def boom():
        raise RuntimeError("secret internal detail")

    resp = app.test_client().get("/boom")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 500
    assert "Something went wrong" in body
    assert "secret internal detail" not in body and "Traceback" not in body


def test_500_under_api_is_json(make_app):
    app = make_app(PROPAGATE_EXCEPTIONS=False)

    @app.get("/api/v1/boom")
    def boom():
        raise RuntimeError("secret internal detail")

    resp = app.test_client().get("/api/v1/boom")
    assert resp.status_code == 500
    assert resp.get_json()["error"]["code"] == "internal_error"
    assert "secret" not in resp.get_data(as_text=True)


def test_csrf_failure_shows_friendly_page(make_app):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    resp = client.post("/login", data={"email": "a@example.com", "password": PASSWORD})
    assert resp.status_code == 400
    assert "Reload the page" in resp.get_data(as_text=True)


# ---- Real PostgreSQL (skipped unless TEST_DATABASE_URL is set) ---------------


def test_dashboard_renders_layout_for_signed_in_user(make_app, migrated_app):
    client, resp = signed_in_client(migrated_app)
    html = resp.get_data(as_text=True)
    assert 'class="sidebar"' in html and 'aria-label="Main navigation"' in html
    assert "alice@example.com" in html
    assert 'aria-current="page"' in html
    for label in ("Projects", "Active API keys", "Emails sent", "Verified"):
        assert label in html
    assert len(re.findall(r'class="stat-value">0<', html)) == 4
    assert 'id="menu-btn"' in html  # mobile navigation toggle
    assert "No projects yet" in html


def test_flash_message_shown_after_register(migrated_app):
    _, resp = signed_in_client(migrated_app)
    assert "Your account has been created" in resp.get_data(as_text=True)


def test_logout_button_carries_csrf_token(migrated_app):
    _, resp = signed_in_client(migrated_app)
    assert re.search(r'action="/logout".*?name="csrf_token" value="[^"]+"', resp.get_data(as_text=True), re.S)


def test_404_for_signed_in_user_links_to_dashboard(migrated_app):
    client, _ = signed_in_client(migrated_app)
    resp = client.get("/no-such-page")
    assert resp.status_code == 404
    assert "Back to the dashboard" in resp.get_data(as_text=True)
