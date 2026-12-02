import re
from urllib.parse import unquote

import pytest

from app.extensions import db
from app.models import User

PASSWORD = "correct horse battery"


def register(client, email="alice@example.com", password=PASSWORD, confirm=None, **kw):
    return client.post(
        "/register",
        data={"email": email, "password": password,
              "confirm_password": password if confirm is None else confirm},
        **kw,
    )


def login(client, email="alice@example.com", password=PASSWORD, **kw):
    return client.post("/login", data={"email": email, "password": password}, **kw)


def user_count(app):
    with app.app_context():
        return db.session.query(User).count()


def csrf_token_from(client, path):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


# ---- No database needed ------------------------------------------------------


def test_dashboard_redirects_to_login_when_logged_out(make_app):
    resp = make_app().test_client().get("/dashboard")
    assert resp.status_code == 302
    assert unquote(resp.headers["Location"]) == "/login?next=/dashboard"


def test_index_redirects_to_login_when_logged_out(make_app):
    resp = make_app().test_client().get("/")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_logout_requires_post(make_app):
    assert make_app().test_client().get("/logout").status_code == 405


@pytest.mark.parametrize("path", ["/register", "/login", "/logout"])
def test_post_without_csrf_token_rejected(make_app, path):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    assert client.post(path, data={"email": "a@example.com", "password": PASSWORD}).status_code == 400


def test_forms_carry_csrf_token(make_app):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    for path in ("/login", "/register"):
        assert 'name="csrf_token"' in client.get(path).get_data(as_text=True)


# ---- Registration (real PostgreSQL) -----------------------------------------


def test_register_creates_user_with_hashed_password_and_logs_in(migrated_app):
    client = migrated_app.test_client()
    resp = register(client, email="  Alice@Example.COM ")
    assert resp.status_code == 302 and resp.headers["Location"] == "/dashboard"
    with migrated_app.app_context():
        user = db.session.query(User).one()
        assert user.email == "alice@example.com"
        assert user.password_hash != PASSWORD and PASSWORD not in user.password_hash
        assert user.password_hash.startswith(("scrypt:", "pbkdf2:"))
    page = client.get("/dashboard")
    assert page.status_code == 200 and "alice@example.com" in page.get_data(as_text=True)


@pytest.mark.parametrize(
    "kwargs,message",
    [
        ({"email": "not-an-email"}, "valid email"),
        ({"password": "short"}, "at least 8"),
        ({"confirm": "different password"}, "do not match"),
    ],
)
def test_register_validation_errors_create_no_user(migrated_app, kwargs, message):
    resp = register(migrated_app.test_client(), **kwargs)
    assert resp.status_code == 400
    assert message in resp.get_data(as_text=True)
    assert user_count(migrated_app) == 0


def test_register_duplicate_email_rejected_case_insensitively(migrated_app):
    register(migrated_app.test_client())
    resp = register(migrated_app.test_client(), email="ALICE@example.com")
    assert resp.status_code == 400
    assert "already exists" in resp.get_data(as_text=True)
    assert user_count(migrated_app) == 1


def test_register_never_echoes_password(migrated_app):
    resp = register(migrated_app.test_client(), confirm="different password")
    assert PASSWORD not in resp.get_data(as_text=True)


# ---- Login / logout (real PostgreSQL) ---------------------------------------


def test_login_success_then_logout(migrated_app):
    register(migrated_app.test_client())
    client = migrated_app.test_client()
    resp = login(client)
    assert resp.status_code == 302 and resp.headers["Location"] == "/dashboard"
    assert client.get("/dashboard").status_code == 200

    assert client.post("/logout").status_code == 302
    assert client.get("/dashboard").status_code == 302


def test_login_failures_are_indistinguishable(migrated_app):
    register(migrated_app.test_client())
    with migrated_app.app_context():
        db.session.add(User(email="off@example.com", password_hash=db.session.query(User).one().password_hash,
                            is_active=False))
        db.session.commit()
    client = migrated_app.test_client()
    wrong_password = login(client, password="wrong password!")
    unknown_email = login(client, email="nobody@example.com")
    inactive_user = login(client, email="off@example.com")  # correct password, disabled account
    bodies = []
    for r in (wrong_password, unknown_email, inactive_user):
        assert r.status_code == 401
        text = r.get_data(as_text=True)
        assert "Invalid email or password." in text
        bodies.append(re.sub(r'value="[^"]*"', "", text))  # ignore the echoed email
    assert bodies[0] == bodies[1] == bodies[2]
    assert client.get("/dashboard").status_code == 302


def test_login_redirects_to_safe_next(migrated_app):
    register(migrated_app.test_client())
    client = migrated_app.test_client()
    resp = client.post("/login", data={"email": "alice@example.com", "password": PASSWORD, "next": "/dashboard?x=1"})
    assert resp.headers["Location"] == "/dashboard?x=1"


@pytest.mark.parametrize("bad", ["https://evil.example", "//evil.example", "/\\evil.example", "javascript:alert(1)"])
def test_login_ignores_unsafe_next(migrated_app, bad):
    register(migrated_app.test_client())
    resp = migrated_app.test_client().post(
        "/login", data={"email": "alice@example.com", "password": PASSWORD, "next": bad}
    )
    assert resp.headers["Location"] == "/dashboard"


def test_session_ends_when_user_is_deactivated_or_deleted(migrated_app):
    client = migrated_app.test_client()
    register(client)
    assert client.get("/dashboard").status_code == 200
    with migrated_app.app_context():
        db.session.query(User).one().is_active = False
        db.session.commit()
    assert client.get("/dashboard").status_code == 302

    other = migrated_app.test_client()
    register(other, email="bob@example.com")
    with migrated_app.app_context():
        db.session.delete(db.session.query(User).filter_by(email="bob@example.com").one())
        db.session.commit()
    assert other.get("/dashboard").status_code == 302


def test_logged_in_user_is_redirected_away_from_login_and_register(migrated_app):
    client = migrated_app.test_client()
    register(client)
    assert client.get("/login").status_code == 302
    assert client.get("/register").status_code == 302


# ---- Cookies and CSRF (real PostgreSQL) -------------------------------------


def test_session_cookie_flags(make_app, clean_db_url):
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, SESSION_COOKIE_SECURE=True)
    with app.app_context():
        upgrade()
    resp = register(app.test_client(), base_url="https://localhost")
    cookie = next(c for c in resp.headers.getlist("Set-Cookie") if c.startswith("session="))
    assert "HttpOnly" in cookie and "Secure" in cookie
    assert "SameSite=Lax" in cookie
    assert "Expires=" in cookie  # permanent session, bounded lifetime


def test_full_flow_with_csrf_enabled(make_app, clean_db_url):
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, WTF_CSRF_ENABLED=True)
    with app.app_context():
        upgrade()
    client = app.test_client()

    token = csrf_token_from(client, "/register")
    resp = client.post("/register", data={"email": "a@example.com", "password": PASSWORD,
                                          "confirm_password": PASSWORD, "csrf_token": token})
    assert resp.status_code == 302

    token = csrf_token_from(client, "/dashboard")
    assert client.post("/logout", data={}).status_code == 400  # no token
    assert client.post("/logout", data={"csrf_token": token}).status_code == 302
    assert client.get("/dashboard").status_code == 302
