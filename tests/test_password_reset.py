"""Forgot-password flow: token issue, single use, expiry, no account enumeration."""
import hashlib
import re
from datetime import datetime, timedelta, timezone

import pytest
from flask_migrate import upgrade
from werkzeug.security import check_password_hash

from app.extensions import db
from app.mailer import build_mailer
from app.models import PasswordReset, User

PASSWORD = "correct horse battery"
NEW_PASSWORD = "a brand new passphrase"
BASE_URL = "https://evaas.example"


@pytest.fixture
def app(make_app, clean_db_url):
    """App on a migrated real database with an in-memory system mailer."""
    app = make_app(DATABASE_URL=clean_db_url, SYSTEM_MAIL_BACKEND="memory", APP_BASE_URL=BASE_URL)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def register(client, email="alice@example.com"):
    return client.post(
        "/register", data={"email": email, "password": PASSWORD, "confirm_password": PASSWORD}
    )


def login(client, email="alice@example.com", password=PASSWORD):
    return client.post("/login", data={"email": email, "password": password})


def outbox(app):
    return app.extensions["system_mailer"].outbox


def token_from(message):
    return re.search(r"/reset-password/([A-Za-z0-9_-]+)", message["body"]).group(1)


def make_user(app, email="alice@example.com"):
    register(app.test_client(), email)


def request_reset(client, email="alice@example.com", **kw):
    return client.post("/forgot-password", data={"email": email}, **kw)


def issue_token(app, email="alice@example.com"):
    """Request a reset and return the emailed token."""
    request_reset(app.test_client(), email)
    return token_from(outbox(app)[-1])


def reset(client, token, password=NEW_PASSWORD, confirm=None):
    return client.post(
        f"/reset-password/{token}",
        data={"password": password, "confirm_password": password if confirm is None else confirm},
    )


def password_hash_of(app, email="alice@example.com"):
    with app.app_context():
        return db.session.query(User).filter_by(email=email).one().password_hash


def expire_all(app):
    with app.app_context():
        db.session.query(PasswordReset).update(
            {PasswordReset.expires_at: datetime.now(timezone.utc) - timedelta(seconds=1)}
        )
        db.session.commit()


# ---- No database needed ------------------------------------------------------


def test_forgot_form_renders_with_csrf_token(make_app):
    html = make_app(WTF_CSRF_ENABLED=True).test_client().get("/forgot-password").get_data(as_text=True)
    assert 'name="csrf_token"' in html and 'name="email"' in html


def test_login_page_links_to_forgot_password(make_app):
    html = make_app().test_client().get("/login").get_data(as_text=True)
    assert 'href="/forgot-password"' in html


@pytest.mark.parametrize("path", ["/forgot-password", "/reset-password/sometoken"])
def test_post_without_csrf_token_rejected(make_app, path):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    assert client.post(path, data={"email": "a@example.com", "password": NEW_PASSWORD}).status_code == 400


def test_forgot_rejects_malformed_email_without_touching_database(make_app):
    resp = make_app().test_client().post("/forgot-password", data={"email": "not-an-email"})
    assert resp.status_code == 400 and "valid email" in resp.get_data(as_text=True)


def test_oversized_token_is_invalid_without_touching_database(make_app):
    resp = make_app().test_client().get("/reset-password/" + "a" * 500)
    assert resp.status_code == 400 and "not valid" in resp.get_data(as_text=True)


def test_unknown_mail_backend_fails_loudly():
    with pytest.raises(RuntimeError):
        build_mailer("carrier-pigeon")


# ---- Requesting a reset (real PostgreSQL) -----------------------------------


def test_request_stores_only_a_hash_and_emails_a_link(app):
    make_user(app)
    resp = request_reset(app.test_client())
    assert resp.status_code == 302 and resp.headers["Location"] == "/login"

    assert len(outbox(app)) == 1
    message = outbox(app)[0]
    assert message["to"] == "alice@example.com"
    assert message["body"].count(f"{BASE_URL}/reset-password/") == 1
    token = token_from(message)

    with app.app_context():
        row = db.session.query(PasswordReset).one()
        assert row.token_hash == hashlib.sha256(token.encode()).hexdigest()
        assert token not in row.token_hash and row.used_at is None
        lifetime = row.expires_at - row.created_at
        assert timedelta(minutes=59) < lifetime <= timedelta(minutes=61)


def test_unknown_inactive_and_known_accounts_get_the_same_response(app):
    make_user(app)
    make_user(app, "off@example.com")
    with app.app_context():
        db.session.query(User).filter_by(email="off@example.com").one().is_active = False
        db.session.commit()
    pages = []
    for email in ("alice@example.com", "nobody@example.com", "off@example.com"):
        resp = request_reset(app.test_client(), email, follow_redirects=True)
        assert resp.status_code == 200
        text = resp.get_data(as_text=True)
        assert "If an account exists" in text
        pages.append(re.sub(r'value="[^"]*"', "", text))
    assert pages[0] == pages[1] == pages[2]
    # Only the active, known account produced a row and an email.
    assert [m["to"] for m in outbox(app)] == ["alice@example.com"]
    with app.app_context():
        assert db.session.query(PasswordReset).count() == 1


def test_email_is_matched_case_insensitively(app):
    make_user(app)
    request_reset(app.test_client(), "  ALICE@Example.com ")
    assert len(outbox(app)) == 1


def test_mail_failure_does_not_change_the_response(app, monkeypatch):
    make_user(app)

    def boom(*_a, **_k):
        raise RuntimeError("smtp down")

    monkeypatch.setattr(app.extensions["system_mailer"], "send", boom)
    resp = request_reset(app.test_client(), follow_redirects=True)
    assert resp.status_code == 200 and "If an account exists" in resp.get_data(as_text=True)


def test_logged_in_user_is_sent_to_dashboard(app):
    client = app.test_client()
    register(client)
    assert client.get("/forgot-password").headers["Location"] == "/dashboard"


# ---- Using a token (real PostgreSQL) ----------------------------------------


def test_valid_token_changes_password_and_is_then_spent(app):
    make_user(app)
    token = issue_token(app)
    client = app.test_client()

    page = client.get(f"/reset-password/{token}")
    assert page.status_code == 200
    assert page.headers["Referrer-Policy"] == "no-referrer" and page.headers["Cache-Control"] == "no-store"

    resp = reset(client, token)
    assert resp.status_code == 302 and resp.headers["Location"] == "/login"
    assert login(app.test_client(), password=PASSWORD).status_code == 401
    assert login(app.test_client(), password=NEW_PASSWORD).status_code == 302
    assert check_password_hash(password_hash_of(app), NEW_PASSWORD)
    with app.app_context():
        assert db.session.query(PasswordReset).one().used_at is not None


def test_reused_token_is_rejected(app):
    make_user(app)
    token = issue_token(app)
    assert reset(app.test_client(), token).status_code == 302
    assert app.test_client().get(f"/reset-password/{token}").status_code == 400
    before = password_hash_of(app)
    assert reset(app.test_client(), token, password="yet another passphrase").status_code == 400
    assert password_hash_of(app) == before


def test_expired_token_is_rejected(app):
    make_user(app)
    token = issue_token(app)
    expire_all(app)
    before = password_hash_of(app)
    assert app.test_client().get(f"/reset-password/{token}").status_code == 400
    assert reset(app.test_client(), token).status_code == 400
    assert password_hash_of(app) == before
    assert login(app.test_client(), password=PASSWORD).status_code == 302


def test_tampered_and_unknown_tokens_are_rejected(app):
    make_user(app)
    token = issue_token(app)
    tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
    for bad in (tampered, "x" * 43, "short"):
        assert app.test_client().get(f"/reset-password/{bad}").status_code == 400
        assert reset(app.test_client(), bad).status_code == 400
    assert app.test_client().get(f"/reset-password/{token}").status_code == 200  # real one untouched


def test_requesting_again_invalidates_the_older_link(app):
    make_user(app)
    first = issue_token(app)
    second = issue_token(app)
    assert first != second
    assert app.test_client().get(f"/reset-password/{first}").status_code == 400
    assert reset(app.test_client(), second).status_code == 302


def test_successful_reset_invalidates_every_other_open_reset(app):
    make_user(app)
    token = issue_token(app)
    with app.app_context():
        user = db.session.query(User).one()
        db.session.add(PasswordReset(
            user_id=user.id,
            token_hash=hashlib.sha256(b"another-open-token").hexdigest(),
            expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
        ))
        db.session.commit()
    assert reset(app.test_client(), token).status_code == 302
    assert app.test_client().get("/reset-password/another-open-token").status_code == 400
    with app.app_context():
        assert db.session.query(PasswordReset).filter(PasswordReset.used_at.is_(None)).count() == 0


@pytest.mark.parametrize(
    "kwargs,message",
    [({"password": "short"}, "at least 8"), ({"confirm": "does not match it"}, "do not match")],
)
def test_bad_new_password_keeps_the_token_usable(app, kwargs, message):
    make_user(app)
    token = issue_token(app)
    before = password_hash_of(app)
    resp = reset(app.test_client(), token, **kwargs)
    assert resp.status_code == 400 and message in resp.get_data(as_text=True)
    assert NEW_PASSWORD not in resp.get_data(as_text=True)
    assert password_hash_of(app) == before
    assert reset(app.test_client(), token).status_code == 302


def test_token_of_a_deactivated_user_is_rejected(app):
    make_user(app)
    token = issue_token(app)
    with app.app_context():
        db.session.query(User).one().is_active = False
        db.session.commit()
    assert app.test_client().get(f"/reset-password/{token}").status_code == 400
    assert reset(app.test_client(), token).status_code == 400


def test_deleting_a_user_deletes_their_resets(app):
    make_user(app)
    issue_token(app)
    with app.app_context():
        db.session.delete(db.session.query(User).one())
        db.session.commit()
        assert db.session.query(PasswordReset).count() == 0
