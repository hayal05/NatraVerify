"""Connect route (Task 3.1.4): ownership, Google URL, state binding, CSRF, headers."""
import re
from urllib.parse import parse_qs, urlsplit

import pytest
from flask_migrate import upgrade

from app.extensions import db
from app.google_config import CALLBACK_PATH
from app.models import OAuthState, Project, User
from app.oauth_state import InvalidOAuthState, consume_state, hash_state

PASSWORD = "correct horse battery"
GOOD = {
    "GOOGLE_CLIENT_ID": "1234-abc.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "GOCSPX-super-secret-value",
    "GOOGLE_REDIRECT_URI": "https://evaas.onrender.com" + CALLBACK_PATH,
}
UNSET = {k: None for k in GOOD}


def build(make_app, clean_db_url, **extra):
    """An app on a migrated database with valid Google settings, unless overridden."""
    app = make_app(DATABASE_URL=clean_db_url, **{**GOOD, **extra})
    with app.app_context():
        upgrade()
    return app


@pytest.fixture
def app(make_app, clean_db_url):
    app = build(make_app, clean_db_url)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def signed_in(app, email="alice@example.com"):
    client = app.test_client()
    resp = client.post("/register", data={"email": email, "password": PASSWORD, "confirm_password": PASSWORD})
    assert resp.status_code == 302
    client.get("/dashboard")  # clears the one-time "Account created" flash
    return client


def add_project(app, email="alice@example.com", name="P", **kw):
    with app.app_context():
        user = db.session.query(User).filter_by(email=email).one()
        p = Project(user_id=user.id, name=name, **kw)
        db.session.add(p)
        db.session.commit()
        return p.id, user.id


def connect(client, pid, slot="primary", **kw):
    return client.post(f"/projects/{pid}/senders/{slot}/connect", **kw)


def states(app):
    with app.app_context():
        return [(s.user_id, s.project_id, s.slot, s.is_system) for s in db.session.query(OAuthState).order_by(OAuthState.id)]


def query_of(resp):
    return parse_qs(urlsplit(resp.headers["Location"]).query)


def test_route_is_post_only_and_needs_login(make_app):
    app = make_app()
    rules = [r for r in app.url_map.iter_rules() if r.rule.startswith("/projects/") and r.rule.endswith("/connect")]
    assert [r.rule for r in rules] == ["/projects/<int:project_id>/senders/<slot>/connect"]  # the admin one is in test_system_sender.py
    assert rules[0].methods - {"OPTIONS"} == {"POST"}
    client = app.test_client()
    resp = connect(client, 1)
    assert resp.status_code == 302 and resp.headers["Location"].startswith("/login")
    assert client.get("/projects/1/senders/primary/connect").status_code == 405


def test_owner_is_sent_to_google_with_a_bound_state(app):
    client = signed_in(app)
    pid, uid = add_project(app)
    for slot in ("primary", "backup"):
        resp = connect(client, pid, slot)
        assert resp.status_code == 302
        split = urlsplit(resp.headers["Location"])
        assert f"{split.scheme}://{split.netloc}{split.path}" == "https://accounts.google.com/o/oauth2/v2/auth"
        q = query_of(resp)
        assert q["client_id"] == [GOOD["GOOGLE_CLIENT_ID"]]
        assert q["redirect_uri"] == [GOOD["GOOGLE_REDIRECT_URI"]]
        assert q["response_type"] == ["code"] and q["access_type"] == ["offline"] and q["prompt"] == ["consent"]
        assert q["scope"] == ["https://www.googleapis.com/auth/gmail.send openid email"]
        with app.app_context():
            result = consume_state(q["state"][0], uid)
        assert (result.user_id, result.project_id, result.slot, result.is_system) == (uid, pid, slot, False)


def test_each_click_makes_a_new_state(app):
    client = signed_in(app)
    pid, uid = add_project(app)
    values = {query_of(connect(client, pid))["state"][0] for _ in range(3)}
    assert len(values) == 3
    assert states(app) == [(uid, pid, "primary", False)] * 3


def test_the_state_is_stored_only_as_a_hash_and_not_in_cookies_or_pages(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = connect(client, pid)
    state = query_of(resp)["state"][0]
    with app.app_context():
        assert db.session.query(OAuthState).filter_by(state_hash=hash_state(state)).count() == 1
    assert state not in " ".join(resp.headers.getlist("Set-Cookie"))
    assert state not in resp.get_data(as_text=True)
    assert GOOD["GOOGLE_CLIENT_SECRET"] not in resp.headers["Location"]
    for path in (f"/projects/{pid}?tab=senders", "/dashboard", "/projects"):
        assert state not in client.get(path).get_data(as_text=True)


def test_redirect_is_not_cacheable_and_sends_no_referer(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = connect(client, pid)
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Pragma"] == "no-cache"
    assert resp.headers["Referrer-Policy"] == "no-referrer"


@pytest.mark.parametrize("slot", ["Primary", "BACKUP", "third", "system", "primary%20", "0", "p", "primary.json"])
def test_unknown_slots_are_404_and_store_nothing(app, slot):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = connect(client, pid, slot)
    assert resp.status_code == 404
    assert states(app) == []


def test_another_users_project_gets_the_same_404_as_a_missing_one(app):
    signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid, _ = add_project(app, "alice@example.com", "Alice project")
    theirs = connect(bob, pid)
    missing = connect(bob, 999999)
    bad_slot = connect(bob, pid, "third")
    assert theirs.status_code == missing.status_code == bad_slot.status_code == 404
    assert theirs.get_data() == missing.get_data() == bad_slot.get_data()
    assert "Alice project" not in theirs.get_data(as_text=True)
    assert "Location" not in theirs.headers
    assert states(app) == []


def test_huge_project_ids_are_404(app):
    client = signed_in(app)
    assert connect(client, 2**40).status_code == 404
    assert states(app) == []


def test_unconfigured_google_shows_the_message_and_stores_nothing(make_app, clean_db_url):
    app = build(make_app, clean_db_url, **UNSET)
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = connect(client, pid)
    assert resp.status_code == 302
    assert urlsplit(resp.headers["Location"]).path == f"/projects/{pid}" and "tab=senders" in resp.headers["Location"]
    assert "google.com" not in resp.headers["Location"]
    page = client.get(resp.headers["Location"]).get_data(as_text=True)
    from app.google_config import USER_MESSAGE
    assert USER_MESSAGE in page and "GOOGLE_" not in page
    assert states(app) == []
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.mark.parametrize("bad", [
    {"GOOGLE_REDIRECT_URI": "http://evil.example/oauth/google/callback"},
    {"GOOGLE_REDIRECT_URI": "https://evaas.onrender.com/other"},
    {"GOOGLE_CLIENT_SECRET": ""},
])
def test_invalid_google_settings_never_reach_google(make_app, clean_db_url, bad):
    app = build(make_app, clean_db_url, **bad)
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = connect(client, pid)
    assert resp.status_code == 302 and "google.com" not in resp.headers["Location"]
    assert states(app) == []
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_a_disabled_project_can_still_connect(app):
    client = signed_in(app)
    pid, _ = add_project(app, status="disabled")
    assert connect(client, pid).status_code == 302
    assert len(states(app)) == 1


def test_csrf_is_enforced(make_app, clean_db_url):
    app = build(make_app, clean_db_url, WTF_CSRF_ENABLED=True)
    client = app.test_client()
    # register with a real token
    page = client.get("/register").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    client.post("/register", data={"email": "a@example.com", "password": PASSWORD,
                                   "confirm_password": PASSWORD, "csrf_token": token})
    pid, _ = add_project(app, "a@example.com")
    assert connect(client, pid).status_code == 400  # no token
    assert connect(client, pid, data={"csrf_token": "forged"}).status_code == 400
    assert states(app) == []
    html = client.get(f"/projects/{pid}?tab=senders").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    resp = connect(client, pid, data={"csrf_token": token})
    assert resp.status_code == 302 and "accounts.google.com" in resp.headers["Location"]
    assert len(states(app)) == 1
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_the_form_values_cannot_choose_the_user_project_or_slot(app):
    client = signed_in(app)
    pid, uid = add_project(app)
    other_pid, _ = add_project(app, name="Other")
    resp = connect(client, pid, "primary", data={"user_id": "999", "project_id": str(other_pid),
                                                 "slot": "backup", "is_system": "1", "state": "x"})
    assert resp.status_code == 302
    assert states(app) == [(uid, pid, "primary", False)]


def test_a_state_from_the_route_is_useless_to_another_user(app):
    client = signed_in(app, "alice@example.com")
    signed_in(app, "bob@example.com")
    pid, _ = add_project(app, "alice@example.com")
    state = query_of(connect(client, pid))["state"][0]
    with app.app_context():
        bob = db.session.query(User).filter_by(email="bob@example.com").one()
        with pytest.raises(InvalidOAuthState) as info:
            consume_state(state, bob.id)
        assert info.value.reason == "wrong_user"


def test_deleting_the_project_removes_its_pending_states(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    connect(client, pid)
    assert len(states(app)) == 1
    with app.app_context():
        db.session.delete(db.session.get(Project, pid))
        db.session.commit()
    assert states(app) == []


def test_nothing_secret_is_logged(app, caplog):
    import logging

    caplog.set_level(logging.DEBUG)
    client = signed_in(app)
    pid, _ = add_project(app)
    state = query_of(connect(client, pid))["state"][0]
    assert state not in caplog.text and hash_state(state) not in caplog.text
    assert GOOD["GOOGLE_CLIENT_SECRET"] not in caplog.text
