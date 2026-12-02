"""The platform system sender (Task 3.3.8): admin access, the connect flow and storage.

Real PostgreSQL, Google mocked. The system sender is the Gmail account EVaaS sends its own
email from. Only users listed in ``ADMIN_EMAILS`` may connect it; the OAuth state carries a
``system`` target, and the callback checks admin status again. It is stored in its own
one-row table (``system_senders``), never as a project sender.
"""
import logging
import re
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
import sqlalchemy as sa
from flask_migrate import upgrade
from google_helpers import SEND_SCOPE
from oauth_helpers import (
    ACCESS, ADDRESS, CODE, GOOD, ID_TOKEN, REFRESH, TOKEN_BODY, FakeResponse, GooglePost, add_project, assert_private,
    callback, page_after, signed_in,
)

from app import admin
from app.admin import admin_emails, is_admin
from app.extensions import db
from app.models import EmailSender, OAuthState, SystemSender, User
from app.oauth_google import MSG_CANCELLED, MSG_INVALID, MSG_MISSING_SCOPE, MSG_SAVE_FAILED, MSG_SYSTEM_CONNECTED
from app.oauth_state import create_state

ADMIN = "admin@example.com"
OTHER_ADMIN = "second.admin@example.com"
NEW_REFRESH = "1//0g-system-reconnect-token"
PAGE = "/admin/system-sender"
CONNECT = "/admin/system-sender/connect"
WARNING = "EVaaS can no longer send email from this Gmail account."


@pytest.fixture(autouse=True)
def google(monkeypatch):
    post = GooglePost()
    monkeypatch.setattr(requests, "post", post)
    return post


@pytest.fixture
def app(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, ADMIN_EMAILS=f"{ADMIN}, {OTHER_ADMIN}", **GOOD)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def admin_client(app, email=ADMIN):
    return signed_in(app, email)


def start_system(client):
    resp = client.post(CONNECT)
    assert resp.status_code == 302, resp.status_code
    return parse_qs(urlsplit(resp.headers["Location"]).query)["state"][0]


def sender_row(app):
    with app.app_context():
        sender = db.session.execute(db.select(SystemSender)).scalar_one_or_none()
        if sender is None:
            return None
        return {
            "address": sender.gmail_address, "token": sender.get_refresh_token(), "status": sender.status,
            "error": sender.last_error, "tested": sender.last_tested_at, "by": sender.connected_by,
            "ciphertext": sender.encrypted_refresh_token, "id": sender.id,
        }


def count(app, table):
    with app.app_context():
        return db.session.execute(sa.text(f"SELECT count(*) FROM {table}")).scalar()


def user_id(app, email):
    with app.app_context():
        return db.session.query(User).filter_by(email=email).one().id


def connect_system(app, client, google, refresh=REFRESH, **token_changes):
    google.result = FakeResponse(200, {**TOKEN_BODY, "refresh_token": refresh, **token_changes})
    return callback(client, state=start_system(client), code=CODE)


def assert_refused(resp, page):
    assert resp.status_code == 302 and resp.headers["Location"] == "/projects"
    assert MSG_INVALID in page and MSG_SYSTEM_CONNECTED not in page


# ---- Who is an admin ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("raw, expected", [
    ("a@example.com", {"a@example.com"}),
    ("A@Example.com, b@example.com", {"a@example.com", "b@example.com"}),
    ("a@example.com b@example.com", {"a@example.com", "b@example.com"}),
    ("a@example.com;b@example.com\nc@example.com", {"a@example.com", "b@example.com", "c@example.com"}),
    ("  a@example.com ,, ,", {"a@example.com"}),
    ("nobody, not-an-email, @", set()),
    ("", set()),
    (None, set()),
    (42, set()),
    (["a@example.com"], set()),
])
def test_admin_emails_parsing(raw, expected):
    assert admin_emails({"ADMIN_EMAILS": raw}) == frozenset(expected)


def test_a_missing_setting_means_nobody_is_an_admin():
    assert admin_emails({}) == frozenset()


def user(email, active=True):
    return SimpleNamespace(email=email, is_active=active)


def test_is_admin_rules(app):
    with app.app_context():
        assert is_admin(user(ADMIN)) and is_admin(user(ADMIN.upper())) and is_admin(user(f"  {ADMIN} "))
        assert not is_admin(None)
        assert not is_admin(user(ADMIN, active=False))
        assert not is_admin(user("someone@example.com"))
        assert not is_admin(user(None)) and not is_admin(user(123))
        assert not is_admin(user("example.com")) and not is_admin(user("admin@example.com.evil.test"))


def test_an_empty_setting_makes_nobody_an_admin(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, ADMIN_EMAILS="", **GOOD)
    with app.app_context():
        upgrade()
    client = signed_in(app, ADMIN)
    assert client.get(PAGE).status_code == 404 and client.post(CONNECT).status_code == 404
    assert count(app, "oauth_states") == 0


# ---- Access to the page and the connect route -------------------------------------------------------------


def test_signed_out_users_are_sent_to_login(app):
    anonymous = app.test_client()
    for resp in (anonymous.get(PAGE), anonymous.post(CONNECT)):
        assert resp.status_code == 302 and resp.headers["Location"].startswith("/login")
    assert count(app, "oauth_states") == 0


def test_customers_get_the_same_404_as_for_any_unknown_address(app):
    customer = signed_in(app, "customer@example.com")
    unknown_get, unknown_post = customer.get("/admin/nothing-here"), customer.post("/admin/nothing-here")
    page, connect = customer.get(PAGE), customer.post(CONNECT)
    assert page.status_code == connect.status_code == 404
    assert page.get_data() == unknown_get.get_data() and connect.get_data() == unknown_post.get_data()
    assert count(app, "oauth_states") == 0 and count(app, "system_senders") == 0


def test_admins_reach_the_page(app):
    resp = admin_client(app).get(PAGE)
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Platform sender" in html and "Not connected" in html and "Connect Gmail" in html


def test_both_listed_admins_have_access_and_a_third_user_does_not(app):
    assert admin_client(app, OTHER_ADMIN).get(PAGE).status_code == 200
    assert signed_in(app, "third@example.com").get(PAGE).status_code == 404


def test_an_account_that_is_switched_off_loses_admin_access_at_once(app):
    client = admin_client(app)
    assert client.get(PAGE).status_code == 200
    with app.app_context():
        db.session.query(User).filter_by(email=ADMIN).one().is_active = False
        db.session.commit()
    resp = client.get(PAGE)
    assert resp.status_code == 302 and resp.headers["Location"].startswith("/login")


def test_the_setting_is_read_per_request_so_removing_an_admin_takes_effect(app):
    client = admin_client(app)
    assert client.get(PAGE).status_code == 200
    app.config["ADMIN_EMAILS"] = OTHER_ADMIN
    assert client.get(PAGE).status_code == 404


def test_the_connect_route_is_post_only(app):
    client = admin_client(app)
    assert client.get(CONNECT).status_code == 405
    assert client.put(CONNECT).status_code == 405 and client.delete(CONNECT).status_code == 405
    assert client.post(PAGE).status_code == 405


def test_the_connect_route_enforces_csrf(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, ADMIN_EMAILS=ADMIN, WTF_CSRF_ENABLED=True, **GOOD)
    with app.app_context():
        upgrade()
    client = app.test_client()
    page = client.get("/register").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    client.post("/register", data={"email": ADMIN, "password": "correct horse battery",
                                   "confirm_password": "correct horse battery", "csrf_token": token})
    assert client.post(CONNECT).status_code == 400  # no token
    assert count(app, "oauth_states") == 0
    html = client.get(PAGE).get_data(as_text=True)
    token = re.search(rf'action="{CONNECT}">\s*<input type="hidden" name="csrf_token" value="([^"]+)"', html).group(1)
    assert client.post(CONNECT, data={"csrf_token": token}).status_code == 302


def test_the_navigation_entry_is_shown_to_admins_only(app):
    customer = signed_in(app, "customer@example.com")
    assert PAGE not in customer.get("/dashboard").get_data(as_text=True)
    assert PAGE not in customer.get("/projects").get_data(as_text=True)
    admin_page = admin_client(app).get("/dashboard").get_data(as_text=True)
    assert f'href="{PAGE}"' in admin_page and "Platform sender" in admin_page
    assert 'class="nav-link active"' in admin_client(app, OTHER_ADMIN).get(PAGE).get_data(as_text=True)
    assert PAGE not in app.test_client().get("/login").get_data(as_text=True)


# ---- Starting the connection ------------------------------------------------------------------------------


def test_the_connect_route_sends_the_admin_to_google_with_a_system_state(app):
    client = admin_client(app)
    resp = client.post(CONNECT)
    assert resp.status_code == 302
    url = urlsplit(resp.headers["Location"])
    assert f"{url.scheme}://{url.netloc}{url.path}" == "https://accounts.google.com/o/oauth2/v2/auth"
    q = parse_qs(url.query)
    assert q["client_id"] == [GOOD["GOOGLE_CLIENT_ID"]] and q["redirect_uri"] == [GOOD["GOOGLE_REDIRECT_URI"]]
    assert q["access_type"] == ["offline"] and q["prompt"] == ["consent"] and SEND_SCOPE in q["scope"][0]
    assert_private(resp)
    with app.app_context():
        row = db.session.query(OAuthState).one()
        assert (row.user_id, row.project_id, row.slot, row.is_system) == (user_id(app, ADMIN), None, None, True)
        assert q["state"][0] not in row.state_hash and row.used_at is None


def test_each_click_makes_a_new_state(app):
    client = admin_client(app)
    assert start_system(client) != start_system(client)
    assert count(app, "oauth_states") == 2


def test_form_fields_cannot_change_what_is_being_connected(app):
    client = admin_client(app)
    resp = client.post(CONNECT, data={"project_id": "1", "slot": "backup", "is_system": "0", "user_id": "99"})
    assert resp.status_code == 302
    with app.app_context():
        row = db.session.query(OAuthState).one()
        assert (row.project_id, row.slot, row.is_system, row.user_id) == (None, None, True, user_id(app, ADMIN))


def test_without_google_setup_nothing_starts_and_the_page_says_why(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, ADMIN_EMAILS=ADMIN, **{**GOOD, "GOOGLE_CLIENT_ID": None})
    with app.app_context():
        upgrade()
    client = signed_in(app, ADMIN)
    html = client.get(PAGE).get_data(as_text=True)
    assert "/connect" not in html and re.search(r'<button[^>]*disabled[^>]*>\s*Connect Gmail\s*</button>', html)
    assert "GOOGLE_" not in html
    resp = client.post(CONNECT)
    assert resp.status_code == 302 and resp.headers["Location"] == PAGE
    assert count(app, "oauth_states") == 0 and "accounts.google.com" not in resp.headers["Location"]


# ---- Completing the connection ----------------------------------------------------------------------------


def test_connecting_stores_the_platform_sender_encrypted(app, google):
    client = admin_client(app)
    resp = connect_system(app, client, google)
    assert resp.status_code == 302 and resp.headers["Location"] == PAGE
    assert_private(resp)
    assert MSG_SYSTEM_CONNECTED in page_after(client, resp)
    row = sender_row(app)
    assert row["id"] == 1 and row["address"] == ADDRESS and row["token"] == REFRESH
    assert row["status"] == "connected" and row["error"] is None and row["tested"] is None
    assert row["by"] == user_id(app, ADMIN)
    assert REFRESH not in row["ciphertext"] and ACCESS not in row["ciphertext"]
    (url, kwargs), = google.calls
    assert kwargs["data"]["code"] == CODE  # one exchange, nothing else


def test_the_page_shows_the_connected_account_and_no_secret(app, google):
    client = admin_client(app)
    connect_system(app, client, google)
    html = client.get(PAGE).get_data(as_text=True)
    assert ADDRESS in html and "Connected" in html and "Reconnect Gmail" in html and "Never" in html
    assert WARNING not in html
    for secret in (CODE, REFRESH, ACCESS, ID_TOKEN, GOOD["GOOGLE_CLIENT_SECRET"], sender_row(app)["ciphertext"]):
        assert secret not in html


def test_it_is_not_a_project_sender_and_touches_no_project_data(app, google):
    client = admin_client(app)
    pid = add_project(app, ADMIN)
    connect_system(app, client, google)
    assert count(app, "email_senders") == 0 and count(app, "system_senders") == 1
    assert "Not connected" in client.get(f"/projects/{pid}?tab=senders").get_data(as_text=True)
    senders_page = client.get("/senders").get_data(as_text=True)
    assert ADDRESS not in senders_page and "Platform sender" not in senders_page.split("sender-slots")[1]


def test_reconnecting_updates_the_one_row(app, google):
    client = admin_client(app)
    connect_system(app, client, google)
    with app.app_context():
        db.session.execute(sa.text("UPDATE system_senders SET status='needs_reconnect', last_error='revoked', "
                                   "last_tested_at=now()"))
        db.session.commit()
    flagged = client.get(PAGE).get_data(as_text=True)
    assert WARNING in flagged and "Needs reconnect" in flagged and 'class="btn btn-primary">Reconnect Gmail<' in flagged
    before = sender_row(app)
    connect_system(app, client, google, refresh=NEW_REFRESH)
    after = sender_row(app)
    assert count(app, "system_senders") == 1 and after["id"] == before["id"]
    assert after["token"] == NEW_REFRESH and after["ciphertext"] != before["ciphertext"]
    assert after["status"] == "connected" and after["error"] is None and after["tested"] is None
    assert WARNING not in client.get(PAGE).get_data(as_text=True)


def test_a_different_admin_reconnecting_takes_over_the_record_of_who_connected(app, google):
    connect_system(app, admin_client(app), google)
    connect_system(app, admin_client(app, OTHER_ADMIN), google, refresh=NEW_REFRESH)
    row = sender_row(app)
    assert count(app, "system_senders") == 1 and row["by"] == user_id(app, OTHER_ADMIN)


def test_the_stored_connection_survives_a_deleted_admin_account(app, google):
    connect_system(app, admin_client(app), google)
    with app.app_context():
        db.session.delete(db.session.query(User).filter_by(email=ADMIN).one())
        db.session.commit()
    row = sender_row(app)
    assert row["by"] is None and row["token"] == REFRESH


# ---- When the connection is refused or fails ---------------------------------------------------------------


def test_a_customer_holding_a_system_state_is_refused_like_any_bad_state(app, google):
    customer = signed_in(app, "customer@example.com")
    with app.app_context():
        state = create_state(user_id(app, "customer@example.com"), system=True)
    resp = callback(customer, state=state, code=CODE)
    assert_refused(resp, page_after(customer, resp))
    assert_private(resp)
    assert google.calls == [] and count(app, "system_senders") == 0


def test_admin_status_is_checked_again_when_google_sends_the_person_back(app, google):
    client = admin_client(app)
    state = start_system(client)
    app.config["ADMIN_EMAILS"] = OTHER_ADMIN  # the admin was removed while they were at Google
    resp = callback(client, state=state, code=CODE)
    assert_refused(resp, page_after(client, resp))
    assert google.calls == [] and count(app, "system_senders") == 0


def test_another_admins_system_state_cannot_be_used(app, google):
    first, second = admin_client(app), admin_client(app, OTHER_ADMIN)
    state = start_system(first)
    resp = callback(second, state=state, code=CODE)
    assert_refused(resp, page_after(second, resp))
    assert google.calls == [] and count(app, "system_senders") == 0
    # the refusal did not burn it for its owner
    assert MSG_SYSTEM_CONNECTED in page_after(first, callback(first, state=state, code=CODE))


def test_a_system_state_works_once(app, google):
    client = admin_client(app)
    state = start_system(client)
    google.result = FakeResponse(200, {**TOKEN_BODY, "refresh_token": NEW_REFRESH})
    first = callback(client, state=state, code=CODE)
    assert MSG_SYSTEM_CONNECTED in page_after(client, first)  # shows (and so clears) the one-time message
    google.result = FakeResponse(200, {**TOKEN_BODY, "refresh_token": "replayed"})
    resp = callback(client, state=state, code=CODE)
    assert_refused(resp, page_after(client, resp))
    assert sender_row(app)["token"] == NEW_REFRESH and len(google.calls) == 1


def test_a_project_state_never_saves_the_system_sender_and_the_reverse(app, google):
    client = admin_client(app)
    pid = add_project(app, ADMIN)
    project_state = parse_qs(urlsplit(client.post(f"/projects/{pid}/senders/primary/connect").headers["Location"]).query)["state"][0]
    callback(client, state=project_state, code=CODE)
    assert count(app, "email_senders") == 1 and count(app, "system_senders") == 0
    connect_system(app, client, google)
    assert count(app, "email_senders") == 1 and count(app, "system_senders") == 1


def test_cancelling_changes_nothing_and_returns_to_the_admin_page(app, google):
    client = admin_client(app)
    resp = callback(client, state=start_system(client), error="access_denied")
    assert resp.status_code == 302 and resp.headers["Location"] == PAGE
    assert MSG_CANCELLED in page_after(client, resp)
    assert count(app, "system_senders") == 0 and google.calls == []


@pytest.mark.parametrize("body, message", [
    ({k: v for k, v in TOKEN_BODY.items() if k != "refresh_token"}, None),
    ({**TOKEN_BODY, "scope": "openid https://www.googleapis.com/auth/userinfo.email"}, MSG_MISSING_SCOPE),
])
def test_failed_connections_return_to_the_admin_page_and_save_nothing(app, google, body, message):
    client = admin_client(app)
    google.result = FakeResponse(200, body)
    resp = callback(client, state=start_system(client), code=CODE)
    assert resp.status_code == 302 and resp.headers["Location"] == PAGE
    page = page_after(client, resp)
    assert MSG_SYSTEM_CONNECTED not in page and (message is None or message in page)
    assert count(app, "system_senders") == 0 and CODE not in page


def test_a_failed_reconnect_leaves_the_existing_sender_as_it_was(app, google):
    client = admin_client(app)
    connect_system(app, client, google)
    before = sender_row(app)
    google.result = FakeResponse(400, {"error": "invalid_grant"})
    callback(client, state=start_system(client), code=CODE)
    assert sender_row(app) == before


def test_a_network_failure_is_a_friendly_error_with_no_secret_in_logs(app, google, caplog):
    caplog.set_level(logging.DEBUG)
    client = admin_client(app)
    google.result = requests.exceptions.ConnectionError(f"dns failure {CODE} {REFRESH} {GOOD['GOOGLE_CLIENT_SECRET']}")
    resp = callback(client, state=start_system(client), code=CODE)
    page = page_after(client, resp)
    assert resp.headers["Location"] == PAGE and count(app, "system_senders") == 0
    assert "the system sender" in caplog.text  # the log says what failed
    assert not any(s in caplog.text + page for s in (CODE, REFRESH, GOOD["GOOGLE_CLIENT_SECRET"]))


def test_a_save_failure_gives_a_safe_message_saves_nothing_and_logs_no_secret(app, google, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)

    def boom(self, token):
        raise RuntimeError(f"cannot encrypt {token}")

    client = admin_client(app)
    google.result = FakeResponse(200, {**TOKEN_BODY, "refresh_token": NEW_REFRESH})
    state = start_system(client)
    with monkeypatch.context() as patch:
        patch.setattr(SystemSender, "set_refresh_token", boom)
        resp = callback(client, state=state, code=CODE)
        page = page_after(client, resp)
    assert resp.headers["Location"] == PAGE and MSG_SAVE_FAILED in page and MSG_SYSTEM_CONNECTED not in page
    assert count(app, "system_senders") == 0
    assert "RuntimeError" in caplog.text and NEW_REFRESH not in caplog.text + page


def test_a_lost_insert_race_updates_the_winners_row(app, google, monkeypatch):
    """Two callbacks both see no row; the second hits the primary key and then updates."""
    client = admin_client(app)
    connect_system(app, client, google, refresh="winner")
    from app import oauth_google

    real, calls = oauth_google._save_system_sender, {"n": 0}

    def racing(user, account):
        calls["n"] += 1
        if calls["n"] == 1:  # pretend the lookup found nothing, as when another request inserts first
            db.session.add(SystemSender(id=1, gmail_address="x@gmail.com", encrypted_refresh_token="ct"))
            return
        return real(user, account)

    monkeypatch.setattr(oauth_google, "_save_system_sender", racing)
    resp = connect_system(app, client, google, refresh="loser")
    assert MSG_SYSTEM_CONNECTED in page_after(client, resp) and calls["n"] == 2
    assert sender_row(app)["token"] == "loser" and count(app, "system_senders") == 1


# ---- The model ---------------------------------------------------------------------------------------------


def test_the_database_allows_only_one_system_sender(app):
    with app.app_context():
        db.session.add(SystemSender(gmail_address="a@gmail.com", encrypted_refresh_token="ct"))
        db.session.commit()
        db.session.add(SystemSender(id=1, gmail_address="b@gmail.com", encrypted_refresh_token="ct"))
        with pytest.raises(sa.exc.IntegrityError):
            db.session.commit()
        db.session.rollback()
        db.session.add(SystemSender(id=2, gmail_address="c@gmail.com", encrypted_refresh_token="ct"))
        with pytest.raises(sa.exc.IntegrityError):
            db.session.commit()


def test_the_model_never_shows_its_token_and_lowercases_the_address(app):
    with app.app_context():
        sender = SystemSender(gmail_address="  Mixed.Case@Gmail.com ")
        sender.set_refresh_token(REFRESH)
        assert sender.gmail_address == "mixed.case@gmail.com"
        assert REFRESH not in repr(sender) and REFRESH not in sender.encrypted_refresh_token
        assert sender.get_refresh_token() == REFRESH


def test_the_state_helper_still_builds_no_project_target_for_system_states(app):
    with app.app_context():
        uid = admin_client(app) and user_id(app, ADMIN)
        with pytest.raises(ValueError):
            create_state(uid, 1, "primary", system=True)
        assert create_state(uid, system=True)


def test_the_admin_module_exposes_one_blueprint_with_the_expected_routes(app):
    rules = {(r.rule, tuple(sorted(r.methods - {"HEAD", "OPTIONS"}))) for r in app.url_map.iter_rules()
             if r.endpoint.startswith("admin.")}
    assert rules == {(PAGE, ("GET",)), (CONNECT, ("POST",))}
    assert admin.bp.url_prefix == "/admin"
