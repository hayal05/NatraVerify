"""Test connection action (Task 3.3.4): ``POST /projects/<id>/senders/<slot>/test``. Google is mocked.

Real PostgreSQL. ``requests.post`` answers the token endpoint and ``requests.get`` answers
userinfo; nothing here reaches the network.
"""
import base64
import email
import logging
import re
from email import policy
from datetime import datetime, timedelta, timezone

import pytest
import requests
import sqlalchemy as sa
from cryptography.fernet import Fernet
from flask_migrate import upgrade
from google_helpers import GOOD_SCOPE
from oauth_helpers import ACCESS, ADDRESS, GOOD, PASSWORD, REFRESH, FakeResponse, add_project, page_after, signed_in

from app.extensions import db
from app.gmail import KIND_DESCRIPTIONS, SEND_ENDPOINT
from app.google_config import google_status
from app.models import EmailSender
from app.projects import MSG_NO_SENDER, MSG_TEST_CHANGED
from app.sender_check import MSG_NO_ADDRESS, MSG_NO_SEND_PERMISSION, MSG_OK, MSG_TEST_SENT, MSG_UNEXPECTED, MSG_UNREADABLE, MSG_WRONG_ACCOUNT

SECRET = GOOD["GOOGLE_CLIENT_SECRET"]
TOKEN_OK = {"access_token": ACCESS, "expires_in": 3599, "token_type": "Bearer", "scope": GOOD_SCOPE}
PROFILE_OK = {"sub": "110169484474386276334", "email": ADDRESS, "email_verified": True}
NETWORK = requests.exceptions.ConnectionError(f"dns failure while sending {REFRESH} {ACCESS} {SECRET}")


class Google:
    """Mocks ``requests.post`` (token endpoint) and ``requests.get`` (userinfo)."""

    def __init__(self):
        self.token = FakeResponse(200, TOKEN_OK)
        self.profile = FakeResponse(200, PROFILE_OK)
        self.send = FakeResponse(200, {"id": "18c3f0a1b2"})
        self.posts, self.gets = [], []
        self.hook = None  # runs inside every Google call (to simulate things happening meanwhile)

    def _answer(self, result):
        if self.hook:
            self.hook()
        if isinstance(result, Exception):
            raise result
        return result

    def post(self, url, **kwargs):
        self.posts.append((url, kwargs))
        return self._answer(self.send if url == SEND_ENDPOINT else self.token)

    def get(self, url, **kwargs):
        self.gets.append((url, kwargs))
        return self._answer(self.profile)

    @property
    def calls(self):
        return len(self.posts) + len(self.gets)


@pytest.fixture(autouse=True)
def google(monkeypatch):
    mock = Google()
    monkeypatch.setattr(requests, "post", mock.post)
    monkeypatch.setattr(requests, "get", mock.get)
    return mock


@pytest.fixture
def app(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, **GOOD)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def add_sender(app, pid, slot="primary", *, address=ADDRESS, token=REFRESH, status="connected", last_error=None):
    with app.app_context():
        sender = EmailSender(project_id=pid, slot=slot, gmail_address=address, status=status, last_error=last_error)
        sender.set_refresh_token(token)
        db.session.add(sender)
        db.session.commit()
        return sender.id


def row(app, sid):
    with app.app_context():
        return db.session.execute(sa.text(
            "SELECT status, last_error, last_tested_at, updated_at, encrypted_refresh_token "
            "FROM email_senders WHERE id = :i"), {"i": sid}).one()


def database_text(app):
    with app.app_context():
        names = sa.inspect(db.engine).get_table_names()
        return " ".join(str(r) for n in names for r in db.session.execute(sa.text(f'SELECT * FROM "{n}"')).all())


def endpoint(pid, slot="primary"):
    return f"/projects/{pid}/senders/{slot}/test"


def run(client, pid, slot="primary", **kwargs):
    resp = client.post(endpoint(pid, slot), **kwargs)
    return resp, page_after(client, resp) if resp.status_code == 302 else None


def tab_path(pid):
    return f"/projects/{pid}?tab=senders"


# ---- Success --------------------------------------------------------------------------------


@pytest.mark.parametrize("slot", ["primary", "backup"])
def test_a_working_sender_passes_and_is_marked_tested(app, google, slot):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid, slot)
    resp, page = run(client, pid, slot)
    assert resp.status_code == 302 and resp.headers["Location"].endswith(tab_path(pid))
    assert MSG_OK in page and 'class="flash success"' in page
    status, last_error, tested, _, _ = row(app, sid)
    assert status == "connected" and last_error is None
    assert datetime.now(timezone.utc) - tested < timedelta(minutes=1)
    assert "Never" not in page.split(f'id="sender-{slot}"')[1].split("</div>")[0]
    (token_url, token_call), = google.posts
    assert token_call["data"]["refresh_token"] == REFRESH and token_call["data"]["grant_type"] == "refresh_token"
    (_, profile_call), = google.gets
    assert profile_call["headers"]["Authorization"] == f"Bearer {ACCESS}"


def test_the_stored_token_is_not_changed_by_a_test(app):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    before = row(app, sid).encrypted_refresh_token
    run(client, pid)
    assert row(app, sid).encrypted_refresh_token == before


def test_success_after_a_failure_clears_the_error_and_reconnects_the_status(app):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid, status="error", last_error="Google refused the request.")
    run(client, pid)
    status, last_error, _, _, _ = row(app, sid)
    assert status == "connected" and last_error is None


def test_only_the_tested_slot_changes(app):
    client, pid = signed_in(app), add_project(app)
    primary, backup = add_sender(app, pid, "primary"), add_sender(app, pid, "backup", status="error", last_error="x")
    other_pid = add_project(app, name="Other")
    other = add_sender(app, other_pid, "primary")
    run(client, pid, "primary")
    assert row(app, primary).last_tested_at is not None
    assert row(app, backup).last_tested_at is None and row(app, backup).status == "error"
    assert row(app, other).last_tested_at is None


# ---- Failures -------------------------------------------------------------------------------

FAILURES = [
    # (token reply, userinfo reply, status afterwards, last_error)
    (FakeResponse(400, {"error": "invalid_grant"}), None, "needs_reconnect", KIND_DESCRIPTIONS["revoked"]),
    (FakeResponse(401, {"error": "invalid_client"}), None, "error", KIND_DESCRIPTIONS["permanent"]),
    (FakeResponse(429, {}), None, "connected", KIND_DESCRIPTIONS["quota"]),
    (FakeResponse(503, {}), None, "connected", KIND_DESCRIPTIONS["temporary"]),
    (NETWORK, None, "connected", KIND_DESCRIPTIONS["temporary"]),
    (FakeResponse(200, {**TOKEN_OK, "scope": "openid email"}), None, "needs_reconnect", MSG_NO_SEND_PERMISSION),
    (None, FakeResponse(401, {"error": "invalid_token"}), "needs_reconnect", KIND_DESCRIPTIONS["revoked"]),
    (None, FakeResponse(403, {}), "error", KIND_DESCRIPTIONS["permanent"]),
    (None, FakeResponse(500, {}), "connected", KIND_DESCRIPTIONS["temporary"]),
    (None, NETWORK, "connected", KIND_DESCRIPTIONS["temporary"]),
    (None, FakeResponse(200, {"sub": "1"}), "needs_reconnect", MSG_NO_ADDRESS),
    (None, FakeResponse(200, {**PROFILE_OK, "email_verified": False}), "needs_reconnect", MSG_NO_ADDRESS),
    (None, FakeResponse(200, {**PROFILE_OK, "email": "other@gmail.com"}), "needs_reconnect", MSG_WRONG_ACCOUNT),
]


@pytest.mark.parametrize("token, profile, status, text", FAILURES)
def test_each_failure_sets_the_documented_status_and_a_fixed_error(app, google, caplog, token, profile, status, text):
    caplog.set_level(logging.DEBUG)
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    google.token, google.profile = token or google.token, profile or google.profile
    resp, page = run(client, pid)
    assert resp.status_code == 302
    new_status, last_error, tested, _, _ = row(app, sid)
    assert (new_status, last_error) == (status, text)
    assert tested is not None  # the attempt is recorded even when it failed
    assert text in page and 'class="flash error"' in page
    assert text in page.split(f'id="sender-primary"')[1]  # shown as "Last error" on the card
    assert not any(s in page + caplog.text + database_text(app).replace(row(app, sid).encrypted_refresh_token, "")
                   for s in (REFRESH, ACCESS, SECRET))


@pytest.mark.parametrize("token", [FakeResponse(503, {}), FakeResponse(429, {}), NETWORK])
def test_a_temporary_failure_does_not_change_a_sender_that_needs_reconnecting(app, google, token):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid, status="needs_reconnect", last_error="old reason")
    google.token = token
    run(client, pid)
    status, last_error, tested, _, _ = row(app, sid)
    assert status == "needs_reconnect" and last_error in (KIND_DESCRIPTIONS["temporary"], KIND_DESCRIPTIONS["quota"])
    assert tested is not None


def test_a_token_that_cannot_be_decrypted_needs_reconnecting_and_asks_google_nothing(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    with app.app_context():
        db.session.execute(sa.text("UPDATE email_senders SET encrypted_refresh_token = :c"),
                           {"c": Fernet(Fernet.generate_key()).encrypt(b"1//other").decode()})
        db.session.commit()
    resp, page = run(client, pid)
    status, last_error, tested, _, _ = row(app, sid)
    assert (status, last_error) == ("needs_reconnect", MSG_UNREADABLE) and tested is not None
    assert MSG_UNREADABLE in page and google.calls == 0


def test_an_unexpected_exception_gives_a_safe_message_and_changes_nothing(app, google, caplog):
    caplog.set_level(logging.DEBUG)
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    google.token = RuntimeError(f"bug while using {REFRESH} and {ACCESS} and {SECRET}")
    resp, page = run(client, pid)
    assert resp.status_code == 302 and MSG_UNEXPECTED in page
    status, last_error, tested, _, _ = row(app, sid)
    assert (status, last_error, tested) == ("connected", None, None)
    assert "RuntimeError" in caplog.text
    assert not any(s in page + caplog.text for s in (REFRESH, ACCESS, SECRET, ADDRESS))
    assert "Traceback" not in caplog.text


# ---- Concurrency ----------------------------------------------------------------------------


def test_no_database_transaction_is_open_while_google_is_called(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid)
    seen = []
    google.hook = lambda: seen.append(db.session.in_transaction())
    run(client, pid)
    assert seen == [False, False]  # token endpoint and userinfo


def test_a_reconnect_made_during_the_test_is_not_overwritten_by_the_old_result(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    new_value = Fernet(app.config["TOKEN_ENCRYPTION_KEY"].encode()).encrypt(b"1//new-refresh").decode()

    def reconnect_meanwhile():
        with app.app_context():
            db.session.execute(sa.text("UPDATE email_senders SET encrypted_refresh_token = :c, status = 'connected'"),
                               {"c": new_value})
            db.session.commit()

    google.token = FakeResponse(400, {"error": "invalid_grant"})  # would mark needs_reconnect if applied
    google.hook = reconnect_meanwhile
    resp, page = run(client, pid)
    assert MSG_TEST_CHANGED in page
    status, last_error, tested, _, stored = row(app, sid)
    assert (status, last_error, tested, stored) == ("connected", None, None, new_value)


# ---- Access control and request handling ----------------------------------------------------


def test_another_users_project_gets_the_same_404_as_a_missing_one_and_nothing_happens(app, google):
    signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid = add_project(app, "alice@example.com", "Alice project")
    sid = add_sender(app, pid)
    before = row(app, sid)
    theirs, missing = bob.post(endpoint(pid)), bob.post(endpoint(999999))
    assert theirs.status_code == missing.status_code == 404
    assert theirs.get_data() == missing.get_data() and b"Alice" not in theirs.get_data()
    assert google.calls == 0 and row(app, sid) == before


@pytest.mark.parametrize("slot", ["tertiary", "PRIMARY", "primary%20", "1", "system"])
def test_an_unknown_slot_is_a_404_and_asks_google_nothing(app, google, slot):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    before = row(app, sid)
    assert client.post(endpoint(pid, slot)).status_code == 404
    assert google.calls == 0 and row(app, sid) == before


def test_huge_and_zero_ids_are_404s(app, google):
    client = signed_in(app)
    assert client.post(endpoint(99999999999999)).status_code == 404
    assert client.post(endpoint(0)).status_code == 404
    assert google.calls == 0


def test_a_slot_with_no_sender_says_so_and_asks_google_nothing(app, google):
    client, pid = signed_in(app), add_project(app)
    resp, page = run(client, pid, "backup")
    assert MSG_NO_SENDER in page and google.calls == 0


def test_when_google_is_not_configured_nothing_is_called_and_the_sender_is_unchanged(make_app, clean_db_url, google):
    app = make_app(DATABASE_URL=clean_db_url, TOKEN_ENCRYPTION_KEY=GOOD["TOKEN_ENCRYPTION_KEY"])
    with app.app_context():
        upgrade()
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    before = row(app, sid)
    resp, page = run(client, pid)
    with app.app_context():
        message = google_status().user_message
    assert message in page and google.calls == 0 and row(app, sid) == before
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_get_is_not_allowed_and_signed_out_users_go_to_login(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    assert client.get(endpoint(pid)).status_code == 405
    out = app.test_client().post(endpoint(pid))
    assert out.status_code == 302 and out.headers["Location"].startswith("/login")
    assert google.calls == 0 and row(app, sid).last_tested_at is None


def test_nothing_in_the_form_changes_what_is_tested(app, google):
    client, pid = signed_in(app), add_project(app)
    other_pid = add_project(app, name="Other")
    sid, other = add_sender(app, pid), add_sender(app, other_pid)
    run(client, pid, data={"project_id": str(other_pid), "slot": "backup", "gmail_address": "evil@gmail.com",
                           "status": "error", "refresh_token": "1//evil"})
    assert row(app, sid).last_tested_at is not None and row(app, other).last_tested_at is None
    assert google.posts[0][1]["data"]["refresh_token"] == REFRESH


def test_csrf_is_enforced_and_the_tab_form_carries_the_token(make_app, clean_db_url, google):
    app = make_app(DATABASE_URL=clean_db_url, WTF_CSRF_ENABLED=True, **GOOD)
    with app.app_context():
        upgrade()
    client = app.test_client()
    page = client.get("/register").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    client.post("/register", data={"email": "alice@example.com", "password": PASSWORD,
                                   "confirm_password": PASSWORD, "csrf_token": token})
    pid = add_project(app)
    sid = add_sender(app, pid)
    assert client.post(endpoint(pid)).status_code == 400
    assert client.post(endpoint(pid), data={"csrf_token": "forged"}).status_code == 400
    assert google.calls == 0 and row(app, sid).last_tested_at is None
    html = client.get(tab_path(pid)).get_data(as_text=True)
    form = re.search(rf'action="{re.escape(endpoint(pid))}">\s*<input type="hidden" name="csrf_token" value="([^"]+)"', html)
    assert form, "the Test connection form must carry a CSRF token"
    assert client.post(endpoint(pid), data={"csrf_token": form.group(1)}).status_code == 302
    assert row(app, sid).last_tested_at is not None
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


# ---- The page -------------------------------------------------------------------------------


def test_the_tab_offers_the_test_button_only_for_connected_slots(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    html = client.get(tab_path(pid)).get_data(as_text=True)
    assert html.count("Test connection</button>") == 1
    assert f'action="{endpoint(pid, "primary")}"' in html and f'action="{endpoint(pid, "backup")}"' not in html


def test_without_google_settings_the_test_button_is_disabled_and_has_no_form(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, TOKEN_ENCRYPTION_KEY=GOOD["TOKEN_ENCRYPTION_KEY"])
    with app.app_context():
        upgrade()
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid)
    html = client.get(tab_path(pid)).get_data(as_text=True)
    assert re.search(r"<button[^>]*disabled[^>]*>Test connection</button>", html) and "/test" not in html
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_the_senders_page_has_no_test_button(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid)
    html = client.get("/senders").get_data(as_text=True)
    assert "Test connection" not in html and "/test" not in html


def test_the_dashboard_and_lists_never_show_test_secrets_after_runs(app, google, caplog):
    caplog.set_level(logging.DEBUG)
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    pages = [run(client, pid)[1]]
    google.token = FakeResponse(400, {"error": "invalid_grant"})
    pages.append(run(client, pid)[1])
    pages += [client.get(p).get_data(as_text=True) for p in ("/dashboard", "/projects", "/senders", tab_path(pid))]
    stored = row(app, sid).encrypted_refresh_token
    everything = " ".join(pages) + caplog.text + database_text(app).replace(stored, "")
    assert not any(s in everything for s in (REFRESH, ACCESS, SECRET))
    assert ADDRESS not in caplog.text


# ---- Send test email (Task 3.3.5) -----------------------------------------------------------


def send_url(pid, slot="primary"):
    return f"/projects/{pid}/senders/{slot}/send-test"


def sent_messages(google):
    out = []
    for url, kwargs in google.posts:
        if url == SEND_ENDPOINT:
            out.append(email.message_from_bytes(base64.urlsafe_b64decode(kwargs["json"]["raw"]), policy=policy.default))
    return out


def run_send(client, pid, slot="primary", **kwargs):
    resp = client.post(send_url(pid, slot), **kwargs)
    return resp, page_after(client, resp) if resp.status_code == 302 else None


def test_the_test_email_goes_from_the_sender_to_the_signed_in_owner(app, google):
    client, pid = signed_in(app, "alice@example.com"), add_project(app)
    sid = add_sender(app, pid)
    resp, page = run_send(client, pid)
    assert resp.status_code == 302 and resp.headers["Location"].endswith(tab_path(pid))
    assert MSG_TEST_SENT in page and 'class="flash success"' in page
    (msg,) = sent_messages(google)
    assert msg["From"].addresses[0].addr_spec == ADDRESS and msg["To"].addresses[0].addr_spec == "alice@example.com"
    assert msg["Cc"] is None and msg["Bcc"] is None
    status, last_error, tested, _, _ = row(app, sid)
    assert status == "connected" and last_error is None and tested is not None


def test_the_recipient_cannot_be_chosen_in_the_request(app, google):
    client, pid = signed_in(app, "alice@example.com"), add_project(app)
    add_sender(app, pid)
    run_send(client, pid, data={"to": "victim@example.com", "email": "victim@example.com", "recipient": "v@x.com"})
    (msg,) = sent_messages(google)
    assert [a.addr_spec for a in msg["To"].addresses] == ["alice@example.com"]


@pytest.mark.parametrize("send, status, text", [
    (FakeResponse(401, {"error": {"errors": [{"reason": "authError"}]}}), "needs_reconnect", KIND_DESCRIPTIONS["revoked"]),
    (FakeResponse(429, {}), "connected", KIND_DESCRIPTIONS["quota"]),
    (FakeResponse(503, {}), "connected", KIND_DESCRIPTIONS["temporary"]),
    (FakeResponse(400, {"error": {"errors": [{"reason": "badRequest"}]}}), "error", KIND_DESCRIPTIONS["permanent"]),
])
def test_a_failed_send_is_recorded_like_a_failed_test(app, google, caplog, send, status, text):
    caplog.set_level(logging.DEBUG)
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    google.send = send
    resp, page = run_send(client, pid)
    new_status, last_error, tested, _, stored = row(app, sid)
    assert (new_status, last_error) == (status, text) and tested is not None
    assert text in page and 'class="flash error"' in page
    assert not any(x in page + caplog.text for x in (REFRESH, ACCESS, SECRET))


def test_other_users_missing_senders_bad_slots_and_signed_out_send_nothing(app, google):
    alice = signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid = add_project(app, "alice@example.com", "Alice project")
    sid = add_sender(app, pid)
    before = row(app, sid)
    assert bob.post(send_url(pid)).status_code == bob.post(send_url(999999)).status_code == 404
    assert bob.post(send_url(pid)).get_data() == bob.post(send_url(999999)).get_data()
    assert alice.post(send_url(pid, "tertiary")).status_code == 404
    out = app.test_client().post(send_url(pid))
    assert out.status_code == 302 and out.headers["Location"].startswith("/login")
    assert app.test_client().get(send_url(pid)).status_code in (302, 405)
    assert google.calls == 0 and row(app, sid) == before


def test_an_empty_slot_says_so_and_sends_nothing(app, google):
    client, pid = signed_in(app), add_project(app)
    resp, page = run_send(client, pid, "backup")
    assert MSG_NO_SENDER in page and google.calls == 0


def test_the_tab_shows_the_send_button_only_for_connected_slots(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    html = client.get(tab_path(pid)).get_data(as_text=True)
    assert html.count("Send test email</button>") == 1
    assert f'action="{send_url(pid, "primary")}"' in html and f'action="{send_url(pid, "backup")}"' not in html
    assert "Send test email" not in client.get("/senders").get_data(as_text=True)
