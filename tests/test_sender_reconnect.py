"""Reconnect flow for senders that need it (Task 3.3.7). Google is mocked; real PostgreSQL.

Reconnecting is the ordinary Connect flow (3.1) run again for the same slot: the state is
bound to the user, project and slot, and the callback's save step updates the existing row
(3.2.5). This file proves the pieces 3.3.7 adds and relies on:

* a ``needs_reconnect`` sender gets a warning and a primary "Reconnect Gmail" button on the
  project's Senders tab, and a Reconnect form on the Email Senders page; no other status or
  empty slot does;
* running the flow restores the same row: connected, new encrypted token, no old error, no
  stale test time, the other slot and other projects untouched;
* a refused, cancelled or failed reconnect leaves the sender exactly as it was;
* ownership and the missing-Google-setup case behave like the first connection.
"""
import re
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
import sqlalchemy as sa
from flask_migrate import upgrade
from google_helpers import make_id_token
from oauth_helpers import (
    ACCESS, ADDRESS, CODE, GOOD, ID_TOKEN, REFRESH, TOKEN_BODY, FakeResponse, add_project, callback, connect,
    page_after, signed_in, start,
)

from app.extensions import db
from app.google_config import SETTING_NAMES
from app.models import EmailSender, OAuthState
from app.oauth_google import MSG_CONNECTED

NEW_REFRESH = "1//0g-reconnect-refresh-token"
OTHER_ADDRESS = "someone-else@gmail.com"
CIPHERTEXT = "gAAAAAB-secret-ciphertext"
WARNING = "EVaaS can no longer send email from this Gmail account."
REVOKED = FakeResponse(400, {"error": "invalid_grant", "error_description": "Token has been expired or revoked."})


class Google:
    """``requests.post`` for the token endpoint: one answer for the code exchange, one for refreshes."""

    def __init__(self):
        self.exchange = FakeResponse(200, TOKEN_BODY)
        self.refresh = REVOKED
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        grant = (kwargs.get("data") or {}).get("grant_type")
        result = self.refresh if grant == "refresh_token" else self.exchange
        if isinstance(result, Exception):
            raise result
        return result


@pytest.fixture(autouse=True)
def google(monkeypatch):
    mock = Google()
    monkeypatch.setattr(requests, "post", mock.post)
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


def add_sender(app, pid, slot="primary", *, address=ADDRESS, token=REFRESH, status="needs_reconnect",
               last_error="Google access was removed or expired. Reconnect this sender."):
    with app.app_context():
        sender = EmailSender(project_id=pid, slot=slot, gmail_address=address, status=status,
                             last_error=last_error, last_tested_at=sa.func.now())
        sender.set_refresh_token(token)
        db.session.add(sender)
        db.session.commit()
        return sender.id


def row(app, slot="primary", pid=None):
    with app.app_context():
        q = db.select(EmailSender).filter_by(slot=slot)
        if pid is not None:
            q = q.filter_by(project_id=pid)
        sender = db.session.execute(q).scalar_one()
        return {
            "id": sender.id, "address": sender.gmail_address, "status": sender.status,
            "error": sender.last_error, "tested": sender.last_tested_at,
            "ciphertext": sender.encrypted_refresh_token, "token": sender.get_refresh_token(),
        }


def tab(client, pid):
    resp = client.get(f"/projects/{pid}?tab=senders")
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def card(html, slot):
    """The HTML of one slot's card on the project tab."""
    start_at = html.index(f'id="sender-{slot}"')
    end_at = html.find('<div class="sender-slot"', start_at)
    return html[start_at:] if end_at == -1 else html[start_at:end_at]


def reconnect(app, client, pid, slot="primary", *, refresh=NEW_REFRESH, google=None, **token_changes):
    """Click Connect (the real route), then answer the callback as Google would."""
    if google is not None:
        google.exchange = FakeResponse(200, {**TOKEN_BODY, "refresh_token": refresh, **token_changes})
    return callback(client, state=start(client, pid, slot), code=CODE)


# ---- What the pages show ---------------------------------------------------------------------------------


def test_a_needs_reconnect_card_gets_a_warning_and_a_primary_button(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    html = card(tab(client, pid), "primary")
    assert WARNING in html and 'class="sender-warning"' in html
    assert 'class="btn btn-primary">Reconnect Gmail<' in html
    assert "Needs reconnect" in html and ADDRESS in html
    # the way back is the ordinary Connect route for the same slot, as a CSRF-protected POST
    assert re.search(rf'<form method="post" action="/projects/{pid}/senders/primary/connect">\s*'
                     r'<input type="hidden" name="csrf_token"', html)


@pytest.mark.parametrize("status", ["connected", "error"])
def test_other_statuses_get_no_warning_and_a_plain_button(app, status):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary", status=status, last_error=None)
    html = card(tab(client, pid), "primary")
    assert WARNING not in html and "sender-warning" not in html
    assert 'class="btn">Reconnect Gmail<' in html and "btn-primary" not in html


def test_an_empty_slot_gets_no_warning(app):
    client, pid = signed_in(app), add_project(app)
    html = card(tab(client, pid), "primary")
    assert "Not connected" in html and "sender-warning" not in html
    assert 'class="btn">Connect Gmail<' in html and "btn-primary" not in html


def test_only_the_slot_that_needs_it_is_flagged(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary", status="connected", last_error=None)
    add_sender(app, pid, "backup", address="backup@gmail.com")
    html = tab(client, pid)
    assert "sender-warning" not in card(html, "primary")
    assert "sender-warning" in card(html, "backup") and html.count(WARNING) == 1


def test_the_stored_error_is_shown_escaped_and_no_secret_reaches_the_page(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary", last_error="<b>revoked</b>")
    html = tab(client, pid)
    assert "&lt;b&gt;revoked&lt;/b&gt;" in html and "<b>revoked</b>" not in html
    assert row(app)["ciphertext"] not in html and REFRESH not in html


def test_the_email_senders_page_offers_a_reconnect_form_only_for_senders_that_need_it(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary", status="connected", last_error=None)
    add_sender(app, pid, "backup", address="backup@gmail.com")
    html = client.get("/senders").get_data(as_text=True)
    forms = re.findall(r'<form method="post" action="(/projects/\d+/senders/\w+/connect)">', html)
    assert forms == [f"/projects/{pid}/senders/backup/connect"]
    assert html.count(WARNING) == 1 and html.count('class="btn btn-primary">Reconnect Gmail<') == 1
    assert 'name="csrf_token"' in html


def test_the_email_senders_page_has_no_form_when_nothing_needs_reconnecting(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary", status="connected", last_error=None)
    html = client.get("/senders").get_data(as_text=True)
    assert "/connect" not in html and WARNING not in html


def test_without_google_setup_the_warning_stays_but_nothing_can_start_the_flow(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, **{**GOOD, **{name: None for name in SETTING_NAMES}})
    with app.app_context():
        upgrade()
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    html = tab(client, pid)
    assert WARNING in card(html, "primary")
    assert "/connect" not in html and "<form" not in html.split("sender-slots")[1].split("sender-help")[0]
    assert re.search(r'<button[^>]*disabled[^>]*>\s*Reconnect Gmail\s*</button>', card(html, "primary"))
    assert "/connect" not in client.get("/senders").get_data(as_text=True)


# ---- The flow itself -------------------------------------------------------------------------------------


def test_reconnecting_restores_the_same_row(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid, "primary")
    before = row(app)
    assert before["status"] == "needs_reconnect" and before["error"] and before["tested"] is not None

    resp = reconnect(app, client, pid, google=google)
    assert resp.status_code == 302 and resp.headers["Location"] == f"/projects/{pid}?tab=senders"
    assert MSG_CONNECTED in page_after(client, resp)

    after = row(app)
    assert after["id"] == sid  # the same row, not a second one
    assert after["status"] == "connected" and after["error"] is None and after["tested"] is None
    assert after["address"] == ADDRESS and after["token"] == NEW_REFRESH
    assert after["ciphertext"] != before["ciphertext"] and after["token"] != before["token"]
    with app.app_context():
        assert db.session.scalar(sa.select(sa.func.count()).select_from(EmailSender)) == 1


def test_after_reconnecting_the_warning_is_gone_and_the_button_is_plain(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    assert WARNING in tab(client, pid)
    reconnect(app, client, pid, google=google)
    html = tab(client, pid)
    assert WARNING not in html and "sender-warning" not in html
    assert "Needs reconnect" not in html and "Connected" in card(html, "primary")
    assert 'class="btn">Reconnect Gmail<' in card(html, "primary")
    assert WARNING not in client.get("/senders").get_data(as_text=True)


def test_reconnecting_one_slot_leaves_the_other_slot_and_other_projects_alone(app, google):
    client = signed_in(app)
    p1, p2 = add_project(app, name="One"), add_project(app, name="Two")
    add_sender(app, p1, "primary", token="r-one-primary")
    add_sender(app, p1, "backup", address="backup@gmail.com", token="r-one-backup")
    add_sender(app, p2, "primary", address="two@gmail.com", token="r-two")
    others = [row(app, "backup", p1), row(app, "primary", p2)]
    reconnect(app, client, p1, "primary", google=google)
    assert [row(app, "backup", p1), row(app, "primary", p2)] == others
    assert row(app, "primary", p1)["token"] == NEW_REFRESH


def test_the_other_slot_can_be_reconnected_without_touching_the_first(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary", token="r-primary")
    add_sender(app, pid, "backup", address="backup@gmail.com", token="r-backup")
    first = row(app, "primary")
    reconnect(app, client, pid, "backup", google=google)
    assert row(app, "primary") == first
    assert row(app, "backup")["status"] == "connected" and row(app, "backup")["token"] == NEW_REFRESH


def test_the_state_binds_the_reconnect_to_the_slot_that_was_clicked(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    query, _ = connect(client, pid, "primary")
    with app.app_context():
        state_row = db.session.query(OAuthState).one()
        assert (state_row.project_id, state_row.slot) == (pid, "primary")
    assert query["state"]  # the callback reads project and slot from the state, nothing else


def test_reconnecting_with_another_gmail_account_replaces_the_account_in_that_slot(app, google):
    """Google lets the person pick any account; the slot then belongs to the account they picked."""
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid, "primary")
    google.exchange = FakeResponse(200, {**TOKEN_BODY, "refresh_token": NEW_REFRESH,
                                        "id_token": make_id_token(email=OTHER_ADDRESS)})
    callback(client, state=start(client, pid), code=CODE)
    after = row(app)
    assert after["id"] == sid and after["address"] == OTHER_ADDRESS and after["token"] == NEW_REFRESH
    assert after["status"] == "connected" and after["error"] is None


def test_a_reconnect_that_google_refuses_leaves_the_sender_as_it_was(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    before = row(app)
    # the person unticked the send permission on Google's screen
    google.exchange = FakeResponse(200, {**TOKEN_BODY, "scope": "openid https://www.googleapis.com/auth/userinfo.email"})
    resp = callback(client, state=start(client, pid), code=CODE)
    page = page_after(client, resp)
    assert MSG_CONNECTED not in page and WARNING in page  # still flagged, still offering the way back
    assert row(app) == before


def test_a_reconnect_without_a_refresh_token_leaves_the_sender_as_it_was(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    before = row(app)
    google.exchange = FakeResponse(200, {k: v for k, v in TOKEN_BODY.items() if k != "refresh_token"})
    resp = callback(client, state=start(client, pid), code=CODE)
    assert MSG_CONNECTED not in page_after(client, resp)
    assert row(app) == before


def test_a_cancelled_reconnect_changes_nothing_and_can_be_retried(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    before = row(app)
    resp = callback(client, state=start(client, pid), error="access_denied")
    assert resp.status_code == 302 and row(app) == before
    resp = reconnect(app, client, pid, google=google)
    assert MSG_CONNECTED in page_after(client, resp) and row(app)["status"] == "connected"


def test_a_reconnect_can_be_completed_only_once_per_click(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    state = start(client, pid)
    google.exchange = FakeResponse(200, {**TOKEN_BODY, "refresh_token": NEW_REFRESH})
    callback(client, state=state, code=CODE)
    google.exchange = FakeResponse(200, {**TOKEN_BODY, "refresh_token": "replayed-token"})
    callback(client, state=state, code=CODE)  # the same callback URL used again
    assert row(app)["token"] == NEW_REFRESH  # the replay did not replace the token again


def test_a_save_failure_during_reconnect_keeps_the_old_sender(app, google, monkeypatch):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    before = row(app)

    def boom(self, token):
        raise RuntimeError(f"cannot encrypt {token}")

    google.exchange = FakeResponse(200, {**TOKEN_BODY, "refresh_token": NEW_REFRESH})
    with monkeypatch.context() as patch:
        patch.setattr(EmailSender, "set_refresh_token", boom)
        resp = callback(client, state=start(client, pid), code=CODE)
        page = page_after(client, resp)
    assert MSG_CONNECTED not in page and NEW_REFRESH not in page
    assert row(app) == before


def test_the_real_failure_to_reconnect_path_end_to_end(app, google):
    """Connected sender -> Google revokes access -> Test connection flags it -> Reconnect fixes it."""
    client, pid = signed_in(app), add_project(app)
    reconnect(app, client, pid, google=google, refresh=REFRESH)
    assert row(app)["status"] == "connected" and WARNING not in tab(client, pid)

    google.refresh = REVOKED  # the person removed EVaaS in their Google account settings
    resp = client.post(f"/projects/{pid}/senders/primary/test")
    assert resp.status_code == 302
    flagged = row(app)
    assert flagged["status"] == "needs_reconnect" and flagged["error"]
    assert WARNING in tab(client, pid)

    resp = reconnect(app, client, pid, google=google)
    assert MSG_CONNECTED in page_after(client, resp)
    fixed = row(app)
    assert fixed["status"] == "connected" and fixed["error"] is None and fixed["token"] == NEW_REFRESH
    assert WARNING not in tab(client, pid)


# ---- Who may reconnect, and what must never show ---------------------------------------------------------


def test_another_users_sender_cannot_be_reconnected_and_looks_like_a_missing_project(app):
    alice, bob = signed_in(app, "alice@example.com"), signed_in(app, "bob@example.com")
    pid = add_project(app, "alice@example.com")
    add_sender(app, pid, "primary")
    before = row(app)
    theirs = bob.post(f"/projects/{pid}/senders/primary/connect")
    missing = bob.post("/projects/999999/senders/primary/connect")
    assert theirs.status_code == missing.status_code == 404
    assert theirs.get_data() == missing.get_data()
    assert row(app) == before
    with app.app_context():
        assert db.session.query(OAuthState).count() == 0  # no state was created for Bob
    assert alice.get(f"/projects/{pid}?tab=senders").status_code == 200


def test_signed_out_cannot_start_a_reconnect(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    anonymous = app.test_client()
    resp = anonymous.post(f"/projects/{pid}/senders/primary/connect")
    assert resp.status_code == 302 and "accounts.google.com" not in resp.headers["Location"]
    with app.app_context():
        assert db.session.query(OAuthState).count() == 0


def test_the_connect_redirect_for_a_reconnect_goes_to_google_with_a_private_response(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    resp = client.post(f"/projects/{pid}/senders/primary/connect")
    assert resp.status_code == 302
    url = urlsplit(resp.headers["Location"])
    assert url.netloc == "accounts.google.com"
    assert resp.headers["Cache-Control"] == "no-store" and resp.headers["Referrer-Policy"] == "no-referrer"
    assert parse_qs(url.query)["access_type"] == ["offline"] and parse_qs(url.query)["prompt"] == ["consent"]


def test_no_secret_appears_on_any_page_or_in_the_database_in_clear_during_a_reconnect(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    resp = reconnect(app, client, pid, google=google)
    pages = [page_after(client, resp), tab(client, pid), client.get("/senders").get_data(as_text=True)]
    with app.app_context():
        dump = " ".join(str(r) for r in db.session.execute(sa.text("SELECT * FROM email_senders")).all())
        dump += " ".join(str(r) for r in db.session.execute(sa.text("SELECT * FROM oauth_states")).all())
    # the Gmail address is meant to be shown; tokens, the code and the client secret never are
    for secret in (CODE, REFRESH, NEW_REFRESH, ACCESS, ID_TOKEN, GOOD["GOOGLE_CLIENT_SECRET"], CIPHERTEXT):
        assert not any(secret in text for text in pages), secret
        assert secret not in dump, secret
