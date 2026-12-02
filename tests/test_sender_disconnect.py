"""Disconnect a sender (Task 3.3.6): ``GET|POST /projects/<id>/senders/<slot>/disconnect``.

Real PostgreSQL. ``requests.post`` answers Google's revoke endpoint; ``requests.get`` must never
be called. Nothing here reaches the network.
"""
import logging
import re

import pytest
import requests
import sqlalchemy as sa
from cryptography.fernet import Fernet
from flask_migrate import upgrade
from oauth_helpers import (
    ACCESS, ADDRESS, CODE, GOOD, PASSWORD, REFRESH, TOKEN_BODY, FakeResponse, add_project, callback, page_after,
    signed_in, start,
)

from app.extensions import db
from app.gmail import REVOKE_ENDPOINT
from app.models import EmailSender
from app.projects import (
    MSG_DISCONNECT_CHANGED, MSG_DISCONNECT_FAILED, MSG_DISCONNECTED, MSG_DISCONNECTED_KEPT, MSG_NO_SENDER,
)

SECRET = GOOD["GOOGLE_CLIENT_SECRET"]
NETWORK = requests.exceptions.ConnectionError(f"dns failure while sending {REFRESH} {ACCESS} {SECRET}")


class Google:
    """Mocks ``requests.post`` (the revoke endpoint); ``requests.get`` is forbidden."""

    def __init__(self):
        self.reply = FakeResponse(200, {})
        self.posts = []
        self.hook = None  # runs inside the Google call (to look at the world while Google is called)

    def post(self, url, **kwargs):
        self.posts.append((url, kwargs))
        if self.hook:
            self.hook()
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply

    def get(self, url, **kwargs):
        raise AssertionError("disconnect must not GET anything")

    @property
    def calls(self):
        return len(self.posts)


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


def add_sender(app, pid, slot="primary", *, address=ADDRESS, token=REFRESH, status="connected"):
    with app.app_context():
        sender = EmailSender(project_id=pid, slot=slot, gmail_address=address, status=status)
        sender.set_refresh_token(token)
        db.session.add(sender)
        db.session.commit()
        return sender.id


def add_raw_sender(app, pid, slot, ciphertext, address=ADDRESS):
    with app.app_context():
        db.session.execute(sa.text(
            "INSERT INTO email_senders (project_id, slot, gmail_address, encrypted_refresh_token) "
            "VALUES (:p, :s, :a, :c)"), {"p": pid, "s": slot, "a": address, "c": ciphertext})
        db.session.commit()


def sender_rows(app):
    with app.app_context():
        return db.session.execute(sa.text(
            "SELECT id, project_id, slot, gmail_address, status, encrypted_refresh_token "
            "FROM email_senders ORDER BY id")).all()


def count(app, sid=None):
    with app.app_context():
        sql = "SELECT count(*) FROM email_senders" + (" WHERE id = :i" if sid else "")
        return db.session.scalar(sa.text(sql), {"i": sid} if sid else {})


def database_text(app):
    with app.app_context():
        names = sa.inspect(db.engine).get_table_names()
        return " ".join(str(r) for n in names for r in db.session.execute(sa.text(f'SELECT * FROM "{n}"')).all())


def url(pid, slot="primary"):
    return f"/projects/{pid}/senders/{slot}/disconnect"


def tab_path(pid):
    return f"/projects/{pid}?tab=senders"


def disconnect(client, pid, slot="primary", **kwargs):
    resp = client.post(url(pid, slot), **kwargs)
    return resp, page_after(client, resp) if resp.status_code == 302 else None


def card(page, slot):
    """The part of the Senders tab that belongs to one slot."""
    return page.split(f'id="sender-{slot}"')[1].split('class="sender-slot"')[0]


def revoke_calls(google):
    return [(u, k) for u, k in google.posts if u == REVOKE_ENDPOINT]


# ---- Success --------------------------------------------------------------------------------


@pytest.mark.parametrize("slot", ["primary", "backup"])
def test_disconnecting_deletes_the_sender_and_revokes_the_token_at_google(app, google, slot):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid, slot)
    resp, page = disconnect(client, pid, slot)
    assert resp.status_code == 302 and resp.headers["Location"].endswith(tab_path(pid))
    assert MSG_DISCONNECTED in page and 'class="flash success"' in page
    assert count(app, sid) == 0
    (call_url, kwargs), = google.posts
    assert call_url == REVOKE_ENDPOINT and kwargs["data"] == {"token": REFRESH}
    assert kwargs["allow_redirects"] is False and SECRET not in str(kwargs)
    section = card(page, slot)
    assert "Not connected" in section and "Connect Gmail" in section
    assert "Reconnect" not in section and "Disconnect" not in section and ADDRESS not in section


def test_only_that_slot_and_that_project_are_affected(app, google):
    client, pid = signed_in(app), add_project(app)
    other_pid = add_project(app, name="Other")
    gone = add_sender(app, pid, "primary", address="one@gmail.com", token="1//one")
    keep_backup = add_sender(app, pid, "backup", address="two@gmail.com", token="1//two")
    keep_other = add_sender(app, other_pid, "primary", address="three@gmail.com", token="1//three")
    before = {r.id: r for r in sender_rows(app)}
    disconnect(client, pid, "primary")
    after = {r.id: r for r in sender_rows(app)}
    assert set(after) == {keep_backup, keep_other} and gone not in after
    assert all(after[i] == before[i] for i in after)
    assert google.posts[0][1]["data"] == {"token": "1//one"}


def test_the_row_is_deleted_and_committed_before_google_is_called_and_no_transaction_is_open(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    seen = []

    def look():
        with db.engine.connect() as other:  # a different connection sees only committed data
            seen.append((db.session.in_transaction(),
                         other.execute(sa.text("SELECT count(*) FROM email_senders WHERE id = :i"), {"i": sid}).scalar()))

    google.hook = look
    disconnect(client, pid)
    assert seen == [(False, 0)]


def test_a_repeated_disconnect_says_nothing_is_connected_and_calls_google_once(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid)
    disconnect(client, pid)
    resp, page = disconnect(client, pid)
    assert MSG_NO_SENDER in page and 'class="flash info"' in page
    assert len(revoke_calls(google)) == 1


def test_a_disabled_project_can_disconnect_its_sender(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    client.post(f"/projects/{pid}/disable")
    assert client.get(url(pid)).status_code == 200
    resp, page = disconnect(client, pid)
    assert MSG_DISCONNECTED in page and count(app, sid) == 0


def test_a_sender_that_needs_reconnecting_can_be_disconnected(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid, status="needs_reconnect")
    disconnect(client, pid)
    assert count(app, sid) == 0 and len(revoke_calls(google)) == 1


def test_nothing_in_the_form_changes_what_is_disconnected(app, google):
    client, pid = signed_in(app), add_project(app)
    other_pid = add_project(app, name="Other")
    sid = add_sender(app, pid, address="one@gmail.com", token=REFRESH)
    other = add_sender(app, other_pid, address="two@gmail.com", token="1//two")
    backup = add_sender(app, pid, "backup", address="three@gmail.com", token="1//three")
    disconnect(client, pid, data={"project_id": str(other_pid), "slot": "backup", "id": str(other),
                                  "token": "1//evil", "gmail_address": "two@gmail.com"})
    assert count(app, sid) == 0 and count(app, other) == 1 and count(app, backup) == 1
    assert google.posts[0][1]["data"] == {"token": REFRESH}


# ---- Google trouble never blocks the disconnect ---------------------------------------------


def test_google_saying_the_token_is_already_invalid_counts_as_removed(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    google.reply = FakeResponse(400, {"error": "invalid_token"})
    resp, page = disconnect(client, pid)
    assert MSG_DISCONNECTED in page and count(app, sid) == 0


@pytest.mark.parametrize("reply", [
    FakeResponse(500, {}), FakeResponse(503, {}), FakeResponse(429, {}), FakeResponse(403, {}),
    FakeResponse(400, {"error": "invalid_request"}), FakeResponse(302, {}), NETWORK,
])
def test_when_google_cannot_revoke_the_sender_is_still_disconnected_with_a_fixed_message(app, google, caplog, reply):
    caplog.set_level(logging.DEBUG)
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    google.reply = reply
    resp, page = disconnect(client, pid)
    assert resp.status_code == 302 and MSG_DISCONNECTED_KEPT in page and 'class="flash info"' in page
    assert MSG_DISCONNECTED not in page.replace(MSG_DISCONNECTED_KEPT, "")
    assert count(app, sid) == 0 and len(revoke_calls(google)) == 1
    assert not any(s in page + caplog.text for s in (REFRESH, ACCESS, SECRET, ADDRESS))
    assert f"Sender disconnected for project {pid} slot primary: not_revoked" in caplog.text


def test_an_unexpected_error_while_revoking_is_contained(app, google, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)

    def boom(token, **kwargs):
        raise RuntimeError(f"bug while using {token} and {SECRET}")

    monkeypatch.setattr("app.projects.revoke_refresh_token", boom)
    resp, page = disconnect(client, pid)
    assert resp.status_code == 302 and MSG_DISCONNECTED_KEPT in page and count(app, sid) == 0
    assert "RuntimeError" in caplog.text and "Traceback" not in caplog.text
    assert any(r.levelno == logging.ERROR for r in caplog.records)
    assert not any(s in page + caplog.text for s in (REFRESH, SECRET, ADDRESS))


def test_a_token_that_cannot_be_decrypted_is_still_removed_and_google_is_not_asked(app, google, caplog):
    caplog.set_level(logging.DEBUG)
    client, pid = signed_in(app), add_project(app)
    add_raw_sender(app, pid, "primary", Fernet(Fernet.generate_key()).encrypt(b"1//other").decode())
    resp, page = disconnect(client, pid)
    assert MSG_DISCONNECTED_KEPT in page and count(app) == 0 and google.calls == 0
    assert f"Sender disconnected for project {pid} slot primary: no_token" in caplog.text


def test_with_no_encryption_key_configured_the_row_is_still_removed(make_app, clean_db_url, google):
    settings = {k: v for k, v in GOOD.items() if k != "TOKEN_ENCRYPTION_KEY"}
    app = make_app(DATABASE_URL=clean_db_url, **settings)
    with app.app_context():
        upgrade()
    client, pid = signed_in(app), add_project(app)
    add_raw_sender(app, pid, "primary", Fernet(Fernet.generate_key()).encrypt(b"1//x").decode())
    resp, page = disconnect(client, pid)
    assert MSG_DISCONNECTED_KEPT in page and count(app) == 0 and google.calls == 0
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_google_does_not_have_to_be_configured_to_disconnect(make_app, clean_db_url, google):
    app = make_app(DATABASE_URL=clean_db_url, TOKEN_ENCRYPTION_KEY=GOOD["TOKEN_ENCRYPTION_KEY"])
    with app.app_context():
        upgrade()
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    html = client.get(tab_path(pid)).get_data(as_text=True)
    assert f'href="{url(pid)}"' in html  # the link is there even though the Connect buttons are disabled
    assert client.get(url(pid)).status_code == 200
    resp, page = disconnect(client, pid)
    assert MSG_DISCONNECTED in page and count(app, sid) == 0 and len(revoke_calls(google)) == 1
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_a_database_failure_leaves_the_sender_and_does_not_call_google(app, google, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    before = sender_rows(app)

    def failing_commit():
        raise sa.exc.OperationalError("COMMIT", {}, Exception(f"connection lost near {REFRESH}"))

    monkeypatch.setattr(db.session, "commit", failing_commit)
    resp, page = disconnect(client, pid)
    monkeypatch.undo()
    assert resp.status_code == 302 and MSG_DISCONNECT_FAILED in page and 'class="flash error"' in page
    assert sender_rows(app) == before and count(app, sid) == 1 and google.calls == 0
    assert "OperationalError" in caplog.text and REFRESH not in page + caplog.text


# ---- The same Gmail account used elsewhere --------------------------------------------------


def test_google_is_not_asked_while_another_sender_uses_the_same_gmail_account(app, google):
    alice = signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid = add_project(app, "alice@example.com", "Alice project")
    bob_pid = add_project(app, "bob@example.com", "Bob project")
    a_primary = add_sender(app, pid, "primary", token="1//alice-primary")
    a_backup = add_sender(app, pid, "backup", token="1//alice-backup")  # the same account in both slots
    b_primary = add_sender(app, bob_pid, "primary", token="1//bob-primary")  # and in someone else's project

    # Alice disconnects both of hers: a shared account is not revoked, and she is told only the generic text.
    _, page = disconnect(alice, pid, "backup")
    assert MSG_DISCONNECTED_KEPT in page and google.calls == 0 and count(app, a_backup) == 0
    _, page = disconnect(alice, pid, "primary")
    assert MSG_DISCONNECTED_KEPT in page and google.calls == 0 and count(app, a_primary) == 0
    assert "Bob" not in page and "bob@example.com" not in page and count(app, b_primary) == 1

    # Bob's is now the last use of the account, so his disconnect does revoke (his own token).
    _, page = disconnect(bob, bob_pid, "primary")
    assert MSG_DISCONNECTED in page and count(app, b_primary) == 0
    (_, kwargs), = google.posts
    assert kwargs["data"] == {"token": "1//bob-primary"}


def test_a_shared_account_gives_the_same_message_as_a_google_failure(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary", token="1//one")
    add_sender(app, pid, "backup", token="1//two")  # the same account as the primary
    shared_page = disconnect(client, pid, "backup")[1]
    assert google.calls == 0  # shared: Google was not asked

    alone_pid = add_project(app, name="Alone")
    add_sender(app, alone_pid, "primary", address="alone@gmail.com", token="1//three")
    google.reply = FakeResponse(500, {})
    failure_page = disconnect(client, alone_pid, "primary")[1]
    assert google.calls == 1  # not shared: Google was asked and failed

    flash = re.compile(r'<div class="flash [^"]*"[^>]*>.*?</div>', re.S)
    assert flash.search(shared_page).group(0) == flash.search(failure_page).group(0)
    assert MSG_DISCONNECTED_KEPT in shared_page


# ---- Concurrency ----------------------------------------------------------------------------


def with_side_effect(monkeypatch, effect):
    """Run ``effect`` right after the route has decrypted the stored token and before it deletes."""
    real = EmailSender.get_refresh_token

    def patched(self):
        token = real(self)
        effect()
        return token

    monkeypatch.setattr(EmailSender, "get_refresh_token", patched)


def test_a_reconnect_made_meanwhile_is_not_deleted_and_google_is_not_asked(app, google, monkeypatch):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    new_value = Fernet(app.config["TOKEN_ENCRYPTION_KEY"].encode()).encrypt(b"1//new-refresh").decode()

    def reconnect_meanwhile():
        with app.app_context():
            db.session.execute(sa.text("UPDATE email_senders SET encrypted_refresh_token = :c"), {"c": new_value})
            db.session.commit()

    with_side_effect(monkeypatch, reconnect_meanwhile)
    resp, page = disconnect(client, pid)
    assert MSG_DISCONNECT_CHANGED in page and google.calls == 0
    (row,) = sender_rows(app)
    assert row.id == sid and row.encrypted_refresh_token == new_value


def test_a_simultaneous_disconnect_leaves_one_deletion_and_no_second_revoke(app, google, monkeypatch):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)

    def other_request_wins():
        with app.app_context():
            db.session.execute(sa.text("DELETE FROM email_senders WHERE id = :i"), {"i": sid})
            db.session.commit()

    with_side_effect(monkeypatch, other_request_wins)
    resp, page = disconnect(client, pid)
    assert MSG_NO_SENDER in page and count(app) == 0 and google.calls == 0


# ---- The confirmation page ------------------------------------------------------------------


def test_the_confirmation_page_shows_the_account_and_changes_nothing(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid, "backup")
    before = sender_rows(app)
    resp = client.get(url(pid, "backup"))
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert ADDRESS in html and "Backup sender" in html and "Disconnect this account" in html
    assert re.search(rf'<form method="post" action="{re.escape(url(pid, "backup"))}">\s*<input type="hidden" name="csrf_token"', html)
    assert f'href="{tab_path(pid)}">Cancel' in html
    assert sender_rows(app) == before and google.calls == 0
    stored = before[0].encrypted_refresh_token
    assert not any(s in html for s in (REFRESH, ACCESS, SECRET, stored))


def test_the_confirmation_page_for_an_empty_slot_sends_you_back_with_a_message(app, google):
    client, pid = signed_in(app), add_project(app)
    resp = client.get(url(pid, "backup"))
    assert resp.status_code == 302 and resp.headers["Location"].endswith(tab_path(pid))
    assert MSG_NO_SENDER in page_after(client, resp) and google.calls == 0


def test_posting_to_an_empty_slot_says_so_and_asks_google_nothing(app, google):
    client, pid = signed_in(app), add_project(app)
    resp, page = disconnect(client, pid, "backup")
    assert MSG_NO_SENDER in page and google.calls == 0


# ---- Access control and request handling ----------------------------------------------------


def test_another_users_project_gets_the_same_404_as_a_missing_one_for_get_and_post(app, google):
    signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid = add_project(app, "alice@example.com", "Alice project")
    add_sender(app, pid)
    before = sender_rows(app)
    for method in (bob.get, bob.post):
        theirs, missing = method(url(pid)), method(url(999999))
        assert theirs.status_code == missing.status_code == 404
        assert theirs.get_data() == missing.get_data() and b"Alice" not in theirs.get_data()
    assert google.calls == 0 and sender_rows(app) == before


@pytest.mark.parametrize("slot", ["tertiary", "PRIMARY", "primary%20", "1", "system"])
def test_an_unknown_slot_is_a_404_for_get_and_post(app, google, slot):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid)
    before = sender_rows(app)
    assert client.get(url(pid, slot)).status_code == 404
    assert client.post(url(pid, slot)).status_code == 404
    assert google.calls == 0 and sender_rows(app) == before


def test_huge_and_zero_ids_are_404s(app, google):
    client = signed_in(app)
    for pid in (99999999999999, 0):
        assert client.get(url(pid)).status_code == 404
        assert client.post(url(pid)).status_code == 404
    assert google.calls == 0


def test_signed_out_users_are_sent_to_login_and_nothing_happens(app, google):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid)
    before = sender_rows(app)
    anonymous = app.test_client()
    for method in (anonymous.get, anonymous.post):
        resp = method(url(pid))
        assert resp.status_code == 302 and resp.headers["Location"].startswith("/login")
    assert google.calls == 0 and sender_rows(app) == before


def test_other_methods_are_not_allowed(app, google):
    client, pid = signed_in(app), add_project(app)
    sid = add_sender(app, pid)
    for method in (client.put, client.delete, client.patch):
        assert method(url(pid)).status_code == 405
    assert count(app, sid) == 1 and google.calls == 0


def test_csrf_is_enforced_and_the_confirmation_form_carries_the_token(make_app, clean_db_url, google):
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
    assert client.post(url(pid)).status_code == 400
    assert client.post(url(pid), data={"csrf_token": "forged"}).status_code == 400
    assert google.calls == 0 and count(app, sid) == 1
    html = client.get(url(pid)).get_data(as_text=True)
    form = re.search(rf'action="{re.escape(url(pid))}">\s*<input type="hidden" name="csrf_token" value="([^"]+)"', html)
    assert form, "the confirmation form must carry a CSRF token"
    assert client.post(url(pid), data={"csrf_token": form.group(1)}).status_code == 302
    assert count(app, sid) == 0 and len(revoke_calls(google)) == 1
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


# ---- The Senders pages ----------------------------------------------------------------------


def test_the_tab_links_to_disconnect_only_for_connected_slots(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid, "primary")
    html = client.get(tab_path(pid)).get_data(as_text=True)
    assert html.count("Disconnect&hellip;</a>") == 1
    assert f'href="{url(pid, "primary")}"' in html and f'href="{url(pid, "backup")}"' not in html


def test_the_overview_page_has_no_disconnect_link(app):
    client, pid = signed_in(app), add_project(app)
    add_sender(app, pid)
    html = client.get("/senders").get_data(as_text=True)
    assert "Disconnect" not in html and "/disconnect" not in html


def test_the_slot_can_be_connected_again_through_the_real_flow_after_a_disconnect(app, google):
    client, pid = signed_in(app), add_project(app)
    old = add_sender(app, pid, token="1//first")
    disconnect(client, pid)
    assert count(app) == 0
    google.reply = FakeResponse(200, TOKEN_BODY)  # the token endpoint now answers the code exchange
    resp = callback(client, state=start(client, pid), code=CODE)
    assert resp.status_code == 302
    (row,) = sender_rows(app)
    assert row.id != old and row.slot == "primary" and row.gmail_address == ADDRESS and row.status == "connected"
    with app.app_context():
        assert db.session.get(EmailSender, row.id).get_refresh_token() == REFRESH
    html = client.get(tab_path(pid)).get_data(as_text=True)
    assert "Reconnect Gmail" in card(html, "primary") and f'href="{url(pid)}"' in html


# ---- Secrets --------------------------------------------------------------------------------


def test_no_secret_appears_in_pages_logs_or_the_database_after_a_mix_of_disconnects(app, google, caplog):
    caplog.set_level(logging.DEBUG)
    client, pid = signed_in(app), add_project(app)
    pages = []
    add_sender(app, pid, "primary", address="one@gmail.com", token="1//one-secret")
    pages.append(disconnect(client, pid, "primary")[1])
    google.reply = FakeResponse(500, {"error": "invalid_token", "note": f"{REFRESH} {SECRET}"})
    add_sender(app, pid, "primary", address="two@gmail.com", token="1//two-secret")
    pages.append(disconnect(client, pid, "primary")[1])
    google.reply = NETWORK
    add_sender(app, pid, "backup", address="three@gmail.com", token="1//three-secret")
    pages.append(client.get(url(pid, "backup")).get_data(as_text=True))
    pages.append(disconnect(client, pid, "backup")[1])
    pages += [client.get(p).get_data(as_text=True) for p in ("/dashboard", "/projects", "/senders", tab_path(pid))]
    everything = " ".join(pages) + caplog.text + database_text(app)
    secrets = ("1//one-secret", "1//two-secret", "1//three-secret", REFRESH, ACCESS, SECRET)
    assert not any(s in everything for s in secrets)
    assert not any(a in caplog.text for a in ("one@gmail.com", "two@gmail.com", "three@gmail.com"))
    assert count(app) == 0  # the encrypted tokens are gone from the database too
