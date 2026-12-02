"""Email Senders page and sender cards on the project Senders tab (Task 3.3.1)."""
import re

import pytest
import sqlalchemy as sa
from flask_migrate import upgrade

from app.extensions import db
from app.google_config import CALLBACK_PATH
from app.models import EmailSender, Project, User
from app.sender_views import sender_cards, utc_text

PASSWORD = "correct horse battery"
GOOD = {
    "GOOGLE_CLIENT_ID": "1234-abc.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "GOCSPX-super-secret-value",
    "GOOGLE_REDIRECT_URI": "https://evaas.onrender.com" + CALLBACK_PATH,
}
CIPHERTEXT = "gAAAAAB-secret-ciphertext"


@pytest.fixture
def app(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, **GOOD)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def signed_in(app, email="alice@example.com"):
    client = app.test_client()
    resp = client.post("/register", data={"email": email, "password": PASSWORD, "confirm_password": PASSWORD})
    assert resp.status_code == 302
    client.get("/dashboard")
    return client


def add_project(app, email="alice@example.com", name="P"):
    with app.app_context():
        user = db.session.query(User).filter_by(email=email).one()
        project = Project(user_id=user.id, name=name)
        db.session.add(project)
        db.session.commit()
        return project.id


def add_sender(app, pid, slot="primary", address="sender@gmail.com", **kw):
    with app.app_context():
        db.session.add(EmailSender(project_id=pid, slot=slot, gmail_address=address,
                                   encrypted_refresh_token=CIPHERTEXT, **kw))
        db.session.commit()


def page(client, url="/senders"):
    resp = client.get(url)
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def test_signed_out_is_redirected_to_login(app):
    resp = app.test_client().get("/senders")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_nav_entry_is_a_real_active_link(app):
    html = page(signed_in(app))
    link = re.search(r'<a class="nav-link[^"]*" href="/senders"[^>]*>', html)
    assert link and "active" in link.group(0) and 'aria-current="page"' in link.group(0)


def test_no_projects_shows_the_empty_state(app):
    html = page(signed_in(app))
    assert "No projects yet" in html and "sender-slot" not in html


def test_unconnected_project_shows_two_not_connected_cards(app):
    client = signed_in(app)
    pid = add_project(app, name="Alpha")
    html = page(client)
    assert "Alpha" in html and html.count("Not connected") >= 4  # two badges + two lines
    assert "Primary sender" in html and "Backup sender" in html
    assert f"/projects/{pid}?tab=senders" in html


def test_connected_sender_shows_address_status_and_last_tested_never_the_token(app):
    client = signed_in(app)
    pid = add_project(app)
    add_sender(app, pid, "primary", "Sender@Gmail.com")
    html = page(client)
    assert "sender@gmail.com" in html and "Connected" in html and "Never" in html
    assert CIPHERTEXT not in html and "encrypted" not in html.lower()


def test_error_states_show_the_last_error_escaped(app):
    client = signed_in(app)
    pid = add_project(app)
    add_sender(app, pid, "primary", status="needs_reconnect", last_error="<b>revoked</b>")
    with app.app_context():
        db.session.execute(sa.text("UPDATE email_senders SET last_tested_at = '2026-12-02 07:05:00+00'"))
        db.session.commit()
    html = page(client)
    assert "Needs reconnect" in html and "&lt;b&gt;revoked&lt;/b&gt;" in html and "<b>revoked</b>" not in html
    assert "2026-12-02 07:05 UTC" in html


def test_only_my_projects_senders_are_listed(app):
    alice = signed_in(app, "alice@example.com")
    signed_in(app, "bob@example.com")
    add_sender(app, add_project(app, "bob@example.com", "Bobs"), address="bob-secret@gmail.com")
    html = page(alice)
    assert "bob-secret@gmail.com" not in html and "Bobs" not in html


def test_project_senders_tab_shows_the_same_cards_and_reconnect_label(app):
    client = signed_in(app)
    pid = add_project(app)
    add_sender(app, pid, "backup", "backup@gmail.com")
    html = page(client, f"/projects/{pid}?tab=senders")
    assert "backup@gmail.com" in html and "Reconnect Gmail" in html and "Connect Gmail" in html
    assert html.count('class="btn">Connect Gmail<') == 1 and html.count('class="btn">Reconnect Gmail<') == 1
    assert 'id="sender-primary"' in html and 'id="sender-backup"' in html
    assert CIPHERTEXT not in html


def test_sender_cards_uses_one_query_for_many_projects(app):
    from app.projects import SENDER_SLOTS

    client = signed_in(app)
    ids = [add_project(app, name=f"P{i}") for i in range(3)]
    add_sender(app, ids[0])
    with app.app_context():
        statements = []
        sa.event.listen(db.engine, "before_cursor_execute", lambda *a: statements.append(a[2]))
        out = sender_cards(ids, SENDER_SLOTS)
        assert len([s for s in statements if "email_senders" in s]) == 1
        assert [c["connected"] for c in out[ids[0]]] == [True, False]
        assert [c["connected"] for c in out[ids[1]]] == [False, False]


def test_utc_text():
    from datetime import datetime, timedelta, timezone

    assert utc_text(None) is None
    assert utc_text(datetime(2026, 1, 2, 3, 4, tzinfo=timezone(timedelta(hours=3)))) == "2026-01-02 00:04"
