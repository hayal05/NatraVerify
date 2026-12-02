"""Saving the sender at the end of the callback (Task 3.2.5). Google is mocked."""
import logging

import pytest
import requests
import sqlalchemy as sa
from flask_migrate import upgrade
from oauth_helpers import (
    ADDRESS, CODE, GOOD, REFRESH, SECRETS, TOKEN_BODY, FakeResponse, GooglePost, add_project, callback,
    page_after, signed_in, start,
)

from app.extensions import db
from app.models import EmailSender
from app.oauth_google import MSG_CONNECTED, MSG_SAVE_FAILED

NEW_REFRESH = "1//0g-second-refresh-token"


@pytest.fixture(autouse=True)
def google(monkeypatch):
    post = GooglePost()
    monkeypatch.setattr(requests, "post", post)
    return post


@pytest.fixture
def app(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, **GOOD)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def rows(app):
    with app.app_context():
        return [
            (s.project_id, s.slot, s.gmail_address, s.get_refresh_token(), s.status)
            for s in EmailSender.query.order_by(EmailSender.id)
        ]


def raw_rows(app):
    with app.app_context():
        return db.session.execute(sa.text("SELECT * FROM email_senders")).all()


def connect_slot(app, client, pid, slot, google, refresh=REFRESH):
    google.result = FakeResponse(200, {**TOKEN_BODY, "refresh_token": refresh})
    resp = callback(client, state=start(client, pid, slot), code=CODE)
    return resp


@pytest.mark.parametrize("slot", ["primary", "backup"])
def test_first_connection_creates_the_sender_encrypted(app, google, slot):
    client = signed_in(app)
    pid = add_project(app)
    resp = connect_slot(app, client, pid, slot, google)
    assert MSG_CONNECTED in page_after(client, resp)
    assert rows(app) == [(pid, slot, ADDRESS, REFRESH, "connected")]
    assert not any(REFRESH in str(c) for r in raw_rows(app) for c in r)


def test_both_slots_can_be_connected(app, google):
    client = signed_in(app)
    pid = add_project(app)
    connect_slot(app, client, pid, "primary", google, "r-primary")
    connect_slot(app, client, pid, "backup", google, "r-backup")
    assert [(r[1], r[3]) for r in rows(app)] == [("primary", "r-primary"), ("backup", "r-backup")]


def test_reconnect_updates_the_same_row_and_replaces_the_token(app, google):
    client = signed_in(app)
    pid = add_project(app)
    connect_slot(app, client, pid, "primary", google)
    with app.app_context():
        db.session.execute(sa.text(
            "UPDATE email_senders SET status='needs_reconnect', last_error='revoked', last_tested_at=now()"))
        db.session.commit()
        first = db.session.execute(sa.text("SELECT id, encrypted_refresh_token FROM email_senders")).one()
    connect_slot(app, client, pid, "primary", google, NEW_REFRESH)
    assert rows(app) == [(pid, "primary", ADDRESS, NEW_REFRESH, "connected")]
    with app.app_context():
        row = db.session.execute(sa.text(
            "SELECT id, encrypted_refresh_token, last_error, last_tested_at FROM email_senders")).one()
    assert row[0] == first[0] and row[1] != first[1]  # same row, new ciphertext
    assert row[2] is None and row[3] is None  # old error and test time cleared


def test_other_projects_and_slots_are_untouched(app, google):
    client = signed_in(app)
    p1, p2 = add_project(app, name="One"), add_project(app, name="Two")
    connect_slot(app, client, p1, "primary", google, "r-one")
    connect_slot(app, client, p2, "primary", google, "r-two")
    connect_slot(app, client, p1, "primary", google, "r-one-new")
    assert [(r[0], r[3]) for r in rows(app)] == [(p1, "r-one-new"), (p2, "r-two")]


def test_a_failed_connection_leaves_an_existing_sender_alone(app, google):
    client = signed_in(app)
    pid = add_project(app)
    connect_slot(app, client, pid, "primary", google)
    google.result = FakeResponse(200, {k: v for k, v in TOKEN_BODY.items() if k != "refresh_token"})
    callback(client, state=start(client, pid), code=CODE)
    assert rows(app) == [(pid, "primary", ADDRESS, REFRESH, "connected")]


def test_save_failure_gives_a_safe_message_saves_nothing_and_logs_no_secret(app, google, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)

    def boom(self, token):
        raise RuntimeError(f"cannot encrypt {token}")  # a message that would leak if logged

    monkeypatch.setattr(EmailSender, "set_refresh_token", boom)
    client = signed_in(app)
    pid = add_project(app)
    resp = callback(client, state=start(client, pid), code=CODE)
    page = page_after(client, resp)
    assert MSG_SAVE_FAILED in page and MSG_CONNECTED not in page
    assert raw_rows(app) == []
    assert "RuntimeError" in caplog.text
    assert not any(s in caplog.text + page for s in SECRETS)


def test_lost_insert_race_updates_the_winners_row(app, google, monkeypatch):
    """Both callbacks see no row, both insert; the second hits the unique constraint and updates."""
    client = signed_in(app)
    pid = add_project(app)
    connect_slot(app, client, pid, "primary", google, "winner")
    from app import oauth_google

    real = oauth_google._save_sender
    calls = {"n": 0}

    def racing(project, slot, account):
        calls["n"] += 1
        if calls["n"] == 1:  # pretend the lookup found nothing, as when another request inserts first
            db.session.add(EmailSender(project_id=project.id, slot=slot, gmail_address="x@gmail.com",
                                       encrypted_refresh_token="ct"))
            return
        return real(project, slot, account)

    monkeypatch.setattr(oauth_google, "_save_sender", racing)
    resp = connect_slot(app, client, pid, "primary", google, "loser")
    assert MSG_CONNECTED in page_after(client, resp) and calls["n"] == 2
    assert rows(app) == [(pid, "primary", ADDRESS, "loser", "connected")]
