"""The whole Gmail OAuth flow with Google mocked (Task 3.1.9, the Task 3.1 test).

Every scenario starts at the real Connect route, takes the state from the URL it sends
the browser to, and ends at the real callback. After each rejection the test also
proves that the real state is still (or no longer) usable as it should be, and that no
Google call and no save happened. Single checks live in the earlier test files; this
file is the end-to-end matrix.
"""
import logging
from datetime import timedelta

import pytest
import requests
import sqlalchemy as sa
from flask_migrate import upgrade
from google_helpers import SEND_SCOPE
from oauth_helpers import (
    ADDRESS, CODE, GOOD, REFRESH, SECRETS, TOKEN_BODY, FakeResponse, GooglePost, add_project, assert_private,
    callback, connect, page_after, senders_tab, signed_in, start, states,
)

from app import oauth_google
from app.extensions import db
from app.models import OAuthState, Project
from app.oauth_google import (
    MSG_CANCELLED, MSG_GOOGLE_ERROR, MSG_INVALID, MSG_NETWORK, MSG_CONNECTED, MSG_SIGN_IN,
)
from app.oauth_state import hash_state


@pytest.fixture(autouse=True)
def google(monkeypatch):
    post = GooglePost()
    monkeypatch.setattr(requests, "post", post)
    return post


@pytest.fixture(autouse=True)
def saved(monkeypatch):
    """What reaches the save step (Task 3.2.5 fills it in): (project id, slot, address, refresh token)."""
    calls = []

    def fake(project, slot, account):
        calls.append((project.id, slot, account.address, account.tokens.refresh_token))
        return MSG_CONNECTED, "success"

    monkeypatch.setattr(oauth_google, "_complete_connection", fake)
    return calls


@pytest.fixture
def app(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, **GOOD)
    with app.app_context():
        upgrade()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def assert_rejected(resp, page, google, saved, calls_before=0, saves_before=0):
    """The one refusal every bad state gets: same message, same place, no Google, no save."""
    assert resp.status_code == 302 and resp.headers["Location"] == "/projects"
    assert_private(resp)
    assert MSG_INVALID in page and MSG_CONNECTED not in page
    assert len(google.calls) == calls_before and len(saved) == saves_before


def assert_connected(resp, client, pid, slot, google, saved, address=ADDRESS):
    assert resp.status_code == 302 and resp.headers["Location"] == senders_tab(pid)
    assert_private(resp)
    assert MSG_CONNECTED in page_after(client, resp)
    assert saved[-1] == (pid, slot, address, REFRESH)


# ---- the happy path -------------------------------------------------------------------


@pytest.mark.parametrize("slot", ["primary", "backup"])
def test_connect_then_callback_connects_the_chosen_slot(app, google, saved, slot):
    client = signed_in(app)
    pid = add_project(app)

    query, to_google = connect(client, pid, slot)
    assert to_google.headers["Location"].startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    assert query["client_id"] == GOOD["GOOGLE_CLIENT_ID"] and query["redirect_uri"] == GOOD["GOOGLE_REDIRECT_URI"]
    assert query["response_type"] == "code" and query["access_type"] == "offline" and query["prompt"] == "consent"
    assert SEND_SCOPE in query["scope"].split() and "client_secret" not in query
    assert states(app) == [(1, False)]

    resp = callback(client, state=query["state"], code=CODE)
    assert_connected(resp, client, pid, slot, google, saved)
    assert states(app) == [(1, True)]
    (url, kwargs), = google.calls
    assert url == "https://oauth2.googleapis.com/token"
    assert kwargs["data"] == {
        "code": CODE, "client_id": GOOD["GOOGLE_CLIENT_ID"], "client_secret": GOOD["GOOGLE_CLIENT_SECRET"],
        "redirect_uri": GOOD["GOOGLE_REDIRECT_URI"], "grant_type": "authorization_code",
    }
    assert len(saved) == 1


def test_the_two_slots_of_one_project_connect_independently(app, google, saved):
    client = signed_in(app)
    pid = add_project(app)
    primary, backup = start(client, pid, "primary"), start(client, pid, "backup")
    assert callback(client, state=backup, code=CODE).headers["Location"] == senders_tab(pid)
    assert callback(client, state=primary, code=CODE).headers["Location"] == senders_tab(pid)
    assert [(p, s) for p, s, _, _ in saved] == [(pid, "backup"), (pid, "primary")]


def test_the_state_not_the_callback_request_decides_the_project_and_slot(app, google, saved):
    client = signed_in(app)
    a, b = add_project(app, name="A"), add_project(app, name="B")
    state = start(client, b, "backup")
    # Extra parameters naming another project or slot are ignored.
    resp = callback(client, state=state, code=CODE, project_id=a, slot="primary", project=a)
    assert resp.headers["Location"] == senders_tab(b)
    assert [(p, s) for p, s, _, _ in saved] == [(b, "backup")]


def test_a_failed_attempt_can_be_retried_with_a_new_connect_click(app, google, saved):
    client = signed_in(app)
    pid = add_project(app)
    google.result = FakeResponse(400, {"error": "invalid_grant"})
    first = callback(client, state=start(client, pid), code=CODE)
    assert MSG_GOOGLE_ERROR in page_after(client, first) and saved == []
    google.result = FakeResponse(200, TOKEN_BODY)
    second = callback(client, state=start(client, pid), code=CODE)
    assert_connected(second, client, pid, "primary", google, saved)
    assert states(app) == [(1, True), (2, True)]


# ---- rejected states --------------------------------------------------------------------


@pytest.mark.parametrize("make_bad", [
    lambda s: s[:-1],                  # truncated
    lambda s: s + "A",                 # extended
    lambda s: s.swapcase(),            # case changed
    lambda s: s[::-1],                 # reversed
    lambda s: " " + s,                 # padded
    lambda s: s.replace(s[5], "!", 1), # one character replaced
    lambda s: hash_state(s),           # the value stored in the database is not a usable state
    lambda s: s + s,                   # repeated
    lambda s: "",                      # empty
    lambda s: "x" * 5000,              # oversized
], ids=["truncated", "extended", "case", "reversed", "padded", "replaced", "stored-hash", "doubled", "empty", "oversized"])
def test_a_tampered_state_is_refused_and_the_real_one_still_works(app, google, saved, make_bad):
    client = signed_in(app)
    pid = add_project(app)
    state = start(client, pid)
    resp = callback(client, state=make_bad(state), code=CODE)
    assert_rejected(resp, page_after(client, resp), google, saved)
    assert states(app) == [(1, False)]  # a bad guess does not burn the real state
    assert_connected(callback(client, state=state, code=CODE), client, pid, "primary", google, saved)


def test_a_missing_state_is_refused(app, google, saved):
    client = signed_in(app)
    add_project(app)
    resp = callback(client, code=CODE)
    assert_rejected(resp, page_after(client, resp), google, saved)


def test_an_expired_state_is_refused_and_a_new_click_works(app, google, saved):
    client = signed_in(app)
    pid = add_project(app)
    state = start(client, pid)
    with app.app_context():
        row = db.session.query(OAuthState).filter_by(state_hash=hash_state(state)).one()
        row.expires_at = row.created_at - timedelta(seconds=1)
        db.session.commit()
    resp = callback(client, state=state, code=CODE)
    assert_rejected(resp, page_after(client, resp), google, saved)
    assert_connected(callback(client, state=start(client, pid), code=CODE), client, pid, "primary", google, saved)


def test_a_state_works_only_once_whatever_comes_back_second(app, google, saved):
    client = signed_in(app)
    pid = add_project(app)
    state = start(client, pid)
    assert_connected(callback(client, state=state, code=CODE), client, pid, "primary", google, saved)
    for params in ({"code": CODE}, {"error": "access_denied"}, {"error": "server_error"}, {}):
        resp = callback(client, state=state, **params)
        assert_rejected(resp, page_after(client, resp), google, saved, calls_before=1, saves_before=1)


def test_another_users_state_is_refused_and_stays_usable_by_its_owner(app, google, saved):
    alice = signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid = add_project(app, "alice@example.com")
    state = start(alice, pid)
    for params in ({"code": CODE}, {"error": "access_denied"}):
        resp = callback(bob, state=state, **params)
        assert_rejected(resp, page_after(bob, resp), google, saved)
    assert states(app) == [(1, False)]
    assert_connected(callback(alice, state=state, code=CODE), alice, pid, "primary", google, saved)


def test_a_state_cannot_be_used_after_its_project_is_deleted(app, google, saved):
    client = signed_in(app)
    pid = add_project(app)
    state = start(client, pid)
    with app.app_context():
        db.session.delete(db.session.get(Project, pid))
        db.session.commit()
    resp = callback(client, state=state, code=CODE)
    assert_rejected(resp, page_after(client, resp), google, saved)


def test_every_refusal_gets_an_identical_response(app, google, saved):
    alice = signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid = add_project(app, "alice@example.com")
    used = start(alice, pid)
    callback(alice, state=used, code=CODE)
    other = start(alice, pid)
    expired = start(alice, pid)
    with app.app_context():
        row = db.session.query(OAuthState).filter_by(state_hash=hash_state(expired)).one()
        row.expires_at = row.created_at - timedelta(seconds=1)
        db.session.commit()
    seen = set()
    for client, state in ((alice, used), (alice, "nope"), (alice, expired), (bob, other), (bob, "")):
        resp = callback(client, state=state, code=CODE)
        seen.add((resp.status_code, resp.headers["Location"], page_after(client, resp).count(MSG_INVALID)))
    assert seen == {(302, "/projects", 1)}


# ---- cancel, sign-in, Google errors --------------------------------------------------------


def test_cancel_is_friendly_changes_nothing_and_can_be_retried(app, google, saved):
    client = signed_in(app)
    pid = add_project(app)
    resp = callback(client, state=start(client, pid), error="access_denied", error_description="User denied")
    assert resp.headers["Location"] == senders_tab(pid)
    assert_private(resp)
    page = page_after(client, resp)
    assert MSG_CANCELLED in page and "denied" not in page
    assert google.calls == [] and saved == []
    assert states(app) == [(1, True)]
    assert_connected(callback(client, state=start(client, pid), code=CODE), client, pid, "primary", google, saved)


def test_signed_out_goes_to_login_and_the_state_survives_for_after_sign_in(app, google, saved):
    client = signed_in(app)
    pid = add_project(app)
    state = start(client, pid)
    out = app.test_client()
    resp = callback(out, state=state, code=CODE)
    assert resp.status_code == 302 and resp.headers["Location"] == "/login"  # no state or code carried along
    assert MSG_SIGN_IN in page_after(out, resp)
    assert google.calls == [] and saved == [] and states(app) == [(1, False)]
    assert_connected(callback(client, state=state, code=CODE), client, pid, "primary", google, saved)


@pytest.mark.parametrize("result, message", [
    (requests.exceptions.Timeout("slow"), MSG_NETWORK),
    (FakeResponse(503, {}), MSG_NETWORK),
    (FakeResponse(400, {"error": "invalid_grant"}), MSG_GOOGLE_ERROR),
    (FakeResponse(200, {"access_token": "a", "token_type": "Bearer"}), None),  # no refresh token
    (FakeResponse(200, {"access_token": "a", "refresh_token": "r", "scope": "openid"}), None),  # no send scope
])
def test_failures_after_the_state_check_spend_the_state_and_save_nothing(app, google, saved, result, message):
    google.result = result
    client = signed_in(app)
    pid = add_project(app)
    resp = callback(client, state=start(client, pid), code=CODE)
    assert resp.headers["Location"] == senders_tab(pid)
    page = page_after(client, resp)
    assert MSG_CONNECTED not in page and (message is None or message in page)
    assert saved == [] and states(app) == [(1, True)]


# ---- nothing leaks, whatever the outcome -------------------------------------------------------


def test_a_mixed_session_never_leaves_a_secret_anywhere(app, google, saved, caplog):
    caplog.set_level(logging.DEBUG)
    alice = signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid = add_project(app, "alice@example.com")
    pages, headers = [], []

    def run(client, **params):
        resp = callback(client, **params)
        headers.append(resp.headers["Location"] + " " + " ".join(resp.headers.getlist("Set-Cookie")))
        pages.append(page_after(client, resp))

    good = start(alice, pid)
    run(alice, state=good, code=CODE)                                  # success
    run(alice, state=good, code=CODE)                                  # replay
    run(bob, state=start(alice, pid), code=CODE)                       # cross-user
    run(alice, state=start(alice, pid), error="access_denied")         # cancel
    google.result = requests.exceptions.ConnectionError(f"{CODE} {REFRESH}")
    run(alice, state=start(alice, pid), code=CODE)                     # network
    google.result = FakeResponse(400, {"error": "invalid_grant", "error_description": f"{CODE} {ADDRESS}"})
    run(alice, state=start(alice, pid), code=CODE)                     # rejected
    with app.app_context():
        dump = " ".join(str(c) for t in ("oauth_states", "projects", "users")
                        for r in db.session.execute(sa.text(f"SELECT * FROM {t}")) for c in r)
    everything = " ".join(pages + headers + [dump, caplog.text])
    assert not any(secret in everything for secret in SECRETS)
    for state in [good]:
        assert state not in everything and hash_state(state) not in " ".join(pages + headers + [caplog.text])
