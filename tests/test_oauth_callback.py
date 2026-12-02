"""Google OAuth callback (Task 3.1.5): state, session user, cancel, errors, no leaks."""
import json
import logging
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
import sqlalchemy as sa
from flask_migrate import upgrade
from google_helpers import DROP, GOOD_SCOPE, SEND_SCOPE, make_id_token

from app import oauth_google
from app.extensions import db
from app.google_config import CALLBACK_PATH
from app.models import OAuthState, Project, User
from app.oauth_google import (
    MAX_CODE_LENGTH,
    MSG_CANCELLED,
    MSG_GOOGLE_ERROR,
    MSG_ADMIN_POLICY,
    MSG_BROWSER,
    MSG_INVALID,
    MSG_MISSING_SCOPE,
    MSG_NETWORK,
    MSG_NO_ADDRESS,
    MSG_NO_REFRESH_TOKEN,
    MSG_CONNECTED,
    MSG_OPERATOR,
    OPERATOR_ERRORS,
    MSG_SIGN_IN,
)
from app.oauth_state import create_state, hash_state

PASSWORD = "correct horse battery"
from cryptography.fernet import Fernet  # noqa: E402

GOOD = {
    "TOKEN_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "GOOGLE_CLIENT_ID": "1234-abc.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "GOCSPX-super-secret-value",
    "GOOGLE_REDIRECT_URI": "https://evaas.onrender.com" + CALLBACK_PATH,
}
CODE = "4/0AX4XfWh-authorization-code-value"
REFRESH = "1//0g-refresh-token-value"
ACCESS = "ya29.access-token-value"
ID_TOKEN = make_id_token()  # for the client id in GOOD, address ADDRESS, valid for an hour
ADDRESS = "sender@gmail.com"
TOKEN_BODY = {
    "access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3599, "token_type": "Bearer",
    "scope": GOOD_SCOPE, "id_token": ID_TOKEN,
}
TOKEN_SECRETS = (CODE, REFRESH, ACCESS, ID_TOKEN, GOOD["GOOGLE_CLIENT_SECRET"])


class FakeResponse:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self.content = json.dumps(body).encode()

    def json(self):
        return json.loads(self.content)


class GooglePost:
    """Replaces ``requests.post``: records the calls, answers with ``result``."""

    def __init__(self):
        self.result = FakeResponse(200, TOKEN_BODY)
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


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


def start(client, pid, slot="primary"):
    """Run the real connect route and return the state it put in the Google URL."""
    resp = client.post(f"/projects/{pid}/senders/{slot}/connect")
    assert resp.status_code == 302
    return parse_qs(urlsplit(resp.headers["Location"]).query)["state"][0]


def callback(client, **params):
    return client.get(CALLBACK_PATH, query_string=params)


def used_flags(app):
    with app.app_context():
        return [s.used_at is not None for s in db.session.query(OAuthState).order_by(OAuthState.id)]


def follow_text(client, resp):
    return client.get(resp.headers["Location"]).get_data(as_text=True)


def assert_private_headers(resp):
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Pragma"] == "no-cache"
    assert resp.headers["Referrer-Policy"] == "no-referrer"


def senders_tab(pid):
    return f"/projects/{pid}?tab=senders"


# ---- the route ---------------------------------------------------------------


def test_route_is_get_only_at_the_configured_redirect_path(app):
    rules = [r for r in app.url_map.iter_rules() if r.endpoint == "oauth_google.callback"]
    assert [r.rule for r in rules] == ["/oauth/google/callback"] == [urlsplit(GOOD["GOOGLE_REDIRECT_URI"]).path]
    assert rules[0].methods - {"OPTIONS", "HEAD"} == {"GET"}
    client = signed_in(app)
    assert client.post(CALLBACK_PATH).status_code == 405


def test_signed_out_goes_to_login_without_carrying_anything_and_spends_nothing(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    anon = app.test_client()
    resp = callback(anon, state=state, code=CODE)
    assert resp.status_code == 302
    assert resp.headers["Location"] == "/login"  # no next, no code, no state
    assert_private_headers(resp)
    assert MSG_SIGN_IN in anon.get("/login").get_data(as_text=True)
    assert used_flags(app) == [False]  # the owner can still finish
    assert callback(client, state=state, code=CODE).status_code == 302


# ---- a valid callback ----------------------------------------------------------


def test_valid_state_returns_to_the_senders_tab_and_spends_the_state(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), code=CODE)
    assert resp.status_code == 302
    assert resp.headers["Location"] == senders_tab(pid)
    assert_private_headers(resp)
    assert used_flags(app) == [True]
    assert MSG_CONNECTED in follow_text(client, resp)


@pytest.mark.parametrize("slot", ["primary", "backup"])
def test_both_slots_return_to_their_project(app, slot):
    client = signed_in(app)
    pid, _ = add_project(app)
    other, _ = add_project(app, name="Other")
    resp = callback(client, state=start(client, pid, slot), code=CODE)
    assert resp.headers["Location"] == senders_tab(pid) and str(other) not in resp.headers["Location"]


def test_the_code_is_not_kept_anywhere(app, caplog):
    caplog.set_level(logging.DEBUG)
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    resp = callback(client, state=state, code=CODE)
    page = follow_text(client, resp)
    with app.app_context():
        dump = " ".join(str(c) for t in ("oauth_states", "projects", "users")
                        for r in db.session.execute(sa.text(f"SELECT * FROM {t}")) for c in r)
    everything = " ".join([resp.headers["Location"], " ".join(resp.headers.getlist("Set-Cookie")), page, dump, caplog.text])
    assert not any(secret in everything for secret in TOKEN_SECRETS)
    assert state not in everything and hash_state(state) not in caplog.text


def test_google_success_works_with_a_disabled_project(app):
    client = signed_in(app)
    pid, _ = add_project(app, status="disabled")
    assert callback(client, state=start(client, pid), code=CODE).headers["Location"] == senders_tab(pid)


def test_csrf_protection_does_not_block_the_callback(make_app, clean_db_url):
    app = make_app(DATABASE_URL=clean_db_url, WTF_CSRF_ENABLED=True, **GOOD)
    with app.app_context():
        upgrade()
    client = app.test_client()
    with app.app_context():
        u = User(email="a@example.com", password_hash="x")
        db.session.add(u)
        db.session.commit()
        p = Project(user_id=u.id, name="P")
        db.session.add(p)
        db.session.commit()
        uid, pid = u.id, p.id
        state = create_state(uid, pid, "primary")
    with client.session_transaction() as sess:
        sess["user_id"] = uid
    assert callback(client, state=state, code=CODE).headers["Location"] == senders_tab(pid)
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


# ---- bad state ---------------------------------------------------------------------


def assert_invalid(app, client, resp):
    assert resp.status_code == 302 and resp.headers["Location"] == "/projects"
    assert_private_headers(resp)
    assert MSG_INVALID in follow_text(client, resp)


@pytest.mark.parametrize("params", [
    {},
    {"code": CODE},
    {"state": "", "code": CODE},
    {"state": "x" * 43, "code": CODE},
    {"state": "A" * 500, "code": CODE},
    {"state": "%00", "code": CODE},
])
def test_missing_unknown_or_junk_state_is_refused_with_one_message(app, params):
    client = signed_in(app)
    pid, _ = add_project(app)
    real = start(client, pid)
    assert_invalid(app, client, callback(client, **params))
    assert used_flags(app) == [False]
    assert real  # the real state is untouched and still usable
    assert callback(client, state=real, code=CODE).headers["Location"] == senders_tab(pid)


def test_tampered_state_is_refused(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    for bad in (state[:-1], state + "A", state.swapcase(), state[::-1]):
        assert_invalid(app, client, callback(client, state=bad, code=CODE))
    assert used_flags(app) == [False]


def test_replay_is_refused(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    assert callback(client, state=state, code=CODE).headers["Location"] == senders_tab(pid)
    assert_invalid(app, client, callback(client, state=state, code=CODE))
    assert_invalid(app, client, callback(client, state=state, error="access_denied"))


def test_expired_state_is_refused(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    with app.app_context():
        row = db.session.query(OAuthState).one()
        row.expires_at = row.created_at - timedelta(seconds=1)
        db.session.commit()
    assert_invalid(app, client, callback(client, state=state, code=CODE))
    assert used_flags(app) == [False]


def test_another_users_state_is_refused_and_does_not_spend_it(app):
    alice = signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid, _ = add_project(app, "alice@example.com")
    state = start(alice, pid)
    assert_invalid(app, bob, callback(bob, state=state, code=CODE))
    assert_invalid(app, bob, callback(bob, state=state, error="access_denied"))
    assert used_flags(app) == [False]
    assert callback(alice, state=state, code=CODE).headers["Location"] == senders_tab(pid)


def test_state_of_a_deleted_project_is_refused(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    with app.app_context():
        db.session.delete(db.session.get(Project, pid))
        db.session.commit()
    assert_invalid(app, client, callback(client, state=state, code=CODE))


def test_a_system_state_is_refused_for_anyone_who_is_not_an_admin(app):
    """The app here lists no admins; the admin flow itself is tested in test_system_sender.py."""
    client = signed_in(app)
    with app.app_context():
        uid = db.session.query(User).one().id
        state = create_state(uid, system=True)
    assert_invalid(app, client, callback(client, state=state, code=CODE))


def test_every_refusal_looks_the_same_to_the_person(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    real = start(client, pid)
    callback(client, state=real, code=CODE)
    bodies = set()
    for params in ({"state": real, "code": CODE}, {"state": "nope", "code": CODE}, {}):
        resp = callback(client, **params)
        bodies.add((resp.status_code, resp.headers["Location"], follow_text(client, resp).count(MSG_INVALID)))
    assert bodies == {(302, "/projects", 1)}


def test_refusals_are_logged_by_reason_without_the_value(app, caplog):
    caplog.set_level(logging.WARNING)
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    callback(client, state="unknown-state-value-0123456789", code=CODE)
    callback(client, state=state, code=CODE)
    callback(client, state=state, code=CODE)
    assert "(invalid)" in caplog.text and "(used)" in caplog.text
    assert "unknown-state-value" not in caplog.text and state not in caplog.text and CODE not in caplog.text


# ---- Google's answer -----------------------------------------------------------------


def test_cancel_is_friendly_and_spends_the_state(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), error="access_denied",
                    error_description="The user denied access")
    assert resp.headers["Location"] == senders_tab(pid)
    assert_private_headers(resp)
    page = follow_text(client, resp)
    assert MSG_CANCELLED in page and MSG_GOOGLE_ERROR not in page and "denied" not in page
    assert used_flags(app) == [True]
    assert 'class="flash info"' in page


def test_cancel_with_a_bad_state_is_just_invalid(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    start(client, pid)
    resp = callback(client, state="nope", error="access_denied")
    assert_invalid(app, client, resp)


@pytest.mark.parametrize("error", ["server_error", "invalid_request", "temporarily_unavailable",
                                   "<script>alert(1)</script>", "x" * 5000, "ACCESS_DENIED", ""])
def test_other_google_errors_are_generic_and_never_echoed(app, error):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), error=error, error_description="<b>boom</b>")
    assert resp.headers["Location"] == senders_tab(pid)
    page = follow_text(client, resp)
    assert MSG_GOOGLE_ERROR in page and MSG_CANCELLED not in page
    assert "<script>" not in page and "<b>boom" not in page and "boom" not in page
    assert used_flags(app) == [True]


def test_google_error_codes_are_logged_only_from_the_known_list(app, caplog):
    caplog.set_level(logging.WARNING)
    client = signed_in(app)
    pid, _ = add_project(app)
    callback(client, state=start(client, pid), error="server_error")
    callback(client, state=start(client, pid), error="evil\nFAKE LOG LINE injected")
    assert "(server_error)" in caplog.text and "(other)" in caplog.text
    assert "FAKE LOG LINE" not in caplog.text and "injected" not in caplog.text


def test_error_wins_over_a_code(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), error="server_error", code=CODE)
    page = follow_text(client, resp)
    assert MSG_GOOGLE_ERROR in page and MSG_CONNECTED not in page


@pytest.mark.parametrize("params", [{}, {"code": ""}, {"code": "x" * (MAX_CODE_LENGTH + 1)}])
def test_missing_or_oversized_code_is_a_google_error(app, params):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), **params)
    assert resp.headers["Location"] == senders_tab(pid)
    page = follow_text(client, resp)
    assert MSG_GOOGLE_ERROR in page and MSG_CONNECTED not in page


def test_a_code_at_the_size_limit_is_accepted(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), code="c" * MAX_CODE_LENGTH)
    assert MSG_CONNECTED in follow_text(client, resp)


def test_repeated_parameters_use_the_first_value(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    resp = client.get(f"{CALLBACK_PATH}?state={state}&state=other&code={CODE}&code=zzz")
    assert resp.headers["Location"] == senders_tab(pid)


def test_the_callback_never_creates_or_changes_other_rows(app):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    with app.app_context():
        before = [tuple(r) for r in db.session.execute(sa.text("SELECT id, user_id, name, status FROM projects"))]
    callback(client, state=state, code=CODE)
    with app.app_context():
        after = [tuple(r) for r in db.session.execute(sa.text("SELECT id, user_id, name, status FROM projects"))]
        assert after == before
        assert db.session.query(OAuthState).count() == 1


# ---- the code exchange (Task 3.1.6) --------------------------------------------------


def test_a_valid_callback_exchanges_the_code_once(app, google):
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), code=CODE)
    assert resp.headers["Location"] == senders_tab(pid)
    (url, kwargs), = google.calls
    assert url == "https://oauth2.googleapis.com/token"
    assert kwargs["data"] == {
        "code": CODE, "client_id": GOOD["GOOGLE_CLIENT_ID"], "client_secret": GOOD["GOOGLE_CLIENT_SECRET"],
        "redirect_uri": GOOD["GOOGLE_REDIRECT_URI"], "grant_type": "authorization_code",
    }
    assert kwargs["timeout"] == (5, 10) and kwargs["allow_redirects"] is False
    assert MSG_CONNECTED in follow_text(client, resp)  # saving the sender comes later


def test_the_timeout_follows_the_setting(app, google):
    app.config["GOOGLE_HTTP_TIMEOUT_SECONDS"] = 3
    client = signed_in(app)
    pid, _ = add_project(app)
    callback(client, state=start(client, pid), code=CODE)
    assert google.calls[0][1]["timeout"] == (5, 3)


@pytest.mark.parametrize("params", [
    {},                                                # no state
    {"state": "nope", "code": CODE},                   # bad state
    {"state": "<real>", "error": "access_denied"},     # cancel
    {"state": "<real>", "error": "server_error"},      # Google error
    {"state": "<real>"},                               # no code
    {"state": "<real>", "code": ""},                   # empty code
    {"state": "<real>", "code": "c" * (MAX_CODE_LENGTH + 1)},
])
def test_google_is_not_called_unless_everything_before_it_passed(app, google, params):
    client = signed_in(app)
    pid, _ = add_project(app)
    real = start(client, pid)
    callback(client, **{k: (real if v == "<real>" else v) for k, v in params.items()})
    assert google.calls == []


def test_signed_out_and_other_users_never_trigger_an_exchange(app, google):
    alice = signed_in(app, "alice@example.com")
    bob = signed_in(app, "bob@example.com")
    pid, _ = add_project(app, "alice@example.com")
    state = start(alice, pid)
    callback(app.test_client(), state=state, code=CODE)
    callback(bob, state=state, code=CODE)
    assert google.calls == []


def test_a_replayed_callback_does_not_exchange_twice(app, google):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    callback(client, state=state, code=CODE)
    callback(client, state=state, code=CODE)
    assert len(google.calls) == 1


@pytest.mark.parametrize("result, message", [
    (requests.exceptions.Timeout("slow"), MSG_NETWORK),
    (requests.exceptions.ConnectionError("down"), MSG_NETWORK),
    (FakeResponse(503, {"error": "unavailable"}), MSG_NETWORK),
    (FakeResponse(429, {}), MSG_NETWORK),
    (FakeResponse(400, {"error": "invalid_grant"}), MSG_GOOGLE_ERROR),
    (FakeResponse(401, {"error": "invalid_client"}), MSG_OPERATOR),
    (FakeResponse(200, {**TOKEN_BODY, "refresh_token": None}), MSG_NO_REFRESH_TOKEN),
    (FakeResponse(200, {k: v for k, v in TOKEN_BODY.items() if k != "refresh_token"}), MSG_NO_REFRESH_TOKEN),
    (FakeResponse(200, {**TOKEN_BODY, "access_token": ""}), MSG_GOOGLE_ERROR),
    (FakeResponse(200, ["not", "an", "object"]), MSG_GOOGLE_ERROR),
    # Task 3.1.7: the exchange worked, but the connection cannot be used
    (FakeResponse(200, {**TOKEN_BODY, "scope": "openid https://www.googleapis.com/auth/userinfo.email"}), MSG_MISSING_SCOPE),
    (FakeResponse(200, {**TOKEN_BODY, "scope": ""}), MSG_MISSING_SCOPE),
    (FakeResponse(200, {k: v for k, v in TOKEN_BODY.items() if k != "scope"}), MSG_MISSING_SCOPE),
    (FakeResponse(200, {**TOKEN_BODY, "scope": SEND_SCOPE + ".other"}), MSG_MISSING_SCOPE),
    (FakeResponse(200, {k: v for k, v in TOKEN_BODY.items() if k != "id_token"}), MSG_NO_ADDRESS),
    (FakeResponse(200, {**TOKEN_BODY, "id_token": make_id_token(email=DROP, email_verified=DROP)}), MSG_NO_ADDRESS),
    (FakeResponse(200, {**TOKEN_BODY, "id_token": make_id_token(email_verified=False)}), MSG_NO_ADDRESS),
    (FakeResponse(200, {**TOKEN_BODY, "id_token": make_id_token(aud="another-client")}), MSG_GOOGLE_ERROR),
    (FakeResponse(200, {**TOKEN_BODY, "id_token": make_id_token(iss="https://evil.example")}), MSG_GOOGLE_ERROR),
    (FakeResponse(200, {**TOKEN_BODY, "id_token": make_id_token(exp=1)}), MSG_GOOGLE_ERROR),
    (FakeResponse(200, {**TOKEN_BODY, "id_token": "not.a.jwt"}), MSG_GOOGLE_ERROR),
])
def test_exchange_failures_get_a_friendly_message_and_go_back_to_the_tab(app, google, result, message):
    google.result = result
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), code=CODE)
    assert resp.status_code == 302 and resp.headers["Location"] == senders_tab(pid)
    assert_private_headers(resp)
    page = follow_text(client, resp)
    assert message in page and MSG_CONNECTED not in page
    assert used_flags(app) == [True]  # a retry needs a new Connect click
    assert not any(secret in page for secret in TOKEN_SECRETS)


def test_failures_are_logged_by_kind_without_secrets(app, google, caplog):
    caplog.set_level(logging.DEBUG)
    client = signed_in(app)
    pid, _ = add_project(app)
    for result in (requests.exceptions.ConnectionError(f"{CODE} {GOOD['GOOGLE_CLIENT_SECRET']}"),
                   FakeResponse(400, {"error": "invalid_grant", "error_description": f"{CODE} {REFRESH}"}),
                   FakeResponse(200, {**TOKEN_BODY, "refresh_token": None})):
        google.result = result
        callback(client, state=start(client, pid), code=CODE)
    assert "(network)" in caplog.text and "(rejected: invalid_grant)" in caplog.text
    assert "(no_refresh_token)" in caplog.text
    assert not any(secret in caplog.text for secret in TOKEN_SECRETS)
    assert ADDRESS not in caplog.text


def test_no_token_is_kept_on_success_or_failure(app, google):
    client = signed_in(app)
    pid, _ = add_project(app)
    for result in (FakeResponse(200, TOKEN_BODY), FakeResponse(400, {"error": "invalid_grant"})):
        google.result = result
        resp = callback(client, state=start(client, pid), code=CODE)
        page = follow_text(client, resp)
        with app.app_context():
            dump = " ".join(str(c) for t in ("oauth_states", "projects", "users")
                            for r in db.session.execute(sa.text(f"SELECT * FROM {t}")) for c in r)
        everything = " ".join([resp.headers["Location"], " ".join(resp.headers.getlist("Set-Cookie")), page, dump])
        assert not any(secret in everything for secret in TOKEN_SECRETS)


def test_google_settings_removed_meanwhile_is_a_generic_error_without_a_call(app, google):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    app.config["GOOGLE_CLIENT_SECRET"] = None
    resp = callback(client, state=state, code=CODE)
    assert MSG_GOOGLE_ERROR in follow_text(client, resp)
    assert google.calls == []


def test_the_exchange_never_runs_for_a_state_of_a_deleted_project(app, google):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    with app.app_context():
        db.session.delete(db.session.get(Project, pid))
        db.session.commit()
    callback(client, state=state, code=CODE)
    assert google.calls == []


# ---- the scope and address checks (Task 3.1.7) ---------------------------------------


@pytest.fixture
def completed(monkeypatch):
    """Records what the callback hands to the save step that Task 3.2.5 will fill in."""
    calls = []

    def fake(project, slot, account):
        calls.append((project.id, slot, account))
        return MSG_CONNECTED, "success"

    monkeypatch.setattr(oauth_google, "_complete_connection", fake)
    return calls


@pytest.mark.parametrize("slot", ["primary", "backup"])
def test_a_checked_connection_reaches_the_save_step_with_the_address_and_slot(app, completed, slot):
    client = signed_in(app)
    pid, _ = add_project(app)
    callback(client, state=start(client, pid, slot), code=CODE)
    (got_pid, got_slot, account), = completed
    assert (got_pid, got_slot) == (pid, slot)  # both come from the stored state
    assert account.address == ADDRESS
    assert account.tokens.refresh_token == REFRESH


def test_the_address_comes_from_the_token_lowercased(app, completed, google):
    google.result = FakeResponse(200, {**TOKEN_BODY, "id_token": make_id_token(email=" Ops.Team@Company.Example ")})
    client = signed_in(app)
    pid, _ = add_project(app)
    callback(client, state=start(client, pid), code=CODE)
    assert completed[0][2].address == "ops.team@company.example"


def test_the_save_step_is_not_reached_when_a_check_fails(app, completed, google):
    client = signed_in(app)
    pid, _ = add_project(app)
    for body in (
        {**TOKEN_BODY, "scope": "openid"},
        {**TOKEN_BODY, "id_token": make_id_token(email_verified=False)},
        {**TOKEN_BODY, "id_token": make_id_token(aud="another-client")},
        {**TOKEN_BODY, "refresh_token": None},
    ):
        google.result = FakeResponse(200, body)
        callback(client, state=start(client, pid), code=CODE)
    assert completed == []


def test_withholding_the_send_permission_is_explained_and_nothing_is_connected(app, completed, google):
    google.result = FakeResponse(200, {**TOKEN_BODY, "scope": "openid https://www.googleapis.com/auth/userinfo.email"})
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), code=CODE)
    assert resp.headers["Location"] == senders_tab(pid)
    assert_private_headers(resp)
    page = follow_text(client, resp)
    assert MSG_MISSING_SCOPE in page and MSG_CONNECTED not in page
    assert used_flags(app) == [True]  # trying again means clicking Connect again
    assert completed == []


def test_withholding_the_email_permission_is_explained(app, completed, google):
    google.result = FakeResponse(200, {k: v for k, v in TOKEN_BODY.items() if k != "id_token"})
    client = signed_in(app)
    pid, _ = add_project(app)
    page = follow_text(client, callback(client, state=start(client, pid), code=CODE))
    assert MSG_NO_ADDRESS in page and MSG_CONNECTED not in page
    assert completed == []


def test_new_failures_are_logged_by_kind_without_the_address_or_tokens(app, google, caplog):
    caplog.set_level(logging.DEBUG)
    client = signed_in(app)
    pid, _ = add_project(app)
    for body in (
        {**TOKEN_BODY, "scope": "openid"},
        {k: v for k, v in TOKEN_BODY.items() if k != "id_token"},
        {**TOKEN_BODY, "id_token": make_id_token(aud="another-client")},
    ):
        google.result = FakeResponse(200, body)
        callback(client, state=start(client, pid), code=CODE)
    assert "(missing_scope)" in caplog.text and "(no_address)" in caplog.text and "(bad_response)" in caplog.text
    assert not any(secret in caplog.text for secret in TOKEN_SECRETS)
    assert ADDRESS not in caplog.text and "another-client" not in caplog.text


def test_the_address_and_tokens_are_saved_only_in_email_senders_and_never_shown_or_logged(app, google, caplog):
    caplog.set_level(logging.DEBUG)
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), code=CODE)
    page = follow_text(client, resp)
    assert MSG_CONNECTED in page
    with app.app_context():
        row = db.session.execute(sa.text("SELECT gmail_address, encrypted_refresh_token FROM email_senders")).one()
        assert row[0] == ADDRESS and REFRESH not in row[1]
        dump = " ".join(str(c) for t in ("oauth_states", "projects", "users")
                        for r in db.session.execute(sa.text(f"SELECT * FROM {t}")) for c in r)
    everything = " ".join([resp.headers["Location"], " ".join(resp.headers.getlist("Set-Cookie")), page, dump, caplog.text, row[1]])
    assert ADDRESS not in everything  # the address lives in email_senders only
    assert not any(secret in everything for secret in TOKEN_SECRETS)


def test_a_replayed_callback_is_checked_and_saved_at_most_once(app, completed, google):
    client = signed_in(app)
    pid, _ = add_project(app)
    state = start(client, pid)
    callback(client, state=state, code=CODE)
    callback(client, state=state, code=CODE)
    assert len(completed) == 1 and len(google.calls) == 1


def test_another_users_callback_never_reaches_the_save_step(app, completed):
    alice = signed_in(app, "alice@example.com")
    pid, _ = add_project(app, "alice@example.com")
    state = start(alice, pid)
    bob = signed_in(app, "bob@example.com")
    callback(bob, state=state, code=CODE)
    assert completed == []


# ---- error handling review (Task 3.1.8) ----------------------------------------------

SENSITIVE = (*TOKEN_SECRETS, ADDRESS)


@pytest.mark.parametrize("error", sorted(OPERATOR_ERRORS))
def test_our_own_setup_errors_from_google_are_an_operator_problem(app, google, caplog, error):
    caplog.set_level(logging.WARNING)
    client = signed_in(app)
    pid, _ = add_project(app)
    page = follow_text(client, callback(client, state=start(client, pid), error=error))
    assert MSG_OPERATOR in page and MSG_GOOGLE_ERROR not in page
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1 and f"({error})" in errors[0].getMessage()  # the operator sees it
    assert google.calls == []


@pytest.mark.parametrize("error, message", [
    ("admin_policy_enforced", MSG_ADMIN_POLICY),
    ("org_internal", MSG_ADMIN_POLICY),
    ("disallowed_useragent", MSG_BROWSER),
])
def test_errors_the_person_can_act_on_get_their_own_message(app, error, message):
    client = signed_in(app)
    pid, _ = add_project(app)
    page = follow_text(client, callback(client, state=start(client, pid), error=error))
    assert message in page and MSG_OPERATOR not in page and MSG_GOOGLE_ERROR not in page


@pytest.mark.parametrize("error", ["invalid_grant", "invalid_request", "something_new"])
def test_token_rejections_that_a_retry_can_fix_stay_generic(app, google, caplog, error):
    caplog.set_level(logging.WARNING)
    google.result = FakeResponse(400, {"error": error})
    client = signed_in(app)
    pid, _ = add_project(app)
    page = follow_text(client, callback(client, state=start(client, pid), code=CODE))
    assert MSG_GOOGLE_ERROR in page and MSG_OPERATOR not in page
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.parametrize("error", sorted(OPERATOR_ERRORS))
def test_token_endpoint_setup_errors_are_an_operator_problem(app, google, caplog, error):
    caplog.set_level(logging.WARNING)
    google.result = FakeResponse(400, {"error": error})
    client = signed_in(app)
    pid, _ = add_project(app)
    page = follow_text(client, callback(client, state=start(client, pid), code=CODE))
    assert MSG_OPERATOR in page
    assert [r for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.parametrize("boom", [
    KeyError(f"{REFRESH} {ACCESS}"), ValueError(CODE), RuntimeError(GOOD["GOOGLE_CLIENT_SECRET"]),
    TypeError(ADDRESS), MemoryError(), RecursionError(),
])
def test_an_unexpected_exception_cannot_leak_into_the_log_or_the_page(app, google, caplog, boom):
    caplog.set_level(logging.DEBUG)
    google.result = boom
    client = signed_in(app)
    pid, _ = add_project(app)
    resp = callback(client, state=start(client, pid), code=CODE)
    assert resp.status_code == 302 and resp.headers["Location"] == senders_tab(pid)  # not a 500 page
    assert_private_headers(resp)
    page = follow_text(client, resp)
    assert MSG_GOOGLE_ERROR in page
    assert f"unexpected {type(boom).__name__}" in caplog.text
    assert not any(secret in caplog.text + page for secret in SENSITIVE)
    assert not any(r.exc_info for r in caplog.records)  # no traceback in the log
    assert used_flags(app) == [True]


def test_every_failure_path_keeps_secrets_out_of_pages_logs_cookies_and_the_database(app, google, caplog):
    """The 3.1.8 sweep: every kind of failure, scanning everything the person or log could see."""
    caplog.set_level(logging.DEBUG)
    client = signed_in(app)
    pid, _ = add_project(app)
    bodies = [
        requests.exceptions.Timeout(f"{CODE} {GOOD['GOOGLE_CLIENT_SECRET']}"),
        requests.exceptions.ConnectionError(f"{REFRESH} {ACCESS}"),
        FakeResponse(503, {"error": "unavailable", "error_description": f"{CODE} {REFRESH}"}),
        FakeResponse(400, {"error": "invalid_grant", "error_description": f"{CODE} {ADDRESS}"}),
        FakeResponse(401, {"error": "invalid_client", "error_description": GOOD["GOOGLE_CLIENT_SECRET"]}),
        FakeResponse(200, {**TOKEN_BODY, "refresh_token": None}),
        FakeResponse(200, {**TOKEN_BODY, "scope": "openid"}),
        FakeResponse(200, {k: v for k, v in TOKEN_BODY.items() if k != "id_token"}),
        FakeResponse(200, {**TOKEN_BODY, "id_token": make_id_token(aud="another-client")}),
        FakeResponse(200, {**TOKEN_BODY, "id_token": make_id_token(email_verified=False)}),
        FakeResponse(200, {"access_token": ACCESS, "token_type": "MAC"}),
        FakeResponse(200, ["not", "an", "object"]),
        KeyError(f"{REFRESH} {ADDRESS}"),
    ]
    seen = []
    for result in bodies:
        google.result = result
        resp = callback(client, state=start(client, pid), code=CODE)
        seen.append(resp.headers["Location"] + " " + " ".join(resp.headers.getlist("Set-Cookie")))
        seen.append(follow_text(client, resp))
    with app.app_context():
        seen.append(" ".join(str(c) for t in ("oauth_states", "projects", "users")
                             for r in db.session.execute(sa.text(f"SELECT * FROM {t}")) for c in r))
    seen.append(caplog.text)
    everything = " ".join(seen)
    assert not any(secret in everything for secret in SENSITIVE)
    assert "another-client" not in everything
    assert used_flags(app) == [True] * len(bodies)


def test_every_message_is_fixed_text_for_the_person():
    from app import oauth_google

    messages = {n: getattr(oauth_google, n) for n in dir(oauth_google) if n.startswith("MSG_")}
    assert len(set(messages.values())) == len(messages)  # none is reused for a different case
    for name, text in messages.items():
        assert isinstance(text, str) and 20 < len(text) < 200, name
        assert not any(w in text.lower() for w in ("token", "secret", "client_id", "http", "traceback", "exception")), name
        assert "GOOGLE_" not in text, name  # no setting names for customers
