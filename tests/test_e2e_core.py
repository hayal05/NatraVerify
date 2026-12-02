"""Task 4.5.1: the core flows through the public API, end to end (the main safety net).

One project, one API key, a connected primary sender, Gmail mocked, real PostgreSQL. Every step is
a real HTTP call with the key (or, for the mailed link, a click without one); the codes and the
link are read from the mails the mock received, never from the database.

  OTP:   send -> wrong code -> correct code -> second verify refused
         send -> resend too early -> resend -> resend over the limit -> old code refused
         -> wrong codes until locked -> even the right code refused
  Link:  send -> click (page) -> click again (used page, and JSON)

At the end the answers, captured logs and output are searched for every code, the link and its
token, and the sender's tokens (4.5.2 reuses this test with log capture).
"""
import logging
import re

import pytest
import sqlalchemy as sa

from api_helpers import bearer, code_of
from oauth_helpers import ACCESS, REFRESH
from otp_helpers import Google, body_text_of, setup_project
from test_links_verify import BASE, LINK_RE, api_app  # noqa: F401  (fixture: migrated app, APP_BASE_URL set)
from app.extensions import db

BROWSER = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
EMAIL = "user@example.com"


@pytest.fixture
def google(monkeypatch):
    fake = Google()
    monkeypatch.setattr("requests.post", fake)
    return fake


def post(app, path, key, body):
    return app.test_client().post(f"/api/v1/{path}", json=body, headers=bearer(key))


def last_code(google):
    return re.search(r"\b(\d{6})\b", body_text_of(google.sent()[-1])).group(1)


def wrong(code):
    return "000000" if code != "000000" else "111111"


def age(app, vid):
    """Pretend the last mail left an hour ago, so the cooldown is over."""
    with app.app_context():
        db.session.execute(sa.text("UPDATE verifications SET last_sent_at = now() - interval '1 hour' "
                                   "WHERE id = :i"), {"i": vid})
        db.session.commit()


def test_the_core_flows_through_the_public_api(api_app, google, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    # three tries, one resend, the shortest cooldown: so the limits are reachable in a test
    _, key = setup_project(api_app, otp_max_attempts=3, otp_max_resends=1, otp_resend_cooldown_seconds=10)
    answers, codes = [], []

    def call(path, body):
        resp = post(api_app, path, key, body)
        answers.append(resp.get_data(as_text=True))
        return resp

    # ---- OTP: send, wrong code, correct code, second verify refused ------------------------------
    sent = call("otp/send", {"email": EMAIL, "purpose": "signup"})
    assert sent.status_code == 201 and sent.get_json()["status"] == "sent"
    vid = sent.get_json()["verification_id"]
    code = last_code(google)
    codes.append(code)
    assert code not in answers[-1]

    bad = call("otp/verify", {"verification_id": vid, "code": wrong(code)})
    assert (bad.status_code, code_of(bad), bad.get_json()["error"]["attempts_remaining"]) == (400, "invalid_code", 2)

    ok = call("otp/verify", {"verification_id": vid, "code": code})
    assert ok.status_code == 200 and ok.get_json()["status"] == "verified"

    again = call("otp/verify", {"verification_id": vid, "code": code})
    assert (again.status_code, code_of(again)) == (409, "already_verified")

    # ---- OTP: resend, its cooldown and limit, the old code, lock-out -----------------------------
    sent2 = call("otp/send", {"email": "second@example.com"})
    vid2 = sent2.get_json()["verification_id"]
    first = last_code(google)
    codes.append(first)

    early = call("otp/resend", {"verification_id": vid2})
    assert (early.status_code, code_of(early)) == (429, "cooldown_active")
    assert early.headers["Retry-After"]

    age(api_app, vid2)
    resent = call("otp/resend", {"verification_id": vid2})
    assert resent.status_code == 200 and resent.get_json()["status"] == "sent"
    second = last_code(google)
    codes.append(second)
    assert second != first and len(google.sent()) == 4  # one mail per send or resend, no more

    age(api_app, vid2)
    over = call("otp/resend", {"verification_id": vid2})
    assert (over.status_code, code_of(over)) == (409, "resend_limit_reached")
    assert len(google.sent()) == 4

    old = call("otp/verify", {"verification_id": vid2, "code": first})  # the old code is dead
    assert (old.status_code, code_of(old)) == (400, "invalid_code")
    call("otp/verify", {"verification_id": vid2, "code": wrong(second)})
    last_miss = call("otp/verify", {"verification_id": vid2, "code": wrong(second)})
    assert (last_miss.status_code, last_miss.get_json()["error"]["attempts_remaining"]) == (400, 0)
    locked = call("otp/verify", {"verification_id": vid2, "code": second})  # right code, too late
    assert (locked.status_code, code_of(locked)) == (429, "too_many_attempts")

    # ---- Link: send, click, click again ---------------------------------------------------------
    link_sent = call("links/send", {"email": EMAIL, "purpose": "signup"})
    assert link_sent.status_code == 201 and link_sent.get_json()["status"] == "sent"
    link_vid = link_sent.get_json()["verification_id"]
    path = LINK_RE.search(body_text_of(google.sent()[-1])).group(1)
    token = path.rsplit("/", 1)[1]
    full_link = BASE + path
    assert token not in answers[-1] and "link" not in link_sent.get_json()

    click = api_app.test_client().get(path, headers=BROWSER)  # a browser, no API key
    assert click.status_code == 200 and 'data-result="verified"' in click.get_data(as_text=True)
    answers.append(click.get_data(as_text=True))

    reclick = api_app.test_client().get(path, headers=BROWSER)
    assert reclick.status_code == 409 and 'data-result="used"' in reclick.get_data(as_text=True)
    program = api_app.test_client().get(path)  # a program gets JSON, with the same refusal
    assert (program.status_code, code_of(program)) == (409, "already_verified")
    answers += [reclick.get_data(as_text=True), program.get_data(as_text=True)]

    # ---- what the database says at the end -------------------------------------------------------
    with api_app.app_context():
        states = dict(db.session.execute(sa.text("SELECT id, status FROM verifications")).all())
    assert states == {vid: "verified", vid2: "locked", link_vid: "verified"}

    # ---- nothing secret in any answer, log or output ---------------------------------------------
    haystack = "\n".join(answers) + caplog.text + "".join(capsys.readouterr())
    for secret in (token, full_link, REFRESH, ACCESS, key):
        assert secret not in haystack
    for c in codes:
        assert not re.search(rf"\b{c}\b", haystack)
