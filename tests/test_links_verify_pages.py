"""Task 4.4.5: the result pages of ``GET /api/v1/links/verify/<token>`` on real PostgreSQL.

A browser (``Accept: text/html``) gets a small page, a program keeps the JSON of 4.4.4. What is
checked end to end: each outcome (verified, used, expired, never delivered, unknown, disabled
project) shows its page with the status of its JSON answer and the private headers; what the client
asks for never changes what happens to the row; the pages of an unknown link and of a link of a
disabled project or deactivated owner are byte-identical (the clicker learns nothing about the
account); a link works once whatever the client, also under parallel clicks; a database failure is
an error page that leaves the link usable; and nothing about the link, its owner or the token is on
a page or in a log.

(The page rules and the route's flow without a database are in ``tests/test_link_pages.py``.)
"""
import logging
import re
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import OperationalError

from otp_helpers import setup_project
from test_auth import register
from test_links_verify import (BASE, LINK_RE, add_link, add_otp_row, api_app, assert_private, click,  # noqa: F401
                               error_code, idle_in_transaction, row, sql)
from test_otp_verify_lookup import snapshot
from app import link_pages
from app.extensions import db
from app.links import generate_link_token, hash_link_token

BROWSER = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}
N = 12


def page_key(resp):
    match = re.search(r'data-result="([a-z]+)"', resp.get_data(as_text=True))
    return match.group(1) if match else None


def browser_click(app, token):
    return click(app, token, headers=BROWSER)


def page_shape(resp):
    return (resp.status_code, resp.get_data(), resp.headers["Content-Type"], resp.headers["Cache-Control"],
            resp.headers["Referrer-Policy"])


def assert_page(resp, status, key):
    assert resp.status_code == status, resp.get_data(as_text=True)[:200]
    assert resp.headers["Content-Type"] == "text/html; charset=utf-8"
    assert page_key(resp) == key
    assert_private(resp)


# ---- every outcome shows its page --------------------------------------------------------------


def test_a_sent_link_in_time_shows_the_verified_page_and_is_consumed_once(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    before = row(api_app, vid)
    resp = browser_click(api_app, token)
    assert_page(resp, 200, "verified")
    after = row(api_app, vid)
    assert after["status"] == "verified" and after["verified_at"] is not None
    assert {k for k in after if after[k] != before[k]} == {"status", "verified_at"}
    again = browser_click(api_app, token)
    assert_page(again, 409, "used")
    assert row(api_app, vid)["verified_at"] == after["verified_at"]  # the second click changed nothing


def test_an_expired_link_shows_the_expired_page_and_is_stored_expired(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    assert_page(browser_click(api_app, token), 410, "expired")
    assert row(api_app, vid)["status"] == "expired" and row(api_app, vid)["verified_at"] is None
    assert_page(browser_click(api_app, token), 410, "expired")  # and it stays expired


def test_a_stored_expired_link_shows_the_expired_page(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid, status="expired")
    assert_page(browser_click(api_app, token), 410, "expired")
    assert row(api_app, vid)["status"] == "expired"


@pytest.mark.parametrize("status", ["pending", "failed", "locked"])
def test_a_link_that_was_never_delivered_shows_the_invalid_page_and_is_untouched(api_app, status):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid, status=status)
    before = row(api_app, vid)
    assert_page(browser_click(api_app, token), 409, "invalid")
    assert row(api_app, vid) == before


def test_a_used_link_stays_used_after_its_time_runs_out(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid, status="verified", expires_at=datetime.now(timezone.utc) - timedelta(hours=1))
    assert_page(browser_click(api_app, token), 409, "used")


def test_an_unknown_token_shows_the_invalid_page(api_app):
    setup_project(api_app, sender=False)
    assert_page(browser_click(api_app, generate_link_token()), 404, "invalid")


def test_every_unknown_case_gives_one_identical_page_and_changes_nothing(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    pid2, _ = setup_project(api_app, email="b@example.com", sender=False)
    inactive_vid, inactive_token = add_link(api_app, pid2)
    sql(api_app, "UPDATE users SET is_active = false WHERE email = 'b@example.com'")
    pid3, _ = setup_project(api_app, email="c@example.com", sender=False)
    off_vid, off_token = add_link(api_app, pid3)
    sql(api_app, "UPDATE projects SET status = 'disabled' WHERE id = :i", i=pid3)
    before = snapshot(api_app)
    reference = browser_click(api_app, generate_link_token())  # well-formed, no such hash
    assert_page(reference, 404, "invalid")
    cases = ["A" * 42, "A" * 44, "A" * 42 + "!", "A" * 5000, "ver_" + "a" * 24, hash_link_token(token),
             inactive_token, off_token]
    for case in cases:
        assert page_shape(browser_click(api_app, case)) == page_shape(reference), case[:12]
    assert snapshot(api_app) == before


def test_re_enabling_the_project_makes_the_link_work_again_and_a_used_one_stays_used(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    sql(api_app, "UPDATE projects SET status = 'disabled' WHERE id = :i", i=pid)
    assert_page(browser_click(api_app, token), 404, "invalid")
    sql(api_app, "UPDATE projects SET status = 'active' WHERE id = :i", i=pid)
    assert_page(browser_click(api_app, token), 200, "verified")
    sql(api_app, "UPDATE projects SET status = 'disabled' WHERE id = :i", i=pid)
    assert_page(browser_click(api_app, token), 404, "invalid")  # disabled hides even a used link


# ---- a page or JSON, never a different effect --------------------------------------------------


@pytest.mark.parametrize("headers", [{}, {"Accept": "application/json"}, {"Accept": "*/*"}, BROWSER])
def test_the_client_decides_the_format_only(api_app, headers):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    resp = click(api_app, token, headers=headers)
    assert resp.status_code == 200
    if headers is BROWSER:
        assert page_key(resp) == "verified" and resp.mimetype == "text/html"
    else:
        assert resp.mimetype == "application/json" and resp.get_json()["status"] == "verified"
    assert row(api_app, vid)["status"] == "verified"
    assert_private(resp)


def test_a_page_click_and_a_json_click_use_the_same_link_once_between_them(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    assert_page(browser_click(api_app, token), 200, "verified")
    second = click(api_app, token)  # a program after a browser: the JSON of 4.4.4, 409
    assert (second.status_code, error_code(second)) == (409, "already_verified")
    assert_page(browser_click(api_app, token), 409, "used")


def test_head_is_still_refused_with_a_browser_accept_header_and_uses_nothing_up(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    resp = api_app.test_client().head(f"/api/v1/links/verify/{token}", headers=BROWSER)
    assert resp.status_code == 405 and resp.headers["Allow"] == "GET"
    assert row(api_app, vid)["status"] == "sent"


def test_a_code_verification_can_never_be_opened_by_a_link_page(api_app):
    pid, _ = setup_project(api_app, sender=False)
    otp_id = add_otp_row(api_app, pid)
    before = snapshot(api_app)
    for guess in (otp_id, "ver_" + "a" * 24, generate_link_token()):
        assert_page(browser_click(api_app, guess), 404, "invalid")
    assert snapshot(api_app) == before


def test_the_link_in_the_mail_opens_a_verified_page_once(api_app, monkeypatch):
    from otp_helpers import Google, body_text_of
    pid, key = setup_project(api_app)
    google = Google()
    monkeypatch.setattr("requests.post", google)
    from api_helpers import bearer
    resp = api_app.test_client().post("/api/v1/links/send", json={"email": "user@example.com", "purpose": "signup"},
                                      headers=bearer(key))
    assert resp.status_code == 201
    path = LINK_RE.search(body_text_of(google.sent()[-1])).group(1)
    first = api_app.test_client().get(path, headers=BROWSER)
    assert_page(first, 200, "verified")
    assert_page(api_app.test_client().get(path, headers=BROWSER), 409, "used")
    assert row(api_app, resp.get_json()["verification_id"])["status"] == "verified"


# ---- the transaction and the lock --------------------------------------------------------------


def test_no_transaction_or_lock_is_left_after_any_page(api_app):
    pid, _ = setup_project(api_app, sender=False)
    _, ok = add_link(api_app, pid)
    _, used = add_link(api_app, pid, status="verified")
    _, expired = add_link(api_app, pid, status="expired")
    _, pending = add_link(api_app, pid, status="pending")
    for token in (ok, used, expired, pending, generate_link_token(), "A" * 5000, ok):
        browser_click(api_app, token)
        assert idle_in_transaction(api_app) == 0


def test_n_parallel_browser_clicks_give_one_verified_page_and_the_rest_used(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    results, barrier = [None] * N, threading.Barrier(N)

    def call(i):
        client = api_app.test_client()
        barrier.wait()
        try:
            resp = client.get(f"/api/v1/links/verify/{token}", headers=BROWSER)
            results[i] = (resp.status_code, page_key(resp))
        except BaseException as exc:  # shown in the failure message instead of a bare timeout
            results[i] = ("exception", type(exc).__name__)

    threads = [threading.Thread(target=call, args=(i,)) for i in range(N)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert all(r is not None for r in results), "a request did not finish (deadlock or timeout)"
    assert Counter(results) == {(200, "verified"): 1, (409, "used"): N - 1}, results
    assert row(api_app, vid)["status"] == "verified"


def test_parallel_browser_and_program_clicks_still_consume_once(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    results, barrier = [None] * N, threading.Barrier(N)

    def call(i):
        client = api_app.test_client()
        barrier.wait()
        try:
            resp = client.get(f"/api/v1/links/verify/{token}", headers=BROWSER if i % 2 else {})
            results[i] = resp.status_code
        except BaseException as exc:
            results[i] = type(exc).__name__

    threads = [threading.Thread(target=call, args=(i,)) for i in range(N)]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert Counter(results) == {200: 1, 409: N - 1}, results


# ---- failures are an error page, not a verified page -------------------------------------------


def test_a_read_failure_is_an_error_page_and_the_link_stays_usable(api_app, monkeypatch, caplog):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    real = db.session.execute

    def failing(statement, *a, **k):
        if "verifications" in str(statement):
            raise OperationalError("SELECT secret-sql", {"p": "secret-param"}, Exception("secret-driver-text"))
        return real(statement, *a, **k)

    with monkeypatch.context() as patched:
        patched.setattr(db.session, "execute", failing)
        with caplog.at_level(logging.DEBUG):
            resp = browser_click(api_app, token)
    assert_page(resp, 500, "error")
    text = resp.get_data(as_text=True) + caplog.text
    assert "secret" not in text and token not in text and hash_link_token(token) not in text and vid not in text
    assert row(api_app, vid)["status"] == "sent"
    assert_page(browser_click(api_app, token), 200, "verified")


def test_a_failed_consume_write_is_an_error_page_and_the_same_link_works_on_retry(api_app, monkeypatch, caplog):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    real, state = db.session.commit, {"n": 0}

    def failing():
        state["n"] += 1
        if state["n"] == 1:
            raise OperationalError("UPDATE secret-sql", {"p": "secret-param"}, Exception("secret-driver-text"))
        return real()

    monkeypatch.setattr(db.session, "commit", failing)
    with caplog.at_level(logging.DEBUG):
        resp = browser_click(api_app, token)
    assert_page(resp, 500, "error")
    assert "secret" not in resp.get_data(as_text=True) + caplog.text and token not in caplog.text
    stored = row(api_app, vid)
    assert stored["status"] == "sent" and stored["verified_at"] is None
    assert_page(browser_click(api_app, token), 200, "verified")


def test_a_failed_expiry_write_is_an_error_page_not_an_expired_page(api_app, monkeypatch):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    real, state = db.session.commit, {"n": 0}

    def failing():
        state["n"] += 1
        if state["n"] == 1:
            raise OperationalError("UPDATE secret-sql", {}, Exception("secret"))
        return real()

    monkeypatch.setattr(db.session, "commit", failing)
    assert_page(browser_click(api_app, token), 500, "error")
    assert row(api_app, vid)["status"] == "sent"  # unchanged; the next click stores it expired
    assert_page(browser_click(api_app, token), 410, "expired")


# ---- what a page and a log may hold -------------------------------------------------------------


def test_nothing_about_the_token_the_row_or_its_owner_reaches_a_page_a_cookie_or_a_log(api_app, caplog):
    pid, _ = setup_project(api_app, email="owner-secret@example.com", sender=False)
    vid, token = add_link(api_app, pid, recipient="person-secret@example.com", purpose="signup-secret")
    _, used = add_link(api_app, pid, status="verified", recipient="person-secret@example.com", purpose="signup-secret")
    _, expired = add_link(api_app, pid, status="expired")
    _, pending = add_link(api_app, pid, status="pending")
    with caplog.at_level(logging.DEBUG):
        responses = [browser_click(api_app, t) for t in (token, token, used, expired, pending, generate_link_token())]
    assert [r.status_code for r in responses] == [200, 409, 409, 410, 409, 404]
    secrets = (token, used, expired, pending, hash_link_token(token), vid, "person-secret", "owner-secret",
               "signup-secret", BASE.split("//")[1])
    for resp in responses:
        text = resp.get_data(as_text=True) + str(resp.headers)
        for secret in secrets:
            assert secret not in text, secret
        assert resp.headers.getlist("Set-Cookie") == [] and "Vary" not in resp.headers
        assert "<a " not in text and "<form" not in text and "<script" not in text
    for secret in secrets[:5]:
        assert secret not in caplog.text, secret


def test_a_signed_in_browser_cookie_is_neither_read_nor_changed(api_app):
    pid, _ = setup_project(api_app, sender=False)
    vid, token = add_link(api_app, pid)
    client = api_app.test_client()
    register(client, email="other@example.com")
    cookie_before = client.get_cookie("session")
    resp = client.get(f"/api/v1/links/verify/{token}", headers=BROWSER)
    assert_page(resp, 200, "verified")
    assert resp.headers.getlist("Set-Cookie") == []
    assert client.get_cookie("session").value == cookie_before.value  # not touched, and its flashes not consumed
