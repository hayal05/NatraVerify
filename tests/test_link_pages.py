"""Task 4.4.5, the part that needs no database: the result pages of a clicked verification link.

* ``wants_html`` decides who gets a page (browsers) and who keeps the JSON of 4.4.4 (programs).
* The page table covers every answer the route can give, and the texts are safe to show a stranger.
* The template is standalone (no session, no flash, no script, no form, no link out).
* The route's flow, with the database functions replaced (as in ``test_links_verify_rules.py``):
  each outcome gives its page with the status of its JSON answer and the private headers, the page
  never changes what happens to the link, and nothing about the link or its owner is on the page.
  The real queries, the lock and the races are in ``tests/test_links_verify_pages.py`` (PostgreSQL).
"""
import logging
import re
from datetime import timedelta

import pytest
from werkzeug.datastructures import MIMEAccept
from werkzeug.http import parse_accept_header

from app import api, link_pages
from app.api_errors import ERROR_CODES
from app.verifications import VerificationReadError, VerificationStoreError
from test_links_verify_rules import NOW, PRIVATE, TOKEN, URL, Recorder, row

BROWSER = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"}
JSON_ACCEPT = {"Accept": "application/json"}


def accept(value):
    return parse_accept_header(value, MIMEAccept)


# ---- who gets a page ---------------------------------------------------------------------------


@pytest.mark.parametrize("header,expected", [
    (BROWSER["Accept"], True),                                             # Chrome, Firefox, Safari: a link click
    ("text/html", True),
    ("text/html, application/json;q=0.5", True),
    ("text/*", True),
    ("application/xhtml+xml,text/html;q=0.9,*/*;q=0.8", True),
    ("text/html,*/*;q=0.8", True),
    ("*/*", False),                                                        # curl, requests, most HTTP libraries
    ("", False),
    ("application/json", False),
    ("application/json, text/html", False),                                # a tie goes to JSON
    ("application/json, text/html;q=0.9", False),
    ("text/html;q=0", False),                                              # an explicit refusal
    ("text/html;q=0, */*", False),
    ("application/xhtml+xml", False),
    ("image/png", False),
    ("garbage", False),
])
def test_only_a_client_that_prefers_html_gets_a_page(header, expected):
    assert link_pages.wants_html(accept(header)) is expected


def test_a_request_without_an_accept_header_is_not_a_page_request():
    assert link_pages.wants_html(accept(None)) is False


# ---- the table ----------------------------------------------------------------------------------


def test_every_answer_of_the_route_has_a_page_except_head():
    answered = (set(api.LINK_VERIFY_MESSAGES) - {"method_not_allowed"}) | {"verified", "internal_error"}
    assert set(link_pages.LINK_PAGES) == answered
    for code in set(link_pages.LINK_PAGES) - {"verified"}:
        assert code in ERROR_CODES


def test_there_are_four_pages_plus_one_for_our_own_faults():
    keys = {page.key for page in link_pages.LINK_PAGES.values()}
    assert keys == {"verified", "used", "expired", "invalid", "error"}


def test_an_unknown_link_and_a_link_never_delivered_share_one_page():
    pages = link_pages.LINK_PAGES
    assert pages["not_found"] is pages["not_sent"]
    assert len({id(pages[code]) for code in ("not_found", "already_verified", "expired", "verified", "internal_error")}) == 5


def test_the_texts_are_distinct_fixed_and_safe_to_show_a_stranger():
    pages = {page.key: page for page in link_pages.LINK_PAGES.values()}
    texts = [(p.heading, p.message, p.hint, p.title) for p in pages.values()]
    assert len({t[0] for t in texts}) == len(texts) and len({t[1] for t in texts}) == len(texts)
    for page in pages.values():
        for text in (page.title, page.heading, page.message, page.hint):
            assert text and len(text) <= 120
            assert not re.search(r"https?:|token|secret|password|api key|project|{|}|<|>|&|\bcode\b|\bsql\b",
                                 text, re.IGNORECASE), text
        assert page.tone in ("ok", "warn", "err")
    # An unusable link tells the person the next step and nothing about why.
    invalid = " ".join((pages["invalid"].heading, pages["invalid"].message, pages["invalid"].hint)).lower()
    for word in ("expired", "used", "disabled", "sent", "deliver", "pending", "failed", "account", "exist"):
        assert word not in invalid, word
    assert "expired" in pages["expired"].heading.lower() and "used" in pages["used"].heading.lower()


# ---- the template -------------------------------------------------------------------------------


def render(app, page):
    with app.test_request_context("/api/v1/links/verify/" + TOKEN):
        from flask import render_template
        return render_template("links/result.html", page=page)


@pytest.mark.parametrize("page", sorted({id(p): p for p in link_pages.LINK_PAGES.values()}.values(), key=lambda p: p.key),
                         ids=lambda p: p.key)
def test_every_page_renders_one_message_and_nothing_that_could_carry_the_token(make_app, page):
    html = render(make_app(), page)
    assert html.startswith("<!doctype html>") and '<html lang="en">' in html
    assert page.heading in html and page.message in html and page.hint in html
    assert f'data-result="{page.key}"' in html and f"link-result-{page.tone}" in html
    assert 'name="robots" content="noindex, nofollow"' in html and 'name="referrer" content="no-referrer"' in html
    for forbidden in ("<form", "<script", "<img", "<a ", "<iframe", "<button", "<input", "onclick", "javascript:", TOKEN):
        assert forbidden not in html, forbidden
    assert len(re.findall(r"<link\b", html)) == 1 and 'rel="stylesheet"' in html
    assert html.count("<h1>") == 1


def test_the_template_is_standalone_and_never_reads_the_session():
    source = open(link_pages.__file__.replace("link_pages.py", "templates/links/result.html"), encoding="utf-8").read()
    # (comments are stripped first: the file explains in a comment what it does not do)
    code = re.sub(r"{#.*?#}", "", source, flags=re.S)
    for forbidden in ("extends", "_flashes", "get_flashed", "session", "g.get", "current_user", "request.", "csrf"):
        assert forbidden not in code, forbidden


def test_page_text_is_escaped_not_trusted(make_app):
    evil = link_pages.LinkPage("invalid", "err", "<b>t</b>", "<script>alert(1)</script>", "a & b", "<i>x</i>")
    html = render(make_app(), evil)
    assert "<script>" not in html and "&lt;script&gt;" in html and "&amp;" in html and "<i>" not in html


def test_the_stylesheet_has_a_rule_for_every_tone():
    css = open(link_pages.__file__.replace("link_pages.py", "static/css/app.css"), encoding="utf-8").read()
    for tone in {p.tone for p in link_pages.LINK_PAGES.values()}:
        assert f".link-result-{tone}" in css


# ---- page_response ------------------------------------------------------------------------------


def test_page_response_has_the_status_the_private_headers_and_no_cookie(make_app):
    app = make_app()
    for code, status in (("verified", 200), ("already_verified", 409), ("expired", 410), ("not_found", 404),
                         ("not_sent", 409), ("internal_error", 500)):
        with app.test_request_context(URL):
            resp = link_pages.page_response(code, status)
        assert resp.status_code == status and resp.mimetype == "text/html" and resp.headers["Content-Type"] == "text/html; charset=utf-8"
        for name, value in PRIVATE.items():
            assert resp.headers[name] == value
        assert resp.headers.getlist("Set-Cookie") == [] and "Vary" not in resp.headers


def test_a_broken_template_still_gives_a_plain_page_with_the_same_status_and_headers(make_app, monkeypatch):
    app = make_app()

    def broken(*a, **k):
        raise RuntimeError("template exploded: secret")

    monkeypatch.setattr(link_pages, "render_template", broken)
    with app.test_request_context(URL):
        resp = link_pages.page_response("verified", 200)
    text = resp.get_data(as_text=True)
    assert resp.status_code == 200 and "Email verified" in text and "secret" not in text and "exploded" not in text
    assert resp.headers["Cache-Control"] == "no-store" and resp.headers["Referrer-Policy"] == "no-referrer"
    assert "<script" not in text and "<a " not in text and "noindex" in text


# ---- the route: a page for a browser, the same JSON for a program ------------------------------


@pytest.fixture
def client(make_app):
    return make_app().test_client()


def assert_private(resp):
    for name, value in PRIVATE.items():
        assert resp.headers[name] == value, name
    assert resp.headers.getlist("Set-Cookie") == [] and "Vary" not in resp.headers


OUTCOMES = [
    # (what the stored row is, http status, JSON code or "verified", page key)
    (lambda: row(), 200, "verified", "verified"),
    (lambda: row("verified", NOW + timedelta(minutes=5)), 409, "already_verified", "used"),
    (lambda: row("expired", NOW + timedelta(minutes=5)), 410, "expired", "expired"),
    (lambda: row(expires_at=NOW - timedelta(seconds=1)), 410, "expired", "expired"),
    (lambda: row("pending", NOW + timedelta(minutes=5)), 409, "not_sent", "invalid"),
    (lambda: row("failed", NOW + timedelta(minutes=5)), 409, "not_sent", "invalid"),
    (lambda: row("locked", NOW + timedelta(minutes=5)), 409, "not_sent", "invalid"),
    (lambda: None, 404, "not_found", "invalid"),
]


@pytest.mark.parametrize("make_row,http,code,page_key", OUTCOMES)
def test_a_browser_gets_the_page_of_the_outcome_with_the_status_of_the_json(client, monkeypatch, make_row, http, code, page_key):
    item = make_row()
    rec = Recorder(monkeypatch, item)
    resp = client.get(URL, headers=BROWSER)
    assert resp.status_code == http and resp.mimetype == "text/html"
    html = resp.get_data(as_text=True)
    assert f'data-result="{page_key}"' in html
    assert link_pages.LINK_PAGES[code].heading in html
    assert_private(resp)
    assert rec.reads == [(TOKEN, {"lock": True})]
    assert len(rec.verified) == (1 if code == "verified" else 0)


@pytest.mark.parametrize("make_row,http,code,page_key", OUTCOMES)
def test_what_the_client_asks_for_never_changes_what_happens_to_the_link(client, monkeypatch, make_row, http, code, page_key):
    effects = []
    for headers in ({}, BROWSER, JSON_ACCEPT, {"Accept": "*/*"}, {"Accept": "text/html;q=0"}):
        item = make_row()
        rec = Recorder(monkeypatch, item)
        resp = client.get(URL, headers=headers)
        assert resp.status_code == http, headers
        effects.append((len(rec.verified), len(rec.expired), None if item is None else item.status, rec.reads))
    assert len(set(map(repr, effects))) == 1, effects


@pytest.mark.parametrize("headers", [{}, JSON_ACCEPT, {"Accept": "*/*"}, {"Accept": "text/html;q=0"}, {"Accept": "application/json, text/html"}])
def test_a_program_keeps_the_json(client, monkeypatch, headers):
    Recorder(monkeypatch, row())
    ok = client.get(URL, headers=headers)
    assert ok.status_code == 200 and ok.mimetype == "application/json"
    assert ok.get_json() == {"status": "verified", "verified_at": "2030-01-01T12:00:00Z"}
    Recorder(monkeypatch, None)
    bad = client.get(URL, headers=headers)
    assert bad.status_code == 404 and bad.get_json()["error"]["code"] == "not_found"
    assert_private(ok)
    assert_private(bad)


def test_an_unknown_link_and_a_link_never_delivered_have_the_same_page_body(client, monkeypatch):
    Recorder(monkeypatch, None)
    unknown = client.get(URL, headers=BROWSER)
    Recorder(monkeypatch, row("pending"))
    pending = client.get(URL, headers=BROWSER)
    assert unknown.get_data() == pending.get_data()
    assert (unknown.status_code, pending.status_code) == (404, 409)  # a program still sees the difference


def test_a_malformed_token_gets_the_invalid_page_without_a_query(client, monkeypatch):
    reads = []

    def read(token, **kw):
        reads.append(token)
        return None

    monkeypatch.setattr(api, "get_link_verification", read)
    for bad in ("A" * 42, "A" * 44, "A" * 42 + "!", "A" * 5000, "ver_" + "a" * 24, "%20" * 20):
        resp = client.get(f"/api/v1/links/verify/{bad}", headers=BROWSER)
        assert resp.status_code == 404 and 'data-result="invalid"' in resp.get_data(as_text=True), bad[:10]
        assert_private(resp)
    # (the real ``get_link_verification`` refuses these before any query; the recorder only proves the page)


def test_nothing_about_the_link_its_owner_or_the_token_is_on_any_page(client, monkeypatch, caplog):
    for make_row, *_ in OUTCOMES:
        item = make_row()
        Recorder(monkeypatch, item)
        with caplog.at_level(logging.DEBUG):
            resp = client.get(URL, headers=BROWSER)
        html = resp.get_data(as_text=True)
        for secret in (TOKEN, "user@example.com", "signup", "ver_" + "b" * 24, "evaas.example.com", "2030"):
            assert secret not in html, secret
        assert "<a " not in html and "<form" not in html
    assert TOKEN not in caplog.text


def test_cookies_headers_and_keys_change_nothing_and_no_session_is_read_or_written(client, monkeypatch):
    client.set_cookie("session", "x")
    client.set_cookie("api_key", "y")
    for headers in ({}, {"Authorization": "Bearer evaas_live_aaaaaaaa_" + "x" * 40}, {"Authorization": "junk"}):
        Recorder(monkeypatch, row())
        resp = client.get(URL, headers={**BROWSER, **headers})
        assert resp.status_code == 200 and 'data-result="verified"' in resp.get_data(as_text=True)
        assert_private(resp)


def test_head_is_still_refused_whatever_the_client_prefers(client, monkeypatch):
    rec = Recorder(monkeypatch, row())
    resp = client.head(URL, headers=BROWSER)
    assert resp.status_code == 405 and resp.headers["Allow"] == "GET"
    assert rec.reads == [] and rec.verified == []
    assert_private(resp)


def test_a_failed_read_is_a_500_page_and_a_500_json_for_a_program(client, monkeypatch, caplog):
    def failing(token, **kw):
        raise VerificationReadError()

    monkeypatch.setattr(api, "get_link_verification", failing)
    with caplog.at_level(logging.DEBUG):
        page = client.get(URL, headers=BROWSER)
        data = client.get(URL, headers=JSON_ACCEPT)
    assert page.status_code == 500 and 'data-result="error"' in page.get_data(as_text=True)
    assert data.status_code == 500 and data.get_json()["error"]["code"] == "internal_error"
    assert_private(page)
    assert_private(data)
    assert TOKEN not in page.get_data(as_text=True) + caplog.text


def test_a_failed_write_is_a_500_page_and_the_link_is_not_reported_verified(client, monkeypatch):
    rec = Recorder(monkeypatch, row())

    def failing(verification):
        raise VerificationStoreError()

    monkeypatch.setattr(api, "mark_verified", failing)
    resp = client.get(URL, headers=BROWSER)
    html = resp.get_data(as_text=True)
    assert resp.status_code == 500 and 'data-result="error"' in html and 'data-result="verified"' not in html
    assert rec.item.status == "sent"
    assert_private(resp)


def test_a_failed_expiry_write_is_a_500_page_not_an_expired_page(client, monkeypatch):
    Recorder(monkeypatch, row(expires_at=NOW - timedelta(seconds=1)))

    def failing(verification):
        raise VerificationStoreError()

    monkeypatch.setattr(api, "mark_expired", failing)
    resp = client.get(URL, headers=BROWSER)
    assert resp.status_code == 500 and 'data-result="error"' in resp.get_data(as_text=True)
    assert_private(resp)


def test_the_transaction_is_ended_after_a_page_as_after_json(client, monkeypatch):
    calls = []
    monkeypatch.setattr(api.db.session, "rollback", lambda: calls.append(1))
    for make_row, *_ in OUTCOMES:
        calls.clear()
        Recorder(monkeypatch, make_row())
        client.get(URL, headers=BROWSER)
        assert calls == [1]
