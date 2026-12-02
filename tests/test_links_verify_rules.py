"""Task 4.4.4, the part that needs no database: ``GET /api/v1/links/verify/<token>``.

* ``link_state_problem`` is a pure rule; its whole decision table is checked here.
* The route is wired as documented: GET only, the path the mailed link uses (``VERIFY_PATH``), the
  one ``/api/v1`` view that is open without an API key and says so (``public_by_token``).
* The route's flow (what it asks for, what it answers, what it writes) is checked with the three
  database functions it calls replaced by recorders, so each answer can be forced exactly. The
  real queries, the row lock and the races are in ``tests/test_links_verify.py`` (PostgreSQL).
"""
import logging
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from flask import url_for

from app import api, links, verifications
from app.api_errors import ERROR_CODES
from app.extensions import db

TOKEN = "A" * 43
URL = f"/api/v1/links/verify/{TOKEN}"
NOW = datetime(2030, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
PRIVATE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def row(status="sent", expires_at=NOW + timedelta(minutes=30), **over):
    return SimpleNamespace(id="ver_" + "b" * 24, status=status, expires_at=expires_at, verified_at=None,
                           recipient="user@example.com", purpose="signup", **over)


# ---- the rule -----------------------------------------------------------------------------------


@pytest.mark.parametrize("status,delta,expected", [
    ("sent", timedelta(seconds=1), None),
    ("sent", timedelta(0), "expired"),               # the expiry instant itself is too late
    ("sent", timedelta(seconds=-1), "expired"),
    ("verified", timedelta(minutes=5), "already_verified"),
    ("verified", timedelta(minutes=-5), "already_verified"),  # used beats expired
    ("expired", timedelta(minutes=5), "expired"),
    ("expired", timedelta(minutes=-5), "expired"),
    ("pending", timedelta(minutes=5), "not_sent"),
    ("pending", timedelta(minutes=-5), "not_sent"),   # the clock never expires a pending row
    ("failed", timedelta(minutes=5), "not_sent"),
    ("failed", timedelta(minutes=-5), "not_sent"),    # a failed row keeps its reason
    ("locked", timedelta(minutes=5), "not_sent"),     # links are never locked; never "too_many_attempts"
    ("something-else", timedelta(minutes=5), "not_sent"),
])
def test_link_state_problem_table(status, delta, expected):
    assert verifications.link_state_problem(row(status, NOW + delta), NOW) == expected


def test_the_rule_changes_nothing_and_asks_nothing(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("the rule touched the database")

    monkeypatch.setattr(db.session, "execute", boom)
    monkeypatch.setattr(db.session, "commit", boom)
    item = row()
    verifications.link_state_problem(item, NOW)
    assert (item.status, item.verified_at) == ("sent", None)


def test_every_answer_of_the_rule_is_a_registered_error_code():
    for status in ("sent", "verified", "expired", "pending", "failed", "locked"):
        for delta in (timedelta(minutes=1), timedelta(minutes=-1)):
            problem = verifications.link_state_problem(row(status, NOW + delta), NOW)
            assert problem is None or problem in ERROR_CODES


# ---- wiring -------------------------------------------------------------------------------------


def test_the_route_is_get_only_and_has_the_path_the_mailed_link_uses(make_app):
    app = make_app()
    rules = [r for r in app.url_map.iter_rules() if r.endpoint == "api.links_verify"]
    assert len(rules) == 1
    assert rules[0].methods == {"GET", "HEAD", "OPTIONS"}  # HEAD and OPTIONS are added by Flask
    with app.test_request_context():
        assert url_for("api.links_verify", token=TOKEN) == links.VERIFY_PATH + TOKEN
    link = links.build_verify_link("https://evaas.example.com", TOKEN)
    assert link.endswith(rules[0].rule.replace("<token>", TOKEN))


def test_it_is_the_one_documented_api_view_without_a_key(make_app):
    app = make_app()
    open_views = [r.endpoint for r in app.url_map.iter_rules()
                  if r.rule.startswith("/api/v1")
                  and not getattr(app.view_functions[r.endpoint], "requires_api_key", False)]
    assert open_views == ["api.links_verify"]
    assert app.view_functions["api.links_verify"].public_by_token is True


def test_the_messages_are_about_the_link_and_cover_every_answer():
    assert set(api.LINK_VERIFY_MESSAGES) == {
        "not_found", "already_verified", "expired", "not_sent", "method_not_allowed"}
    for text in api.LINK_VERIFY_MESSAGES.values():
        assert "link" in text and "code" not in text.lower() and "http" not in text.lower()
    assert len(set(api.LINK_VERIFY_MESSAGES.values())) == len(api.LINK_VERIFY_MESSAGES)


# ---- the route's flow, database functions replaced ---------------------------------------------


class Recorder:
    """Stands in for the three database functions the route calls."""

    def __init__(self, monkeypatch, item, now=NOW):
        self.item, self.reads, self.verified, self.expired = item, [], [], []
        monkeypatch.setattr(api, "get_link_verification", self.get)
        monkeypatch.setattr(api, "mark_verified", self.mark_verified)
        monkeypatch.setattr(api, "mark_expired", self.mark_expired)
        monkeypatch.setattr(api, "utcnow", lambda: now)

    def get(self, token, **kw):
        self.reads.append((token, kw))
        return self.item

    def mark_verified(self, verification):
        self.verified.append(verification)
        verification.status, verification.verified_at = "verified", NOW
        return NOW

    def mark_expired(self, verification):
        self.expired.append(verification)
        verification.status = "expired"


@pytest.fixture
def client(make_app):
    return make_app().test_client()


def assert_private(resp):
    for name, value in PRIVATE.items():
        assert resp.headers[name] == value, name
    assert resp.headers.getlist("Set-Cookie") == []


def test_a_sent_link_in_time_is_verified(client, monkeypatch):
    rec = Recorder(monkeypatch, row())
    resp = client.get(URL)
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "verified", "verified_at": "2030-01-01T12:00:00Z"}
    assert rec.reads == [(TOKEN, {"lock": True})]  # the row is read under the lock
    assert rec.verified == [rec.item] and rec.expired == []
    assert_private(resp)
    text = resp.get_data(as_text=True)
    assert rec.item.id not in text and "user@example.com" not in text and "signup" not in text


def test_no_api_key_cookie_or_header_is_needed_or_used(client, monkeypatch):
    for headers in ({}, {"Authorization": "Bearer evaas_live_aaaaaaaa_" + "x" * 40}, {"Authorization": "junk"}):
        Recorder(monkeypatch, row())
        assert client.get(URL, headers=headers).status_code == 200, headers
    client.set_cookie("session", "x")
    client.set_cookie("api_key", "y")
    Recorder(monkeypatch, row())
    assert client.get(URL).status_code == 200


def test_an_unknown_link_is_404_and_writes_nothing(client, monkeypatch):
    rec = Recorder(monkeypatch, None)
    resp = client.get(URL)
    assert resp.status_code == 404 and resp.get_json()["error"] == {
        "code": "not_found", "message": api.LINK_VERIFY_MESSAGES["not_found"]}
    assert rec.verified == [] and rec.expired == []
    assert_private(resp)


@pytest.mark.parametrize("status,delta,http,code", [
    ("verified", timedelta(minutes=5), 409, "already_verified"),
    ("pending", timedelta(minutes=5), 409, "not_sent"),
    ("failed", timedelta(minutes=-5), 409, "not_sent"),
    ("expired", timedelta(minutes=5), 410, "expired"),
])
def test_refused_states_answer_their_code_and_write_nothing(client, monkeypatch, status, delta, http, code):
    rec = Recorder(monkeypatch, row(status, NOW + delta))
    resp = client.get(URL)
    assert (resp.status_code, resp.get_json()["error"]["code"]) == (http, code)
    assert resp.get_json()["error"]["message"] == api.LINK_VERIFY_MESSAGES[code]
    assert rec.verified == []
    assert rec.item.status == status  # (a row already ``expired`` may be passed to ``mark_expired``, which ignores it)
    assert_private(resp)


def test_mark_expired_writes_only_a_sent_row(monkeypatch):
    commits = []
    monkeypatch.setattr(db.session, "commit", lambda: commits.append(1))
    for status in ("expired", "verified", "pending", "failed"):
        item = row(status)
        verifications.mark_expired(item)
        assert item.status == status
    assert commits == []
    item = row("sent")
    verifications.mark_expired(item)
    assert item.status == "expired" and commits == [1]


def test_a_sent_link_past_its_time_is_stored_expired_and_not_verified(client, monkeypatch):
    rec = Recorder(monkeypatch, row(expires_at=NOW - timedelta(seconds=1)))
    resp = client.get(URL)
    assert (resp.status_code, resp.get_json()["error"]["code"]) == (410, "expired")
    assert rec.expired == [rec.item] and rec.verified == [] and rec.item.status == "expired"
    assert_private(resp)


def test_the_expiry_instant_is_too_late(client, monkeypatch):
    rec = Recorder(monkeypatch, row(expires_at=NOW))
    assert client.get(URL).status_code == 410 and rec.verified == []
    rec = Recorder(monkeypatch, row(expires_at=NOW + timedelta(microseconds=1)))
    assert client.get(URL).status_code == 200 and rec.verified == [rec.item]


def test_head_is_refused_before_any_lookup_and_the_link_still_works(client, monkeypatch):
    rec = Recorder(monkeypatch, row())
    resp = client.head(URL)
    assert resp.status_code == 405 and resp.headers["Allow"] == "GET"
    assert rec.reads == [] and rec.verified == []
    assert_private(resp)
    assert client.get(URL).status_code == 200


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_other_methods_are_refused_and_use_nothing_up(client, monkeypatch, method):
    rec = Recorder(monkeypatch, row())
    assert client.open(URL, method=method).status_code == 405
    assert rec.reads == [] and rec.verified == []


def test_a_read_failure_is_a_plain_private_500(client, monkeypatch, caplog):
    def failing(token, **kw):
        raise verifications.VerificationReadError()

    monkeypatch.setattr(api, "get_link_verification", failing)
    with caplog.at_level(logging.DEBUG):
        resp = client.get(URL)
    assert resp.status_code == 500 and resp.get_json()["error"]["code"] == "internal_error"
    assert TOKEN not in resp.get_data(as_text=True) + caplog.text
    assert_private(resp)


def test_a_write_failure_is_a_plain_private_500(client, monkeypatch):
    Recorder(monkeypatch, row())

    def failing(verification):
        raise verifications.VerificationStoreError()

    monkeypatch.setattr(api, "mark_verified", failing)
    resp = client.get(URL)
    assert resp.status_code == 500 and resp.get_json()["error"]["code"] == "internal_error"
    assert_private(resp)

    Recorder(monkeypatch, row(expires_at=NOW - timedelta(minutes=1)))
    monkeypatch.setattr(api, "mark_expired", failing)
    resp = client.get(URL)
    assert resp.status_code == 500 and resp.get_json()["error"]["code"] == "internal_error"
    assert_private(resp)


def test_the_transaction_is_ended_on_every_exit(client, monkeypatch):
    ended = []
    monkeypatch.setattr(db.session, "rollback", lambda: ended.append(1))
    for item in (row(), None, row("verified"), row(expires_at=NOW - timedelta(minutes=1))):
        Recorder(monkeypatch, item)
        client.get(URL)
    assert len(ended) == 4


def test_the_token_never_reaches_an_answer_or_a_log(client, monkeypatch, caplog):
    with caplog.at_level(logging.DEBUG):
        for item in (row(), None, row("verified"), row("pending"), row(expires_at=NOW - timedelta(minutes=1))):
            Recorder(monkeypatch, item)
            resp = client.get(URL)
            assert TOKEN not in resp.get_data(as_text=True)
            assert all(TOKEN not in value for value in resp.headers.values())
    assert TOKEN not in caplog.text and links.hash_link_token(TOKEN) not in caplog.text


# ---- the real lookup function, without a database ----------------------------------------------

MALFORMED = ["A" * 42, "A" * 44, "A" * 42 + "!", "A" * 42 + "é", "A" * 5000, "ab", "ver_" + "a" * 24,
             "ab" * 32, "A" * 42 + "%0A", "A" * 42 + "%20", "%00" * 43]


@pytest.mark.parametrize("bad", MALFORMED)
def test_a_malformed_token_is_answered_without_any_query(client, monkeypatch, bad):
    def boom(*a, **k):
        raise AssertionError("the database was queried for a malformed token")

    monkeypatch.setattr(db.session, "execute", boom)
    resp = client.get(f"/api/v1/links/verify/{bad}")
    assert resp.status_code == 404 and resp.get_json()["error"]["code"] == "not_found"
    assert resp.get_json()["error"]["message"] == api.LINK_VERIFY_MESSAGES["not_found"]
    assert_private(resp)


def test_get_link_verification_ignores_non_strings_without_a_query(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("the database was queried")

    monkeypatch.setattr(db.session, "execute", boom)
    for value in (None, 123, b"A" * 43, ["A" * 43], "", " " + "A" * 42):
        assert verifications.get_link_verification(value, lock=True) is None
