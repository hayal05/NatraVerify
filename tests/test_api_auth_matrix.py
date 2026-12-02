"""Acceptance matrix for API key authentication (Task 2.3.7).

Runs with CSRF protection ON, as in production, against a real database. Each case
is one way a request can arrive; the table says what must come back.
"""
import re
from datetime import timedelta

import pytest
from flask import g, jsonify

from api_helpers import bearer, code_of, make_key, make_project
from app.api_auth import require_api_key
from app.api_keys import generate_api_key
from app.extensions import db
from app.models import ApiKey

WRITE_METHODS = ["POST", "PUT", "PATCH", "DELETE"]


@pytest.fixture
def app(make_app, clean_db_url):
    """Real database, CSRF enforced, a protected write endpoint to probe."""
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, WTF_CSRF_ENABLED=True)
    with app.app_context():
        upgrade()

    @require_api_key
    def write_probe():
        return jsonify({"project_id": g.project.id}), 201

    app.add_url_rule("/api/v1/_write", endpoint="api.write_probe", view_func=write_probe, methods=WRITE_METHODS)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def keys(app):
    """One of every kind of key."""
    with app.app_context():
        live_gen, live = make_key(make_project(name="Live", email="live@example.com"))
        revoked_gen, _ = make_key(make_project(name="Rev", email="rev@example.com"), status="revoked")
        disabled_gen, _ = make_key(make_project(name="Dis", email="dis@example.com", status="disabled"))
        return {
            "valid": live_gen.plaintext, "revoked": revoked_gen.plaintext,
            "disabled": disabled_gen.plaintext, "unknown": generate_api_key().plaintext,
            "live_id": live.id, "live_project": live.project_id,
        }


def headers_for(case, keys):
    return {
        "no header": {},
        "empty header": {"Authorization": ""},
        "wrong scheme": {"Authorization": "Basic dXNlcjpwYXNz"},
        "bearer without key": {"Authorization": "Bearer"},
        "two tokens": {"Authorization": f"Bearer {keys['valid']} extra"},
        "key without scheme": {"Authorization": keys["valid"]},
        "malformed key": {"Authorization": "Bearer not-a-real-key"},
        "unknown key": bearer(keys["unknown"]),
        "revoked key": bearer(keys["revoked"]),
        "disabled project": bearer(keys["disabled"]),
        "valid key": bearer(keys["valid"]),
        "valid key, lowercase scheme": {"Authorization": f"bearer {keys['valid']}"},
    }[case]


MATRIX = [
    ("no header", 401, "missing_api_key"),
    ("empty header", 401, "missing_api_key"),
    ("wrong scheme", 401, "missing_api_key"),
    ("bearer without key", 401, "missing_api_key"),
    ("two tokens", 401, "missing_api_key"),
    ("key without scheme", 401, "missing_api_key"),
    ("malformed key", 401, "invalid_api_key"),
    ("unknown key", 401, "invalid_api_key"),
    ("revoked key", 401, "key_revoked"),
    ("disabled project", 403, "project_disabled"),
    ("valid key", 200, None),
    ("valid key, lowercase scheme", 200, None),
]


@pytest.mark.parametrize("case,status,code", MATRIX)
def test_get_matrix(app, keys, case, status, code):
    resp = app.test_client().get("/api/v1/project", headers=headers_for(case, keys))
    assert resp.status_code == status, case
    if code:
        assert resp.is_json and code_of(resp) == code
    else:
        assert resp.get_json()["id"] == keys["live_project"]


@pytest.mark.parametrize("method", WRITE_METHODS)
@pytest.mark.parametrize("case,status,code", MATRIX)
def test_write_matrix_with_csrf_enabled(app, keys, method, case, status, code):
    """Same table for writes. The point: a missing CSRF token must never be the reason a
    request fails here (that would be a 400 HTML page), and it must never rescue one either."""
    resp = app.test_client().open(
        "/api/v1/_write", method=method, json={"x": 1}, headers=headers_for(case, keys)
    )
    if code:
        assert resp.status_code == status and code_of(resp) == code
    else:
        assert resp.status_code == 201 and resp.get_json()["project_id"] == keys["live_project"]


def test_csrf_is_still_enforced_on_website_forms_in_the_same_app(app):
    client = app.test_client()
    assert client.post("/login", data={"email": "a@example.com", "password": "x"}).status_code == 400
    assert client.post("/register", data={"email": "a@example.com", "password": "x" * 12,
                                          "confirm_password": "x" * 12}).status_code == 400


def test_a_valid_key_does_not_open_website_pages(app, keys):
    client = app.test_client()
    resp = client.get("/dashboard", headers=bearer(keys["valid"]))
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_last_used_at_is_updated_by_a_valid_request_only(app, keys):
    client = app.test_client()
    for case in ("no header", "malformed key", "unknown key", "revoked key", "disabled project"):
        client.get("/api/v1/project", headers=headers_for(case, keys))
    with app.app_context():
        assert db.session.query(ApiKey).filter(ApiKey.last_used_at.isnot(None)).count() == 0
    client.get("/api/v1/project", headers=headers_for("valid key", keys))
    with app.app_context():
        used = db.session.query(ApiKey).filter(ApiKey.last_used_at.isnot(None)).all()
        assert [k.id for k in used] == [keys["live_id"]]


def test_last_used_at_is_throttled_across_a_burst_of_writes(app, keys):
    client = app.test_client()
    client.post("/api/v1/_write", json={}, headers=bearer(keys["valid"]))
    with app.app_context():
        first = db.session.get(ApiKey, keys["live_id"]).last_used_at
    for _ in range(5):
        client.post("/api/v1/_write", json={}, headers=bearer(keys["valid"]))
    with app.app_context():
        assert db.session.get(ApiKey, keys["live_id"]).last_used_at == first


def test_every_failure_has_the_standard_error_shape(app, keys):
    client = app.test_client()
    for case, status, code in MATRIX:
        if not code:
            continue
        body = client.get("/api/v1/project", headers=headers_for(case, keys)).get_json()
        assert list(body) == ["error"] and sorted(body["error"]) == ["code", "message"], case


def test_no_response_in_the_matrix_sets_a_cookie_or_leaks_a_key(app, keys):
    client = app.test_client()
    secrets = [keys[k].rsplit("_", 1)[1] for k in ("valid", "revoked", "disabled", "unknown")]
    for case, _, _ in MATRIX:
        resp = client.get("/api/v1/project", headers=headers_for(case, keys))
        assert resp.headers.getlist("Set-Cookie") == [], case
        text = resp.get_data(as_text=True)
        assert not any(s in text for s in secrets), case


def test_key_is_never_accepted_from_the_url_body_or_cookie(app, keys):
    """Only the Authorization header counts."""
    client = app.test_client()
    key = keys["valid"]
    assert code_of(client.get(f"/api/v1/project?api_key={key}")) == "missing_api_key"
    assert code_of(client.post("/api/v1/_write", json={"api_key": key})) == "missing_api_key"
    client.set_cookie("api_key", key)
    assert code_of(client.get("/api/v1/project")) == "missing_api_key"
    assert code_of(client.get("/api/v1/project", headers={"X-API-Key": key})) == "missing_api_key"


# ---- Guard for every future endpoint ---------------------------------------------------------


# The only /api/v1 views that are open without an API key, each because the caller is not the
# customer's program but a person following a mailed link, and the token in the path is the
# credential (Task 4.4.4). A view must be listed here AND mark itself ``public_by_token``; adding
# one is a security decision, so it is done by editing this set, in review.
PUBLIC_BY_TOKEN = {"/api/v1/links/verify/<token>"}


def test_every_api_endpoint_requires_a_key(app):
    """Add an /api/v1 route without @require_api_key and this fails (except the listed token route)."""
    api_rules = [r for r in app.url_map.iter_rules() if r.rule.startswith("/api/v1")]
    assert api_rules, "no API routes found"
    unprotected = [
        r.rule for r in api_rules
        if not getattr(app.view_functions[r.endpoint], "requires_api_key", False)
    ]
    assert set(unprotected) == PUBLIC_BY_TOKEN
    for rule in api_rules:
        view = app.view_functions[rule.endpoint]
        # a public view says so, and a keyed view does not also claim to be public
        assert getattr(view, "public_by_token", False) == (rule.rule in PUBLIC_BY_TOKEN), rule.rule


def test_every_api_route_rejects_a_keyless_request_with_json(app):
    client = app.test_client()
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/v1") or "<" in rule.rule:
            continue
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            resp = client.open(rule.rule, method=method)
            assert resp.status_code == 401 and code_of(resp) == "missing_api_key", (method, rule.rule)
