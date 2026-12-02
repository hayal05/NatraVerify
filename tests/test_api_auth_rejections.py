"""Consistent rejections (Task 2.3.4): revoked key, disabled project, deactivated owner.

Every failure has the same shape, the same headers, and a body that names only its
code and a fixed message: no ids, names, prefixes, or hints about other rows.
"""
import json

import pytest

from app.api_errors import ERROR_CODES
from app.api_keys import generate_api_key
from app.extensions import db
from app.models import Project, User

from api_helpers import bearer, code_of, make_key, make_project, with_auth_probe


@pytest.fixture
def auth_app(migrated_app):
    return with_auth_probe(migrated_app)


def _failures(app):
    """One response per way of failing, plus the secrets that must never leak."""
    with app.app_context():
        revoked_gen, revoked_row = make_key(make_project(name="Revoked Shop", email="a@example.com"), status="revoked")
        disabled_project = make_project(name="Disabled Shop", email="b@example.com", status="disabled")
        disabled_gen, disabled_row = make_key(disabled_project)
        owner_project = make_project(name="Ownerless Shop", email="c@example.com")
        owner_gen, owner_row = make_key(owner_project)
        db.session.query(User).filter_by(email="c@example.com").one().is_active = False
        db.session.commit()
        sensitive = [
            "Revoked Shop", "Disabled Shop", "Ownerless Shop",
            "a@example.com", "b@example.com", "c@example.com",
            revoked_gen.key_hash, disabled_gen.key_hash, owner_gen.key_hash,
            revoked_gen.prefix, disabled_gen.prefix, owner_gen.prefix,
        ]
    client = app.test_client()
    cases = {
        "missing": client.get("/api/v1/_whoami"),
        "unknown": client.get("/api/v1/_whoami", headers=bearer(generate_api_key().plaintext)),
        "revoked": client.get("/api/v1/_whoami", headers=bearer(revoked_gen.plaintext)),
        "disabled": client.get("/api/v1/_whoami", headers=bearer(disabled_gen.plaintext)),
        "owner_inactive": client.get("/api/v1/_whoami", headers=bearer(owner_gen.plaintext)),
    }
    return cases, sensitive


def test_status_and_code_for_each_failure(auth_app):
    cases, _ = _failures(auth_app)
    got = {name: (r.status_code, code_of(r)) for name, r in cases.items()}
    assert got == {
        "missing": (401, "missing_api_key"),
        "unknown": (401, "invalid_api_key"),
        "revoked": (401, "key_revoked"),
        "disabled": (403, "project_disabled"),
        "owner_inactive": (403, "project_disabled"),
    }


def test_every_failure_has_the_standard_json_shape(auth_app):
    cases, _ = _failures(auth_app)
    for name, resp in cases.items():
        assert resp.is_json and resp.mimetype == "application/json", name
        body = resp.get_json()
        assert list(body) == ["error"] and sorted(body["error"]) == ["code", "message"], name
        assert body["error"]["code"] in ERROR_CODES, name
        assert body["error"]["message"] == ERROR_CODES[body["error"]["code"]][1], name  # fixed text only


def test_messages_are_fixed_per_code_not_per_request(auth_app):
    cases, _ = _failures(auth_app)
    # Two different disabled causes give the same response byte for byte.
    assert cases["disabled"].get_data() == cases["owner_inactive"].get_data()


def test_401_responses_ask_for_a_bearer_key_and_all_failures_are_uncacheable(auth_app):
    cases, _ = _failures(auth_app)
    for name, resp in cases.items():
        assert resp.headers["Cache-Control"] == "no-store", name
        if resp.status_code == 401:
            assert resp.headers["WWW-Authenticate"].startswith("Bearer"), name
        else:
            assert "WWW-Authenticate" not in resp.headers, name


def test_failures_reveal_no_ids_names_emails_prefixes_or_hashes(auth_app):
    cases, sensitive = _failures(auth_app)
    for name, resp in cases.items():
        text = resp.get_data(as_text=True) + json.dumps(dict(resp.headers))
        for secret in sensitive:
            assert secret not in text, (name, secret)


def test_failures_set_no_cookie(auth_app):
    cases, _ = _failures(auth_app)
    for resp in cases.values():
        assert resp.headers.getlist("Set-Cookie") == []


def test_a_revoked_key_gets_the_same_answer_every_time(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project(), status="revoked")
    client = auth_app.test_client()
    first = client.get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    for _ in range(3):
        again = client.get("/api/v1/_whoami", headers=bearer(gen.plaintext))
        assert (again.status_code, again.get_data()) == (first.status_code, first.get_data())


def test_rejections_apply_to_every_method(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project(status="disabled"))
    client = auth_app.test_client()
    assert client.post("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 403
    assert client.post("/api/v1/_whoami").status_code == 401


def test_reactivating_the_owner_restores_access(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project(email="own@example.com"))
        user = db.session.query(User).filter_by(email="own@example.com").one()
        user.is_active = False
        db.session.commit()
    client = auth_app.test_client()
    assert client.get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 403
    with auth_app.app_context():
        db.session.query(User).filter_by(email="own@example.com").one().is_active = True
        db.session.commit()
    assert client.get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 200


def test_disabling_a_project_through_the_website_blocks_its_key_at_once(auth_app):
    """End to end with the real disable route, not a direct database edit."""
    password = "correct horse battery"
    site = auth_app.test_client()
    assert site.post("/register", data={"email": "me@example.com", "password": password,
                                        "confirm_password": password}).status_code == 302
    with auth_app.app_context():
        user = db.session.query(User).filter_by(email="me@example.com").one()
        project = Project(user_id=user.id, name="Live")
        db.session.add(project)
        db.session.commit()
        pid = project.id
        gen, _ = make_key(project)
    api = auth_app.test_client()
    assert api.get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 200
    assert site.post(f"/projects/{pid}/disable").status_code == 302
    assert code_of(api.get("/api/v1/_whoami", headers=bearer(gen.plaintext))) == "project_disabled"
    assert site.post(f"/projects/{pid}/enable").status_code == 302
    assert api.get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 200
