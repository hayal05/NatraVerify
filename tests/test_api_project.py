"""GET /api/v1/project (Task 2.3.6)."""
import json

import pytest

from api_helpers import bearer, code_of, make_key, make_project
from app.api import project_to_dict
from app.extensions import db
from app.models import Project, User

URL = "/api/v1/project"
EXPECTED_KEYS = {"id", "name", "status", "settings"}
SETTING_KEYS = {"otp_expiry_minutes", "otp_max_attempts", "link_expiry_minutes"}


# ---- No database --------------------------------------------------------------------------


def test_route_exists_and_is_get_only(make_app):
    rules = [r for r in make_app().url_map.iter_rules() if r.rule == URL]
    assert len(rules) == 1 and rules[0].endpoint == "api.get_project"
    assert {"GET", "HEAD"} <= rules[0].methods and not ({"POST", "PUT", "PATCH", "DELETE"} & rules[0].methods)


def test_requires_a_key(make_app):
    resp = make_app().test_client().get(URL)
    assert resp.status_code == 401 and code_of(resp) == "missing_api_key"


def test_other_methods_are_a_json_405(make_app):
    client = make_app().test_client()
    for method in ("post", "put", "patch", "delete"):
        resp = getattr(client, method)(URL, json={})
        assert resp.status_code == 405 and resp.is_json and code_of(resp) == "method_not_allowed", method


def test_serializer_is_an_allowlist():
    class Fake:
        id, name, status = 7, "Shop", "active"
        otp_expiry_minutes, otp_max_attempts, link_expiry_minutes = 10, 5, 60
        user_id = 99
        description = "private note"
        password_hash = "secret"

    out = project_to_dict(Fake())
    assert set(out) == EXPECTED_KEYS and set(out["settings"]) == SETTING_KEYS
    assert "99" not in json.dumps(out) and "secret" not in json.dumps(out)


# ---- Real database -----------------------------------------------------------------------------


@pytest.fixture
def api_app(migrated_app):
    return migrated_app


def setup_project(app, **kw):
    with app.app_context():
        project = make_project(**kw)
        gen, _ = make_key(project)
        return project.id, gen.plaintext


def test_returns_id_name_status_and_settings(api_app):
    pid, key = setup_project(api_app, name="My Shop")
    resp = api_app.test_client().get(URL, headers=bearer(key))
    assert resp.status_code == 200 and resp.mimetype == "application/json"
    assert resp.get_json() == {
        "id": pid,
        "name": "My Shop",
        "status": "active",
        "settings": {"otp_expiry_minutes": 10, "otp_max_attempts": 5, "link_expiry_minutes": 60},
    }


def test_reflects_changed_settings_and_name(api_app):
    pid, key = setup_project(api_app)
    with api_app.app_context():
        project = db.session.get(Project, pid)
        project.name = "Renamed"
        project.otp_expiry_minutes, project.otp_max_attempts, project.link_expiry_minutes = 15, 3, 120
        db.session.commit()
    body = api_app.test_client().get(URL, headers=bearer(key)).get_json()
    assert body["name"] == "Renamed"
    assert body["settings"] == {"otp_expiry_minutes": 15, "otp_max_attempts": 3, "link_expiry_minutes": 120}


def test_settings_saved_on_the_website_show_up_in_the_api(api_app):
    password = "correct horse battery"
    site = api_app.test_client()
    site.post("/register", data={"email": "w@example.com", "password": password, "confirm_password": password})
    site.post("/projects/new", data={"name": "Web made"})
    with api_app.app_context():
        pid = db.session.query(Project).one().id
    site.post(f"/projects/{pid}/settings", data={
        "name": "Web made", "description": "", "otp_expiry_minutes": "20",
        "otp_max_attempts": "4", "link_expiry_minutes": "90",
        "otp_resend_cooldown_seconds": "30", "otp_max_resends": "2",
    })
    import re
    page = site.post(f"/projects/{pid}/api-key/generate").get_data(as_text=True)
    key = re.search(r"evaas_live_[a-z0-9]{8}_[A-Za-z0-9]{40}", page).group(0)
    body = api_app.test_client().get(URL, headers=bearer(key)).get_json()
    assert body["settings"] == {"otp_expiry_minutes": 20, "otp_max_attempts": 4, "link_expiry_minutes": 90}


def test_each_key_sees_only_its_own_project(api_app):
    a_id, a_key = setup_project(api_app, name="A", email="a@example.com")
    b_id, b_key = setup_project(api_app, name="B", email="b@example.com")
    client = api_app.test_client()
    assert client.get(URL, headers=bearer(a_key)).get_json()["id"] == a_id
    assert client.get(URL, headers=bearer(b_key)).get_json()["id"] == b_id


def test_nothing_in_the_request_can_select_another_project(api_app):
    a_id, a_key = setup_project(api_app, name="A", email="a@example.com")
    b_id, _ = setup_project(api_app, name="B", email="b@example.com")
    client = api_app.test_client()
    for query in (f"?project_id={b_id}", f"?id={b_id}", f"?user_id=1&project={b_id}"):
        assert client.get(URL + query, headers=bearer(a_key)).get_json()["id"] == a_id
    resp = client.get(URL, headers={**bearer(a_key), "X-Project-Id": str(b_id)})
    assert resp.get_json()["id"] == a_id


def test_no_secrets_or_private_fields_in_the_response(api_app):
    with api_app.app_context():
        project = make_project(name="Priv", email="owner-private@example.com")
        project.description = "internal description"
        gen, row = make_key(project)
        key, prefix, key_hash, key_id = gen.plaintext, gen.prefix, gen.key_hash, row.id
        owner = db.session.query(User).filter_by(email="owner-private@example.com").one()
        owner_id = owner.id
        db.session.commit()
    resp = api_app.test_client().get(URL, headers=bearer(key))
    text = resp.get_data(as_text=True) + json.dumps(dict(resp.headers))
    for secret in (key, key.rsplit("_", 1)[1], prefix, key_hash, "owner-private@example.com",
                   "internal description", "password", "created_at", "user_id", "api_key"):
        assert secret not in text, secret
    assert set(resp.get_json()) == EXPECTED_KEYS and set(resp.get_json()["settings"]) == SETTING_KEYS
    assert owner_id is not None and key_id is not None


def test_headers_no_store_no_cookie(api_app):
    _, key = setup_project(api_app)
    resp = api_app.test_client().get(URL, headers=bearer(key))
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers.getlist("Set-Cookie") == []


def test_head_works_and_has_no_body(api_app):
    _, key = setup_project(api_app)
    resp = api_app.test_client().head(URL, headers=bearer(key))
    assert resp.status_code == 200 and resp.get_data() == b""


def test_a_disabled_project_cannot_read_itself(api_app):
    _, key = setup_project(api_app, status="disabled")
    resp = api_app.test_client().get(URL, headers=bearer(key))
    assert resp.status_code == 403 and code_of(resp) == "project_disabled"


def test_a_revoked_key_gets_nothing(api_app):
    with api_app.app_context():
        gen, _ = make_key(make_project(), status="revoked")
    resp = api_app.test_client().get(URL, headers=bearer(gen.plaintext))
    assert resp.status_code == 401 and code_of(resp) == "key_revoked" and "name" not in resp.get_json()


def test_regenerating_the_key_moves_access_to_the_new_key(api_app):
    password = "correct horse battery"
    site = api_app.test_client()
    site.post("/register", data={"email": "r@example.com", "password": password, "confirm_password": password})
    site.post("/projects/new", data={"name": "Rot"})
    with api_app.app_context():
        pid = db.session.query(Project).one().id
    import re
    pattern = r"evaas_live_[a-z0-9]{8}_[A-Za-z0-9]{40}"
    old = re.search(pattern, site.post(f"/projects/{pid}/api-key/generate").get_data(as_text=True)).group(0)
    client = api_app.test_client()
    assert client.get(URL, headers=bearer(old)).status_code == 200
    new = re.search(pattern, site.post(f"/projects/{pid}/api-key/regenerate").get_data(as_text=True)).group(0)
    assert code_of(client.get(URL, headers=bearer(old))) == "key_revoked"
    assert client.get(URL, headers=bearer(new)).get_json()["id"] == pid


def test_deleting_the_project_ends_access(api_app):
    password = "correct horse battery"
    site = api_app.test_client()
    site.post("/register", data={"email": "d@example.com", "password": password, "confirm_password": password})
    site.post("/projects/new", data={"name": "Gone"})
    with api_app.app_context():
        pid = db.session.query(Project).one().id
    import re
    key = re.search(r"evaas_live_[a-z0-9]{8}_[A-Za-z0-9]{40}",
                    site.post(f"/projects/{pid}/api-key/generate").get_data(as_text=True)).group(0)
    site.post(f"/projects/{pid}/delete", data={"confirm_name": "Gone"})
    resp = api_app.test_client().get(URL, headers=bearer(key))
    assert resp.status_code == 401 and code_of(resp) == "invalid_api_key"
