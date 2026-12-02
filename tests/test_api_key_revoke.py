"""Revoke-key route (Task 2.2.5)."""
import re
from urllib.parse import unquote

from sqlalchemy import select

from app.api_keys import generate_api_key
from app.extensions import db
from app.models import ApiKey, Project, User

PASSWORD = "correct horse battery"


def signed_in(app, email="alice@example.com"):
    client = app.test_client()
    resp = client.post(
        "/register",
        data={"email": email, "password": PASSWORD, "confirm_password": PASSWORD},
    )
    assert resp.status_code == 302
    client.get("/dashboard")  # clears the one-time "Account created" flash
    return client


def add_project(app, email, name, **kw):
    with app.app_context():
        user = db.session.query(User).filter_by(email=email).one()
        project = Project(user_id=user.id, name=name, **kw)
        db.session.add(project)
        db.session.commit()
        return project.id


def add_key(app, project_id, revoked=False):
    """Insert a key the way the generate route does; returns (id, plaintext)."""
    key = generate_api_key()
    with app.app_context():
        row = ApiKey(project_id=project_id, key_prefix=key.prefix, key_hash=key.key_hash)
        if revoked:
            row.status = "revoked"
            row.revoked_at = db.func.now()
        db.session.add(row)
        db.session.commit()
        return row.id, key.plaintext


def key_state(app, key_id):
    with app.app_context():
        k = db.session.get(ApiKey, key_id)
        return (k.status, k.revoked_at, k.key_prefix, k.key_hash)


def revoke(client, pid, key_id):
    return client.post(f"/projects/{pid}/api-key/{key_id}/revoke")


# ---- No database needed -----------------------------------------------------------


def test_logged_out_requests_redirect_to_login(make_app):
    client = make_app().test_client()
    for resp in (client.get("/projects/1/api-key/1/revoke"), client.post("/projects/1/api-key/1/revoke")):
        assert resp.status_code == 302 and unquote(resp.headers["Location"]).startswith("/login")


def test_post_requires_csrf_token(make_app):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    assert client.post("/projects/1/api-key/1/revoke").status_code == 400


# ---- Real PostgreSQL ----------------------------------------------------------------


def test_confirmation_page_does_not_revoke(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    key_id, plaintext = add_key(migrated_app, pid)
    before = key_state(migrated_app, key_id)
    resp = client.get(f"/projects/{pid}/api-key/{key_id}/revoke")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert f'action="/projects/{pid}/api-key/{key_id}/revoke"' in html
    assert "Revoke this key" in html
    assert f"evaas_live_{before[2]}" in html  # prefix only
    assert plaintext.rsplit("_", 1)[1] not in html and before[3] not in html
    assert key_state(migrated_app, key_id) == before


def test_post_revokes_and_redirects_with_a_flash(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    key_id, _ = add_key(migrated_app, pid)
    resp = revoke(client, pid, key_id)
    assert resp.status_code == 302
    assert resp.headers["Location"] == f"/projects/{pid}?tab=api-key"
    status, revoked_at, _, _ = key_state(migrated_app, key_id)
    assert status == "revoked" and revoked_at is not None
    assert "API key revoked" in client.get(resp.headers["Location"]).get_data(as_text=True)


def test_revoking_twice_changes_nothing_and_looks_the_same(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    key_id, _ = add_key(migrated_app, pid)
    first = revoke(client, pid, key_id)
    after_first = key_state(migrated_app, key_id)
    second = revoke(client, pid, key_id)
    assert second.status_code == first.status_code == 302
    assert second.headers["Location"] == first.headers["Location"]
    assert key_state(migrated_app, key_id) == after_first  # revoked_at keeps the first time


def test_confirmation_page_for_a_revoked_key_says_so_and_has_no_button(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    key_id, _ = add_key(migrated_app, pid)
    revoke(client, pid, key_id)
    resp = client.get(f"/projects/{pid}/api-key/{key_id}/revoke")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "already revoked" in html and "Revoke this key" not in html
    assert f'action="/projects/{pid}/api-key/{key_id}/revoke"' not in html


def test_only_the_chosen_key_is_revoked(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    other_pid = add_project(migrated_app, "alice@example.com", "Q")
    target, _ = add_key(migrated_app, pid)
    sibling, _ = add_key(migrated_app, pid, revoked=True)  # one active key per project (2.2.8)
    elsewhere, _ = add_key(migrated_app, other_pid)
    sibling_before = key_state(migrated_app, sibling)
    revoke(client, pid, target)
    assert key_state(migrated_app, target)[0] == "revoked"
    assert key_state(migrated_app, sibling) == sibling_before
    assert key_state(migrated_app, elsewhere)[0] == "active"


def test_key_of_another_project_of_the_same_owner_is_404(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    other_pid = add_project(migrated_app, "alice@example.com", "Q")
    foreign, _ = add_key(migrated_app, other_pid)
    before = key_state(migrated_app, foreign)
    assert revoke(client, pid, foreign).status_code == 404
    assert client.get(f"/projects/{pid}/api-key/{foreign}/revoke").status_code == 404
    assert key_state(migrated_app, foreign) == before


def test_other_users_key_gets_the_same_404_as_a_missing_key(migrated_app):
    signed_in(migrated_app, "alice@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Alice project")
    key_id, _ = add_key(migrated_app, pid)
    bob = signed_in(migrated_app, "bob@example.com")
    before = key_state(migrated_app, key_id)
    theirs = revoke(bob, pid, key_id)
    missing = revoke(bob, 999999, 999999)
    assert theirs.status_code == missing.status_code == 404
    assert theirs.get_data() == missing.get_data()
    assert key_state(migrated_app, key_id) == before


def test_owner_with_unknown_or_huge_key_id_gets_404(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    for key_id in (999999, 0, 2**31, 2**63, 10**30):
        assert revoke(client, pid, key_id).status_code == 404, key_id
        assert client.get(f"/projects/{pid}/api-key/{key_id}/revoke").status_code == 404, key_id


def test_get_never_revokes_and_other_methods_are_rejected(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    key_id, _ = add_key(migrated_app, pid)
    url = f"/projects/{pid}/api-key/{key_id}/revoke"
    assert client.put(url).status_code == 405 and client.delete(url).status_code == 405
    assert key_state(migrated_app, key_id)[0] == "active"


def test_revoking_works_on_a_disabled_project(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P", status="disabled")
    key_id, _ = add_key(migrated_app, pid)
    assert revoke(client, pid, key_id).status_code == 302
    assert key_state(migrated_app, key_id)[0] == "revoked"


def test_project_and_hash_are_untouched_by_revocation(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    key_id, _ = add_key(migrated_app, pid)
    before = key_state(migrated_app, key_id)
    revoke(client, pid, key_id)
    after = key_state(migrated_app, key_id)
    assert (after[2], after[3]) == (before[2], before[3])
    with migrated_app.app_context():
        assert db.session.scalar(select(ApiKey.project_id).where(ApiKey.id == key_id)) == pid
        assert db.session.get(Project, pid).status == "active"
