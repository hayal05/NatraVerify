"""Regenerate-key route (Task 2.2.6)."""
import re
import threading
from urllib.parse import unquote

from sqlalchemy import select

from app.api_keys import GeneratedKey, extract_prefix, hash_api_key
from app.extensions import db
from app.models import ApiKey, Project, User

PASSWORD = "correct horse battery"
KEY_RE = re.compile(r"evaas_live_[a-z0-9]{8}_[A-Za-z0-9]{40}")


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
    from app.api_keys import generate_api_key

    key = generate_api_key()
    with app.app_context():
        row = ApiKey(project_id=project_id, key_prefix=key.prefix, key_hash=key.key_hash)
        if revoked:
            row.status = "revoked"
            row.revoked_at = db.func.now()
        db.session.add(row)
        db.session.commit()
        return row.id


def keys_of(app, pid):
    with app.app_context():
        rows = db.session.scalars(select(ApiKey).where(ApiKey.project_id == pid).order_by(ApiKey.id)).all()
        return [(k.id, k.key_prefix, k.key_hash, k.status, k.revoked_at) for k in rows]


def active_ids(app, pid):
    return [k[0] for k in keys_of(app, pid) if k[3] == "active"]


def regenerate(client, pid):
    return client.post(f"/projects/{pid}/api-key/regenerate")


# ---- No database needed -----------------------------------------------------------


def test_logged_out_requests_redirect_to_login(make_app):
    client = make_app().test_client()
    for resp in (client.get("/projects/1/api-key/regenerate"), client.post("/projects/1/api-key/regenerate")):
        assert resp.status_code == 302 and unquote(resp.headers["Location"]).startswith("/login")


def test_post_requires_csrf_token(make_app):
    assert make_app(WTF_CSRF_ENABLED=True).test_client().post("/projects/1/api-key/regenerate").status_code == 400


# ---- Real PostgreSQL ----------------------------------------------------------------


def test_confirmation_page_changes_nothing(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    add_key(migrated_app, pid)
    before = keys_of(migrated_app, pid)
    resp = client.get(f"/projects/{pid}/api-key/regenerate")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert f'action="/projects/{pid}/api-key/regenerate"' in html
    assert "revokes the current key" in html
    assert keys_of(migrated_app, pid) == before


def test_confirmation_page_without_a_key_says_it_will_create_one(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    html = client.get(f"/projects/{pid}/api-key/regenerate").get_data(as_text=True)
    assert "has no active key" in html


def test_regenerate_revokes_old_key_and_leaves_exactly_one_active(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    old_id = add_key(migrated_app, pid)
    resp = regenerate(client, pid)
    assert resp.status_code == 200
    plaintext = KEY_RE.findall(resp.get_data(as_text=True))
    assert len(plaintext) == 1
    keys = keys_of(migrated_app, pid)
    assert len(keys) == 2
    old = next(k for k in keys if k[0] == old_id)
    assert old[3] == "revoked" and old[4] is not None
    new_active = [k for k in keys if k[3] == "active"]
    assert len(new_active) == 1
    assert new_active[0][1] == extract_prefix(plaintext[0])
    assert new_active[0][2] == hash_api_key(plaintext[0])
    assert new_active[0][4] is None


def test_headers_and_one_time_display(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    resp = regenerate(client, pid)
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["Pragma"] == "no-cache" and "Location" not in resp.headers
    assert "previous key has been revoked" in resp.get_data(as_text=True)
    secret = KEY_RE.search(resp.get_data(as_text=True)).group(0).rsplit("_", 1)[1]
    for path in (f"/projects/{pid}", f"/projects/{pid}?tab=api-key", "/dashboard"):
        assert secret not in client.get(path).get_data(as_text=True)


def test_regenerate_without_a_key_just_creates_one(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    assert regenerate(client, pid).status_code == 200
    assert len(active_ids(migrated_app, pid)) == 1 and len(keys_of(migrated_app, pid)) == 1


def test_regenerating_repeatedly_keeps_one_active_key(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    add_key(migrated_app, pid)
    for _ in range(4):
        assert regenerate(client, pid).status_code == 200
        assert len(active_ids(migrated_app, pid)) == 1
    assert len(keys_of(migrated_app, pid)) == 5


def test_earlier_revoked_keys_keep_their_revocation_time(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    revoked_id = add_key(migrated_app, pid, revoked=True)
    add_key(migrated_app, pid)
    before = next(k for k in keys_of(migrated_app, pid) if k[0] == revoked_id)
    regenerate(client, pid)
    after = next(k for k in keys_of(migrated_app, pid) if k[0] == revoked_id)
    assert after == before


def test_other_projects_keys_are_untouched(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    other = add_project(migrated_app, "alice@example.com", "Q")
    add_key(migrated_app, pid)
    other_key = add_key(migrated_app, other)
    before = keys_of(migrated_app, other)
    regenerate(client, pid)
    assert keys_of(migrated_app, other) == before and active_ids(migrated_app, other) == [other_key]


def test_failure_rolls_back_so_the_old_key_stays_active(migrated_app, monkeypatch):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    old_id = add_key(migrated_app, pid)
    before = keys_of(migrated_app, pid)
    # A bad hash makes the INSERT fail the key_hash_format check, after the old key was revoked.
    monkeypatch.setattr(
        "app.projects.generate_api_key",
        lambda: GeneratedKey(plaintext="evaas_live_aaaaaaaa_" + "A" * 40, prefix="aaaaaaaa", key_hash="not-a-hash"),
    )
    migrated_app.config["PROPAGATE_EXCEPTIONS"] = False
    resp = regenerate(client, pid)
    assert resp.status_code == 500
    assert keys_of(migrated_app, pid) == before
    assert active_ids(migrated_app, pid) == [old_id]


def test_simultaneous_regenerations_leave_exactly_one_active_key(migrated_app):
    client_a = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    add_key(migrated_app, pid)
    client_b = migrated_app.test_client()
    assert client_b.post("/login", data={"email": "alice@example.com", "password": PASSWORD}).status_code == 302
    barrier = threading.Barrier(2)
    statuses = []

    def run(client):
        barrier.wait()
        statuses.append(regenerate(client, pid).status_code)

    threads = [threading.Thread(target=run, args=(c,)) for c in (client_a, client_b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert statuses == [200, 200]
    assert len(active_ids(migrated_app, pid)) == 1
    assert len(keys_of(migrated_app, pid)) == 3


def test_works_on_a_disabled_project(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P", status="disabled")
    assert regenerate(client, pid).status_code == 200
    assert len(active_ids(migrated_app, pid)) == 1


def test_other_users_project_gets_404_identical_to_a_missing_one_and_nothing_changes(migrated_app):
    signed_in(migrated_app, "alice@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Alice project")
    add_key(migrated_app, pid)
    before = keys_of(migrated_app, pid)
    bob = signed_in(migrated_app, "bob@example.com")
    theirs, missing = regenerate(bob, pid), regenerate(bob, 999999)
    assert theirs.status_code == missing.status_code == 404
    assert theirs.get_data() == missing.get_data()
    assert bob.get(f"/projects/{pid}/api-key/regenerate").status_code == 404
    assert keys_of(migrated_app, pid) == before
