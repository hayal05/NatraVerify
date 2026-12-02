"""Generate-key route (Task 2.2.4)."""
import logging
import re
from urllib.parse import unquote

from sqlalchemy import select, text

from app.api_keys import extract_prefix, hash_api_key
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


def keys_of(app, pid):
    with app.app_context():
        rows = db.session.scalars(select(ApiKey).where(ApiKey.project_id == pid).order_by(ApiKey.id)).all()
        return [(k.key_prefix, k.key_hash, k.status, k.revoked_at, k.last_used_at) for k in rows]


def generate(client, pid):
    return client.post(f"/projects/{pid}/api-key/generate")


# ---- No database needed -----------------------------------------------------------


def test_logged_out_post_redirects_to_login(make_app):
    resp = make_app().test_client().post("/projects/1/api-key/generate")
    assert resp.status_code == 302 and unquote(resp.headers["Location"]).startswith("/login")


def test_get_is_not_allowed(make_app):
    assert make_app().test_client().get("/projects/1/api-key/generate").status_code in (302, 405)


def test_post_requires_csrf_token(make_app):
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    assert client.post("/projects/1/api-key/generate").status_code == 400


# ---- Real PostgreSQL ----------------------------------------------------------------


def test_creates_one_active_key_and_shows_plaintext_once(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    resp = generate(client, pid)
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    found = KEY_RE.findall(body)
    assert len(found) == 1
    plaintext = found[0]
    rows = keys_of(migrated_app, pid)
    assert len(rows) == 1
    prefix, key_hash, status, revoked_at, last_used_at = rows[0]
    assert prefix == extract_prefix(plaintext)
    assert key_hash == hash_api_key(plaintext)
    assert status == "active" and revoked_at is None and last_used_at is None


def test_response_headers_keep_the_key_out_of_caches_and_referers(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    resp = generate(client, pid)
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Referrer-Policy"] == "no-referrer"
    assert resp.headers["Pragma"] == "no-cache"


def test_plaintext_is_not_redirected_flashed_or_put_in_the_cookie(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    resp = generate(client, pid)
    assert resp.status_code == 200 and "Location" not in resp.headers
    plaintext = KEY_RE.search(resp.get_data(as_text=True)).group(0)
    secret = plaintext.rsplit("_", 1)[1]
    # The session cookie is unchanged by this request (nothing was flashed), and
    # even if it were set it must not carry the key.
    for header in resp.headers.getlist("Set-Cookie"):
        assert secret not in header
    with client.session_transaction() as sess:
        assert secret not in repr(dict(sess))


def test_plaintext_never_appears_on_later_pages(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    plaintext = KEY_RE.search(generate(client, pid).get_data(as_text=True)).group(0)
    secret = plaintext.rsplit("_", 1)[1]
    for path in (
        f"/projects/{pid}",
        f"/projects/{pid}?tab=api-key",
        f"/projects/{pid}?tab=settings",
        "/projects",
        "/dashboard",
    ):
        assert secret not in client.get(path).get_data(as_text=True), path


def test_plaintext_is_not_stored_anywhere_in_the_database(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    plaintext = KEY_RE.search(generate(client, pid).get_data(as_text=True)).group(0)
    secret = plaintext.rsplit("_", 1)[1]
    with migrated_app.app_context():
        tables = db.session.execute(
            text("select table_name from information_schema.tables where table_schema='public'")
        ).scalars().all()
        for table in tables:
            rows = db.session.execute(text(f'select t::text from "{table}" t')).scalars().all()
            for row in rows:
                assert secret not in row, table


def test_plaintext_is_not_logged(migrated_app, caplog):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    with caplog.at_level(logging.DEBUG):
        plaintext = KEY_RE.search(generate(client, pid).get_data(as_text=True)).group(0)
    secret = plaintext.rsplit("_", 1)[1]
    assert secret not in caplog.text


def test_second_generate_is_refused_while_a_key_is_active(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    generate(client, pid)
    before = keys_of(migrated_app, pid)
    resp = generate(client, pid)
    assert resp.status_code == 302 and resp.headers["Location"] == f"/projects/{pid}?tab=api-key"
    assert KEY_RE.search(resp.get_data(as_text=True)) is None
    assert keys_of(migrated_app, pid) == before
    assert "already has an active API key" in client.get(resp.headers["Location"]).get_data(as_text=True)


def test_generate_works_again_after_the_key_is_revoked_and_gives_a_new_key(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    a = KEY_RE.search(generate(client, pid).get_data(as_text=True)).group(0)
    with migrated_app.app_context():
        key_id = db.session.scalar(select(ApiKey.id).where(ApiKey.project_id == pid))
    client.post(f"/projects/{pid}/api-key/{key_id}/revoke")
    b = KEY_RE.search(generate(client, pid).get_data(as_text=True)).group(0)
    assert a != b
    statuses = [k[2] for k in keys_of(migrated_app, pid)]
    assert statuses == ["revoked", "active"]


def test_simultaneous_generates_create_exactly_one_key(migrated_app):
    import threading

    client_a = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    client_b = migrated_app.test_client()
    assert client_b.post("/login", data={"email": "alice@example.com", "password": PASSWORD}).status_code == 302
    barrier = threading.Barrier(2)
    statuses = []

    def run(client):
        barrier.wait()
        statuses.append(generate(client, pid).status_code)

    threads = [threading.Thread(target=run, args=(c,)) for c in (client_a, client_b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(statuses) == [200, 302]
    assert len(keys_of(migrated_app, pid)) == 1


def test_other_users_project_gets_404_and_no_key(migrated_app):
    alice = signed_in(migrated_app, "alice@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Alice project")
    bob = signed_in(migrated_app, "bob@example.com")
    resp = generate(bob, pid)
    missing = generate(bob, 99999)
    assert resp.status_code == 404
    assert resp.get_data() == missing.get_data()
    assert keys_of(migrated_app, pid) == []
    assert alice.get(f"/projects/{pid}").status_code == 200


def test_disabled_project_can_still_generate(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P", status="disabled")
    assert generate(client, pid).status_code == 200
    assert len(keys_of(migrated_app, pid)) == 1


def test_api_key_tab_has_a_generate_button_with_csrf(make_app, clean_db_url):
    from flask_migrate import upgrade

    app = make_app(DATABASE_URL=clean_db_url, WTF_CSRF_ENABLED=True)
    with app.app_context():
        upgrade()
    client = app.test_client()
    page = client.get("/register").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    client.post(
        "/register",
        data={"email": "a@example.com", "password": PASSWORD, "confirm_password": PASSWORD, "csrf_token": token},
    )
    pid = add_project(app, "a@example.com", "P")
    html = client.get(f"/projects/{pid}?tab=api-key").get_data(as_text=True)
    assert f'action="/projects/{pid}/api-key/generate"' in html
    assert re.search(r'name="csrf_token" value="[^"]+"', html)
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    assert client.post(f"/projects/{pid}/api-key/generate", data={"csrf_token": token}).status_code == 200
    assert len(keys_of(app, pid)) == 1


def test_project_delete_removes_its_keys(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    generate(client, pid)
    assert len(keys_of(migrated_app, pid)) == 1
    client.post(f"/projects/{pid}/delete", data={"confirm_name": "P"})
    assert keys_of(migrated_app, pid) == []
