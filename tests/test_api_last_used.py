"""Throttled ``last_used_at`` (Task 2.3.5). Real PostgreSQL."""
import threading
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import event, text

from api_helpers import bearer, make_key, make_project, with_auth_probe
from app import api_auth
from app.extensions import db
from app.models import ApiKey


@pytest.fixture
def auth_app(migrated_app):
    return with_auth_probe(migrated_app)


def last_used(app, key_id):
    with app.app_context():
        db.session.expire_all()
        return db.session.get(ApiKey, key_id).last_used_at


def set_last_used(app, key_id, when):
    with app.app_context():
        db.session.get(ApiKey, key_id).last_used_at = when
        db.session.commit()


def count_updates(app):
    """Count UPDATE api_keys statements and how many of them changed a row."""
    stats = {"issued": 0, "changed": 0}

    def after(conn, cursor, statement, params, context, executemany):
        if statement.lstrip().upper().startswith("UPDATE API_KEYS"):
            stats["issued"] += 1
            stats["changed"] += 1 if cursor.rowcount == 1 else 0

    with app.app_context():
        engine = db.engine
    event.listen(engine, "after_cursor_execute", after)
    return stats, lambda: event.remove(engine, "after_cursor_execute", after)


def test_first_use_sets_last_used_at_to_now(auth_app):
    with auth_app.app_context():
        gen, row = make_key(make_project())
        key_id = row.id
        assert row.last_used_at is None
        db_now = db.session.scalar(text("select now()"))
    assert auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 200
    stamp = last_used(auth_app, key_id)
    assert stamp is not None and stamp.tzinfo is not None
    assert abs(stamp - db_now) < timedelta(seconds=30)


def test_repeated_requests_inside_the_interval_do_not_write_again(auth_app):
    with auth_app.app_context():
        gen, row = make_key(make_project())
        key_id = row.id
    stats, stop = count_updates(auth_app)
    try:
        client = auth_app.test_client()
        for _ in range(6):
            assert client.get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 200
    finally:
        stop()
    assert stats == {"issued": 1, "changed": 1}
    first = last_used(auth_app, key_id)
    client.get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    assert last_used(auth_app, key_id) == first


def test_it_is_written_again_once_the_interval_has_passed(auth_app):
    with auth_app.app_context():
        gen, row = make_key(make_project())
        key_id = row.id
    old = datetime.now(timezone.utc) - timedelta(seconds=61)
    set_last_used(auth_app, key_id, old)
    auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    assert last_used(auth_app, key_id) > old + timedelta(seconds=30)


def test_just_inside_the_interval_is_left_alone(auth_app):
    with auth_app.app_context():
        gen, row = make_key(make_project())
        key_id = row.id
    recent = datetime.now(timezone.utc) - timedelta(seconds=30)
    set_last_used(auth_app, key_id, recent)
    stats, stop = count_updates(auth_app)
    try:
        auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    finally:
        stop()
    assert stats["issued"] == 0 and last_used(auth_app, key_id) == recent


def test_the_interval_is_configurable(auth_app):
    auth_app.config["API_KEY_LAST_USED_INTERVAL_SECONDS"] = 3600
    with auth_app.app_context():
        gen, row = make_key(make_project())
        key_id = row.id
    two_minutes_ago = datetime.now(timezone.utc) - timedelta(minutes=2)
    set_last_used(auth_app, key_id, two_minutes_ago)
    auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    assert last_used(auth_app, key_id) == two_minutes_ago
    auth_app.config["API_KEY_LAST_USED_INTERVAL_SECONDS"] = 60
    auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    assert last_used(auth_app, key_id) > two_minutes_ago


def test_default_interval_is_one_minute(make_app):
    assert make_app().config["API_KEY_LAST_USED_INTERVAL_SECONDS"] == 60


def test_only_the_key_that_was_used_is_updated(auth_app):
    with auth_app.app_context():
        used_gen, used = make_key(make_project(name="A"))
        _, other = make_key(make_project(name="B"))
        used_id, other_id = used.id, other.id
    auth_app.test_client().get("/api/v1/_whoami", headers=bearer(used_gen.plaintext))
    assert last_used(auth_app, used_id) is not None
    assert last_used(auth_app, other_id) is None


def test_rejected_requests_never_update_anything(auth_app):
    with auth_app.app_context():
        revoked_gen, revoked = make_key(make_project(name="R"), status="revoked")
        disabled_gen, disabled = make_key(make_project(name="D", status="disabled"))
        live_gen, live = make_key(make_project(name="L"))
        ids = [revoked.id, disabled.id, live.id]
    wrong = live_gen.plaintext[:-1] + ("a" if live_gen.plaintext[-1] != "a" else "b")
    client = auth_app.test_client()
    stats, stop = count_updates(auth_app)
    try:
        for key in (revoked_gen.plaintext, disabled_gen.plaintext, wrong):
            assert client.get("/api/v1/_whoami", headers=bearer(key)).status_code in (401, 403)
        assert client.get("/api/v1/_whoami").status_code == 401
    finally:
        stop()
    assert stats["issued"] == 0
    assert [last_used(auth_app, i) for i in ids] == [None, None, None]


def test_simultaneous_first_requests_write_exactly_once(auth_app):
    with auth_app.app_context():
        gen, row = make_key(make_project())
        key_id = row.id
    stats, stop = count_updates(auth_app)
    barrier = threading.Barrier(8)
    results = []

    def call():
        client = auth_app.test_client()
        barrier.wait()
        results.append(client.get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code)

    try:
        threads = [threading.Thread(target=call) for _ in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
    finally:
        stop()
    assert results == [200] * 8
    assert stats["changed"] == 1            # however many tried, one row change
    assert last_used(auth_app, key_id) is not None


def test_a_failed_write_does_not_fail_the_request_and_is_logged_without_the_key(auth_app, monkeypatch, caplog):
    with auth_app.app_context():
        gen, row = make_key(make_project())
        key_id = row.id

    # A statement the database really rejects (a table that does not exist).
    monkeypatch.setattr(api_auth, "_TOUCH_SQL", text("UPDATE no_such_table SET x = 1 WHERE id = :id AND :secs > 0"))
    caplog.set_level("WARNING")
    resp = auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    assert resp.status_code == 200
    assert "could not update last_used_at" in caplog.text
    assert gen.plaintext not in caplog.text and gen.key_hash not in caplog.text
    assert last_used(auth_app, key_id) is None
    # and the next request still works
    assert auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 200


def test_the_write_does_not_expire_the_loaded_objects(auth_app):
    """Own connection: g.project and g.api_key stay loaded, so the view runs no extra queries."""
    with auth_app.app_context():
        gen, _ = make_key(make_project())
    queries = []

    def before(conn, cursor, statement, *a):
        queries.append(statement)

    with auth_app.app_context():
        engine = db.engine
    event.listen(engine, "before_cursor_execute", before)
    try:
        assert auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 200
    finally:
        event.remove(engine, "before_cursor_execute", before)
    selects = [q for q in queries if q.lstrip().upper().startswith("SELECT")]
    assert len(selects) == 1  # the lookup; nothing reloaded after the write


def test_the_key_tab_shows_the_use_after_an_api_call(auth_app):
    password = "correct horse battery"
    site = auth_app.test_client()
    site.post("/register", data={"email": "t@example.com", "password": password, "confirm_password": password})
    site.post("/projects/new", data={"name": "Tab test"})
    with auth_app.app_context():
        from app.models import Project
        project = db.session.query(Project).one()
        pid = project.id
    page = site.post(f"/projects/{pid}/api-key/generate")
    import re
    key = re.search(r"evaas_live_[a-z0-9]{8}_[A-Za-z0-9]{40}", page.get_data(as_text=True)).group(0)
    tab = f"/projects/{pid}?tab=api-key"
    assert "Never" in site.get(tab).get_data(as_text=True)
    auth_app.test_client().get("/api/v1/_whoami", headers=bearer(key))
    assert "Never" not in site.get(tab).get_data(as_text=True)


def test_running_migrations_does_not_silence_application_loggers(migrated_app, caplog):
    """migrations/env.py once disabled every existing logger, which made 'not in the logs'
    assertions pass vacuously in any test that used the migrated database."""
    import logging

    caplog.set_level("WARNING")
    logging.getLogger("app.api_auth").warning("canary-from-the-app")
    assert "canary-from-the-app" in caplog.text
