"""Task 2.2 sweep (Task 2.2.10): the key lifecycle as a whole.

Earlier tasks test each route on its own. This file follows keys through
generate, revoke and regenerate and checks the properties that matter across all
of them: the plaintext is never stored, logged or shown again; revoked keys are
flagged everywhere; other users see nothing; and a project always ends with
exactly one active key (never more, and none only after a revoke).

Ownership on every key route (404 for other users, login redirect when signed
out, no change to data) is enforced by ``tests/test_project_sweep.py``, which
reads the route table and fails when a key route is missing from it.
"""
import logging
import re

from sqlalchemy import select, text

from app.api_keys import hash_api_key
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


def plaintext_of(resp):
    found = KEY_RE.findall(resp.get_data(as_text=True))
    assert len(found) == 1, "the one-time page must show exactly one key"
    return found[0]


def secret_of(plaintext):
    return plaintext.rsplit("_", 1)[1]


def key_rows(app, pid):
    with app.app_context():
        rows = db.session.scalars(select(ApiKey).where(ApiKey.project_id == pid).order_by(ApiKey.id)).all()
        return [(k.id, k.key_prefix, k.key_hash, k.status, k.revoked_at) for k in rows]


def active_count(app, pid):
    return sum(1 for k in key_rows(app, pid) if k[3] == "active")


def db_text(app):
    """Every row of every table, as text."""
    out = []
    with app.app_context():
        tables = db.session.execute(
            text("select table_name from information_schema.tables where table_schema = 'public'")
        ).scalars().all()
        for table in tables:
            out.extend(db.session.execute(text(f'select t::text from "{table}" t')).scalars().all())
    return "\n".join(out)


def all_pages(client, app, pid):
    """The text of every page that could show key information for this project."""
    paths = ["/dashboard", "/projects", f"/projects/{pid}", f"/projects/{pid}/api-key/regenerate"]
    paths += [f"/projects/{pid}?tab={t}" for t in ("api-key", "senders", "settings", "usage")]
    paths += [f"/projects/{pid}/api-key/{k[0]}/revoke" for k in key_rows(app, pid)]
    return "\n".join(client.get(p).get_data(as_text=True) for p in paths)


def assert_secrets_absent(app, client, pid, caplog, capfd, secrets_seen, step):
    pages, stored = all_pages(client, app, pid), db_text(app)
    captured = capfd.readouterr()
    logs = caplog.text + captured.out + captured.err
    for secret in secrets_seen:
        assert secret not in pages, f"secret on a later page ({step})"
        assert secret not in stored, f"secret in the database ({step})"
        assert secret not in logs, f"secret in the logs ({step})"


# ---- Plaintext is never stored, logged or shown again ----------------------------------


def test_plaintext_never_stored_logged_or_shown_again_through_the_whole_lifecycle(migrated_app, caplog, capfd):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    seen = []
    caplog.set_level(logging.DEBUG)

    # generate
    resp = client.post(f"/projects/{pid}/api-key/generate")
    first = plaintext_of(resp)
    seen.append(secret_of(first))
    assert_secrets_absent(migrated_app, client, pid, caplog, capfd, seen, "generate")

    # regenerate
    resp = client.post(f"/projects/{pid}/api-key/regenerate")
    second = plaintext_of(resp)
    seen.append(secret_of(second))
    assert first != second
    assert_secrets_absent(migrated_app, client, pid, caplog, capfd, seen, "regenerate")

    # revoke the active key through its page
    active_id = next(k[0] for k in key_rows(migrated_app, pid) if k[3] == "active")
    assert client.post(f"/projects/{pid}/api-key/{active_id}/revoke").status_code == 302
    assert_secrets_absent(migrated_app, client, pid, caplog, capfd, seen, "revoke")

    # generate again after the revoke, then regenerate once more
    third = plaintext_of(client.post(f"/projects/{pid}/api-key/generate"))
    fourth = plaintext_of(client.post(f"/projects/{pid}/api-key/regenerate"))
    seen += [secret_of(third), secret_of(fourth)]
    assert len({first, second, third, fourth}) == 4
    assert_secrets_absent(migrated_app, client, pid, caplog, capfd, seen, "generate and regenerate again")

    # Only the hashes of the four keys exist, one row each.
    hashes = {k[2] for k in key_rows(migrated_app, pid)}
    assert hashes == {hash_api_key(p) for p in (first, second, third, fourth)}


def test_the_full_key_is_not_stored_either(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    plaintext = plaintext_of(client.post(f"/projects/{pid}/api-key/generate"))
    assert plaintext not in db_text(migrated_app)
    # What is stored is the prefix (public) and the SHA-256 of the whole key.
    (_, prefix, key_hash, _, _), = key_rows(migrated_app, pid)
    assert plaintext.startswith(f"evaas_live_{prefix}_") and key_hash == hash_api_key(plaintext)


def test_a_failed_regenerate_shows_and_logs_no_key(migrated_app, monkeypatch, caplog, capfd):
    from app.api_keys import GeneratedKey

    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    client.post(f"/projects/{pid}/api-key/generate")
    secret = "Z" * 40
    monkeypatch.setattr(
        "app.projects.generate_api_key",
        lambda: GeneratedKey(plaintext=f"evaas_live_zzzzzzzz_{secret}", prefix="zzzzzzzz", key_hash="not-a-hash"),
    )
    migrated_app.config["PROPAGATE_EXCEPTIONS"] = False
    caplog.set_level(logging.DEBUG)
    resp = client.post(f"/projects/{pid}/api-key/regenerate")
    assert resp.status_code == 500
    assert secret not in resp.get_data(as_text=True)
    assert secret not in caplog.text + capfd.readouterr().err
    assert active_count(migrated_app, pid) == 1  # rolled back: the old key still works


# ---- Revoked keys are flagged everywhere ------------------------------------------------


def test_a_revoked_key_is_flagged_on_every_page_and_in_the_database(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    client.post(f"/projects/{pid}/api-key/generate")
    key_id = key_rows(migrated_app, pid)[0][0]
    stats = lambda: re.findall(r'class="stat-value">(\d+)</div>\s*<div class="stat-label">Active API keys', client.get("/dashboard").get_data(as_text=True))
    assert stats() == ["1"]

    client.post(f"/projects/{pid}/api-key/{key_id}/revoke")

    (_, _, _, status, revoked_at), = key_rows(migrated_app, pid)
    assert status == "revoked" and revoked_at is not None
    tab = client.get(f"/projects/{pid}?tab=api-key").get_data(as_text=True)
    assert "Revoked</span>" in tab and "Active</span>" not in tab.split("<tbody>")[1]
    assert f"/api-key/{key_id}/revoke" not in tab  # nothing left to revoke
    assert "already revoked" in client.get(f"/projects/{pid}/api-key/{key_id}/revoke").get_data(as_text=True)
    assert stats() == ["0"]
    assert f'action="/projects/{pid}/api-key/generate"' in tab  # a new key can be made


def test_regenerate_flags_the_old_key_revoked_and_the_new_one_active(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    client.post(f"/projects/{pid}/api-key/generate")
    old_id = key_rows(migrated_app, pid)[0][0]
    client.post(f"/projects/{pid}/api-key/regenerate")
    rows = {k[0]: k[3] for k in key_rows(migrated_app, pid)}
    assert rows[old_id] == "revoked" and sorted(rows.values()) == ["active", "revoked"]


# ---- Exactly one active key per project -------------------------------------------------


def test_every_project_has_at_most_one_active_key_after_any_sequence_of_actions(migrated_app):
    alice = signed_in(migrated_app, "alice@example.com")
    bob = signed_in(migrated_app, "bob@example.com")
    pa1 = add_project(migrated_app, "alice@example.com", "A1")
    pa2 = add_project(migrated_app, "alice@example.com", "A2")
    pb = add_project(migrated_app, "bob@example.com", "B")

    def revoke_active(client, pid):
        for k in key_rows(migrated_app, pid):
            if k[3] == "active":
                client.post(f"/projects/{pid}/api-key/{k[0]}/revoke")

    steps = [
        (alice, pa1, "generate"), (alice, pa1, "generate"),      # second one refused
        (alice, pa1, "regenerate"), (bob, pb, "regenerate"),     # regenerate with no key creates one
        (alice, pa2, "generate"), (alice, pa1, "revoke"),
        (alice, pa1, "regenerate"), (alice, pa1, "regenerate"),
        (bob, pb, "generate"), (bob, pb, "revoke"), (bob, pb, "generate"),
    ]
    for client, pid, action in steps:
        if action == "revoke":
            revoke_active(client, pid)
        else:
            client.post(f"/projects/{pid}/api-key/{action}")
        for p in (pa1, pa2, pb):
            assert active_count(migrated_app, p) <= 1, (action, p)

    # After the last step every project that was touched has exactly one active key.
    assert [active_count(migrated_app, p) for p in (pa1, pa2, pb)] == [1, 1, 1]
    # Keys are never reused or re-activated: revoked ones keep their revocation time.
    for p in (pa1, pa2, pb):
        for _, _, _, status, revoked_at in key_rows(migrated_app, p):
            assert (status == "revoked") == (revoked_at is not None)


def test_regenerating_many_times_leaves_exactly_one_active_key(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    client.post(f"/projects/{pid}/api-key/generate")
    for _ in range(10):
        assert client.post(f"/projects/{pid}/api-key/regenerate").status_code == 200
    rows = key_rows(migrated_app, pid)
    assert len(rows) == 11 and active_count(migrated_app, pid) == 1
    assert len({k[2] for k in rows}) == 11  # every key different


# ---- Ownership: nothing about A's keys reaches B ----------------------------------------


def test_other_users_never_see_or_change_keys(migrated_app):
    alice = signed_in(migrated_app, "alice@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Alice project")
    secret = secret_of(plaintext_of(alice.post(f"/projects/{pid}/api-key/generate")))
    (key_id, prefix, key_hash, _, _), = key_rows(migrated_app, pid)
    before = key_rows(migrated_app, pid)

    bob = signed_in(migrated_app, "bob@example.com")
    add_project(migrated_app, "bob@example.com", "Bob project")
    responses = [
        bob.get(f"/projects/{pid}?tab=api-key"),
        bob.post(f"/projects/{pid}/api-key/generate"),
        bob.post(f"/projects/{pid}/api-key/regenerate"),
        bob.get(f"/projects/{pid}/api-key/regenerate"),
        bob.get(f"/projects/{pid}/api-key/{key_id}/revoke"),
        bob.post(f"/projects/{pid}/api-key/{key_id}/revoke"),
    ]
    for resp in responses:
        body = resp.get_data(as_text=True)
        assert resp.status_code == 404
        assert prefix not in body and key_hash not in body and secret not in body
    for path in ("/dashboard", "/projects"):
        body = bob.get(path).get_data(as_text=True)
        assert prefix not in body and "Alice project" not in body
    assert key_rows(migrated_app, pid) == before
