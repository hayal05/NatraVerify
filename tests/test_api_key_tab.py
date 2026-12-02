"""API key tab: list of keys with actions (Task 2.2.7)."""
import re
from datetime import datetime, timedelta, timezone

from app.api_keys import generate_api_key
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


def add_key(app, project_id, status="active", created=None, last_used=None):
    """Insert a key; returns (id, prefix, key_hash)."""
    key = generate_api_key()
    with app.app_context():
        row = ApiKey(project_id=project_id, key_prefix=key.prefix, key_hash=key.key_hash)
        if status == "revoked":
            row.status = "revoked"
            row.revoked_at = datetime(2026, 11, 20, 8, 30, tzinfo=timezone.utc)
        if created:
            row.created_at = created
        row.last_used_at = last_used
        db.session.add(row)
        db.session.commit()
        return row.id, key.prefix, key.key_hash


def tab(client, pid):
    resp = client.get(f"/projects/{pid}?tab=api-key")
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def rows_of(html):
    body = html.split("<tbody>")[1].split("</tbody>")[0]
    return re.findall(r"<tr>(.*?)</tr>", body, re.S)


# ---- Real PostgreSQL ----------------------------------------------------------------


def test_no_keys_shows_generate_button_and_no_table(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    html = tab(client, pid)
    assert "No API key yet" in html and "<table" not in html
    assert f'action="/projects/{pid}/api-key/generate"' in html
    assert "Regenerate key" not in html


def test_list_shows_prefix_status_dates_and_never_the_hash(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    created = datetime(2026, 11, 1, 9, 5, tzinfo=timezone.utc)
    used = datetime(2026, 11, 28, 17, 45, tzinfo=timezone.utc)
    _, prefix, key_hash = add_key(migrated_app, pid, created=created, last_used=used)
    html = tab(client, pid)
    assert f"evaas_live_{prefix}&hellip;" in html or f"evaas_live_{prefix}…" in html
    assert "Active</span>" in rows_of(html)[0] and "2026-11-01 09:05" in html and "2026-11-28 17:45" in html
    assert key_hash not in html and KEY_RE.search(html) is None


def test_never_used_key_says_never(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    add_key(migrated_app, pid)
    assert "Never" in tab(client, pid)


def test_dates_are_shown_in_utc_whatever_the_database_session_zone(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    plus3 = timezone(timedelta(hours=3))
    add_key(migrated_app, pid, created=datetime(2026, 11, 1, 12, 0, tzinfo=plus3))
    assert "2026-11-01 09:00" in tab(client, pid)


def test_revoked_key_is_flagged_with_its_revocation_time_and_has_no_revoke_link(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    key_id, _, _ = add_key(migrated_app, pid, status="revoked")
    html = tab(client, pid)
    assert "Revoked" in html and "2026-11-20 08:30" in html
    assert f"/api-key/{key_id}/revoke" not in html


def test_active_key_has_revoke_and_regenerate_links_and_no_generate_form(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    key_id, _, _ = add_key(migrated_app, pid)
    html = tab(client, pid)
    assert f'href="/projects/{pid}/api-key/{key_id}/revoke"' in html
    assert f'href="/projects/{pid}/api-key/regenerate"' in html
    assert f'action="/projects/{pid}/api-key/generate"' not in html


def test_only_revoked_keys_offers_generate_again(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    add_key(migrated_app, pid, status="revoked")
    html = tab(client, pid)
    assert f'action="/projects/{pid}/api-key/generate"' in html
    assert "Regenerate key" not in html


def test_newest_key_is_listed_first(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    _, old_prefix, _ = add_key(migrated_app, pid, status="revoked", created=datetime(2026, 10, 1, tzinfo=timezone.utc))
    _, new_prefix, _ = add_key(migrated_app, pid, created=datetime(2026, 11, 1, tzinfo=timezone.utc))
    rows = rows_of(tab(client, pid))
    assert len(rows) == 2
    assert new_prefix in rows[0] and old_prefix in rows[1]


def test_other_projects_keys_are_not_listed(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    other = add_project(migrated_app, "alice@example.com", "Q")
    add_key(migrated_app, pid)
    _, other_prefix, _ = add_key(migrated_app, other)
    html = tab(client, pid)
    assert other_prefix not in html and len(rows_of(html)) == 1


def test_list_is_capped_and_says_so(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for i in range(27):
        add_key(migrated_app, pid, status="revoked", created=base + timedelta(days=i))
    add_key(migrated_app, pid, created=base + timedelta(days=100))
    html = tab(client, pid)
    assert len(rows_of(html)) == 25 and "Showing the 25 most recent keys" in html
    assert "Regenerate key" in html  # the active key counts even if it were hidden


def test_other_tabs_do_not_list_keys(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")
    _, prefix, _ = add_key(migrated_app, pid)
    for name in ("settings", "senders", "usage"):
        assert prefix not in client.get(f"/projects/{pid}?tab={name}").get_data(as_text=True)


def test_other_users_cannot_see_the_tab(migrated_app):
    signed_in(migrated_app, "alice@example.com")
    pid = add_project(migrated_app, "alice@example.com", "Alice project")
    _, prefix, _ = add_key(migrated_app, pid)
    bob = signed_in(migrated_app, "bob@example.com")
    resp = bob.get(f"/projects/{pid}?tab=api-key")
    assert resp.status_code == 404 and prefix not in resp.get_data(as_text=True)


def test_disabled_project_still_lists_keys(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P", status="disabled")
    _, prefix, _ = add_key(migrated_app, pid)
    assert prefix in tab(client, pid)


def test_full_flow_generate_revoke_generate_regenerate(migrated_app):
    client = signed_in(migrated_app)
    pid = add_project(migrated_app, "alice@example.com", "P")

    # generate from the button
    resp = client.post(f"/projects/{pid}/api-key/generate")
    first = KEY_RE.search(resp.get_data(as_text=True)).group(0)
    html = tab(client, pid)
    assert first.split("_")[2] in html and first.rsplit("_", 1)[1] not in html

    # revoke through the link on the tab
    revoke_path = re.search(r'href="(/projects/\d+/api-key/\d+/revoke)"', html).group(1)
    assert client.get(revoke_path).status_code == 200
    assert client.post(revoke_path).status_code == 302
    html = tab(client, pid)
    assert "API key revoked" in html and "Revoked" in html
    assert f'action="/projects/{pid}/api-key/generate"' in html

    # generate again, then regenerate through the link
    client.post(f"/projects/{pid}/api-key/generate")
    html = tab(client, pid)
    regen = re.search(r'href="(/projects/\d+/api-key/regenerate)"', html).group(1)
    assert client.post(regen).status_code == 200
    html = tab(client, pid)
    assert len(rows_of(html)) == 3
    assert sum("Active</span>" in row for row in rows_of(html)) == 1
