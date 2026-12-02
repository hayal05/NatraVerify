"""get_owned_project_or_404 (Task 2.1.3).

The first group needs no database: those cases abort before any query runs.
The second group runs on a real PostgreSQL schema (skipped without TEST_DATABASE_URL).
"""
import pytest
from flask import g
from werkzeug.exceptions import NotFound

from app.extensions import db
from app.models import Project, User
from app.auth import login_required
from app.projects import get_owned_project_or_404

PASSWORD = "correct horse battery"


class _FakeUser:
    id = 1


# ---- No database needed -------------------------------------------------------


def test_signed_out_gets_404(make_app):
    app = make_app()
    with app.test_request_context("/"):
        g.user = None
        with pytest.raises(NotFound):
            get_owned_project_or_404(1)


@pytest.mark.parametrize(
    "bad_id", [0, -1, 2**31, 2**63, "1", None, 1.0, True, [1]]
)
def test_invalid_ids_get_404_without_a_query(make_app, bad_id):
    app = make_app()
    with app.test_request_context("/"):
        g.user = _FakeUser()
        # With no real database behind the app, a query would raise something
        # other than NotFound, so this also proves no query was attempted.
        with pytest.raises(NotFound):
            get_owned_project_or_404(bad_id)


# ---- Real PostgreSQL ------------------------------------------------------------


@pytest.fixture
def access_app(migrated_app):
    """Migrated database plus a throwaway route that uses the helper."""

    @migrated_app.get("/_test/projects/<int:project_id>")
    @login_required
    def _show(project_id):
        project = get_owned_project_or_404(project_id)
        return {"id": project.id, "name": project.name}

    return migrated_app


def _register(app, email):
    client = app.test_client()
    resp = client.post(
        "/register",
        data={"email": email, "password": PASSWORD, "confirm_password": PASSWORD},
    )
    assert resp.status_code == 302
    return client


def _add_project(app, email, name):
    with app.app_context():
        user = db.session.query(User).filter_by(email=email).one()
        project = Project(user_id=user.id, name=name)
        db.session.add(project)
        db.session.commit()
        return project.id


def test_owner_gets_project(access_app):
    client = _register(access_app, "a@example.com")
    pid = _add_project(access_app, "a@example.com", "Alpha")
    resp = client.get(f"/_test/projects/{pid}")
    assert resp.status_code == 200
    assert resp.get_json() == {"id": pid, "name": "Alpha"}


def test_other_users_project_is_404_not_403(access_app):
    owner = _register(access_app, "a@example.com")
    other = _register(access_app, "b@example.com")
    pid = _add_project(access_app, "a@example.com", "Alpha")
    assert owner.get(f"/_test/projects/{pid}").status_code == 200
    resp = other.get(f"/_test/projects/{pid}")
    assert resp.status_code == 404


def test_other_users_project_looks_like_a_missing_one(access_app):
    owner = _register(access_app, "a@example.com")
    other = _register(access_app, "b@example.com")
    pid = _add_project(access_app, "a@example.com", "Alpha")
    other.get("/dashboard")  # shows (and so clears) the one-time "Account created" flash
    missing = other.get("/_test/projects/999999")
    foreign = other.get(f"/_test/projects/{pid}")
    assert missing.status_code == foreign.status_code == 404
    assert missing.get_data() == foreign.get_data()


def test_unknown_and_oversized_ids_are_404(access_app):
    client = _register(access_app, "a@example.com")
    assert client.get("/_test/projects/424242").status_code == 404
    assert client.get(f"/_test/projects/{2**40}").status_code == 404  # no DB error
    assert client.get("/_test/projects/0").status_code == 404


def test_signed_out_is_redirected_by_login_required(access_app):
    pid = _add_project_for_new_user(access_app)
    resp = access_app.test_client().get(f"/_test/projects/{pid}")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


def test_disabled_project_is_still_returned(access_app):
    # Disabled projects stay visible to their owner (they can re-enable them).
    client = _register(access_app, "a@example.com")
    pid = _add_project(access_app, "a@example.com", "Alpha")
    with access_app.app_context():
        db.session.get(Project, pid).status = "disabled"
        db.session.commit()
    assert client.get(f"/_test/projects/{pid}").status_code == 200


def _add_project_for_new_user(app):
    _register(app, "owner@example.com")
    return _add_project(app, "owner@example.com", "Alpha")
