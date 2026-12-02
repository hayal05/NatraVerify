"""Shared helpers for the API authentication tests (Tasks 2.3.3 to 2.3.7)."""
from datetime import datetime, timezone

from flask import g, jsonify

from app.api_auth import require_api_key
from app.api_keys import generate_api_key
from app.extensions import db
from app.models import ApiKey, Project, User


def with_auth_probe(app):
    @require_api_key
    def whoami():
        return jsonify({"project_id": g.project.id, "key_id": g.api_key.id})

    app.add_url_rule("/api/v1/_whoami", endpoint="api.whoami", view_func=whoami, methods=["GET", "POST"])
    return app


def bearer(key):
    return {"Authorization": f"Bearer {key}"}


def code_of(resp):
    return resp.get_json()["error"]["code"]


def make_project(email="owner@example.com", name="Shop", status="active"):
    user = db.session.query(User).filter_by(email=email).one_or_none()
    if user is None:
        user = User(email=email, password_hash="x")
        db.session.add(user)
        db.session.commit()
    project = Project(user_id=user.id, name=name, status=status)
    db.session.add(project)
    db.session.commit()
    return project


def make_key(project, status="active"):
    gen = generate_api_key()
    row = ApiKey(project_id=project.id, key_prefix=gen.prefix, key_hash=gen.key_hash, status=status)
    if status == "revoked":
        row.revoked_at = datetime.now(timezone.utc)
    db.session.add(row)
    db.session.commit()
    return gen, row
