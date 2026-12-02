"""ApiKey model (Task 2.2.1).

DB-level behaviour is checked on a real PostgreSQL schema built with
``create_all``; the migration itself is tested in Task 2.2.2.
"""
import hashlib
from datetime import datetime, timezone

import pytest
from sqlalchemy.exc import DataError, IntegrityError

from app.extensions import db
from app.models import API_KEY_STATUSES, ApiKey, Project, User

HASH_A = hashlib.sha256(b"key-a").hexdigest()
HASH_B = hashlib.sha256(b"key-b").hexdigest()


@pytest.fixture
def model_app(pg_app):
    with pg_app.app_context():
        db.create_all()
    return pg_app


def make_project(email="owner@example.com", name="My app"):
    u = db.session.query(User).filter_by(email=email).one_or_none()
    if u is None:
        u = User(email=email, password_hash="x")
        db.session.add(u)
        db.session.commit()
    p = Project(user_id=u.id, name=name)
    db.session.add(p)
    db.session.commit()
    return p


def make_key(project, **kw):
    kw.setdefault("key_prefix", "abc12345")
    kw.setdefault("key_hash", HASH_A)
    key = ApiKey(project_id=project.id, **kw)
    db.session.add(key)
    db.session.commit()
    return key


def test_constants():
    assert API_KEY_STATUSES == ("active", "revoked")


def test_defaults_applied(model_app):
    with model_app.app_context():
        key = make_key(make_project())
        db.session.refresh(key)
        assert key.status == "active" and key.is_active
        assert key.created_at is not None and key.created_at.tzinfo is not None
        assert key.revoked_at is None and key.last_used_at is None


def test_server_defaults_apply_to_raw_inserts(model_app):
    with model_app.app_context():
        p = make_project()
        db.session.execute(
            db.text("INSERT INTO api_keys (project_id, key_prefix, key_hash) VALUES (:p, 'raw', :h)"),
            {"p": p.id, "h": HASH_A},
        )
        db.session.commit()
        key = ApiKey.query.one()
        assert key.status == "active" and key.created_at is not None


def test_required_columns(model_app):
    with model_app.app_context():
        p = make_project()
        for kw in (
            {"project_id": None, "key_prefix": "a", "key_hash": HASH_A},
            {"project_id": p.id, "key_prefix": None, "key_hash": HASH_A},
            {"project_id": p.id, "key_prefix": "a", "key_hash": None},
        ):
            db.session.add(ApiKey(**kw))
            with pytest.raises(IntegrityError):
                db.session.commit()
            db.session.rollback()


def test_foreign_key_rejects_unknown_project(model_app):
    with model_app.app_context():
        db.session.add(ApiKey(project_id=9999, key_prefix="a", key_hash=HASH_A))
        with pytest.raises(IntegrityError):
            db.session.commit()


def test_key_hash_must_be_unique(model_app):
    with model_app.app_context():
        p1, p2 = make_project(name="One"), make_project(name="Two")
        make_key(p1, key_hash=HASH_A)
        db.session.add(ApiKey(project_id=p2.id, key_prefix="other", key_hash=HASH_A))
        with pytest.raises(IntegrityError):
            db.session.commit()


def test_same_prefix_is_allowed_if_hashes_differ(model_app):
    with model_app.app_context():
        p = make_project()
        make_key(p, key_prefix="same", key_hash=HASH_A)
        make_key(p, key_prefix="same", key_hash=HASH_B, status="revoked", revoked_at=datetime.now(timezone.utc))
        assert ApiKey.query.count() == 2


@pytest.mark.parametrize(
    "bad_hash",
    [
        "",
        "abc",
        "A" * 64,  # uppercase hex
        "g" * 64,  # not hex
        "a" * 63,
        "a" * 65,
        "evaas_live_abc12345_" + "x" * 43,  # a plaintext key
    ],
)
def test_database_rejects_a_key_hash_that_is_not_sha256_hex(model_app, bad_hash):
    with model_app.app_context():
        db.session.add(ApiKey(project_id=make_project().id, key_prefix="a", key_hash=bad_hash))
        # 65 characters is refused by the column width (DataError), the rest by the check.
        with pytest.raises((IntegrityError, DataError)):
            db.session.commit()


def test_database_rejects_empty_prefix(model_app):
    with model_app.app_context():
        db.session.add(ApiKey(project_id=make_project().id, key_prefix="", key_hash=HASH_A))
        with pytest.raises(IntegrityError):
            db.session.commit()


def test_database_rejects_unknown_status(model_app):
    with model_app.app_context():
        db.session.add(ApiKey(project_id=make_project().id, key_prefix="a", key_hash=HASH_A, status="paused"))
        with pytest.raises(IntegrityError):
            db.session.commit()


def test_revoked_status_and_revoked_at_must_agree(model_app):
    with model_app.app_context():
        p = make_project()
        now = datetime.now(timezone.utc)
        # revoked without a time, and active with a time, are both invalid
        for kw in ({"status": "revoked"}, {"status": "active", "revoked_at": now}):
            db.session.add(ApiKey(project_id=p.id, key_prefix="a", key_hash=HASH_A, **kw))
            with pytest.raises(IntegrityError):
                db.session.commit()
            db.session.rollback()
        key = make_key(p, status="revoked", revoked_at=now)
        assert not key.is_active and key.revoked_at is not None


def test_last_used_at_can_be_set_on_any_key(model_app):
    with model_app.app_context():
        key = make_key(make_project())
        key.last_used_at = datetime.now(timezone.utc)
        db.session.commit()
        db.session.refresh(key)
        assert key.last_used_at.tzinfo is not None


def test_deleting_a_project_cascades_to_its_keys(model_app):
    with model_app.app_context():
        p1, p2 = make_project(name="One"), make_project(name="Two")
        make_key(p1, key_hash=HASH_A)
        make_key(p2, key_hash=HASH_B, key_prefix="keep")
        db.session.delete(p1)
        db.session.commit()
        assert [k.key_prefix for k in ApiKey.query.all()] == ["keep"]


def test_deleting_a_user_cascades_through_projects_to_keys(model_app):
    with model_app.app_context():
        p = make_project()
        make_key(p)
        db.session.delete(db.session.get(User, p.user_id))
        db.session.commit()
        assert ApiKey.query.count() == 0 and Project.query.count() == 0


def test_repr_has_no_hash_or_prefix(model_app):
    key = ApiKey(id=3, project_id=7, key_prefix="abc12345", key_hash=HASH_A, status="active")
    text = repr(key)
    assert HASH_A not in text and "abc12345" not in text and "<ApiKey 3 project=7 active>" == text


def test_only_one_active_key_per_project_but_many_revoked(model_app):
    with model_app.app_context():
        p1, p2 = make_project(name="One"), make_project(name="Two")
        now = datetime.now(timezone.utc)
        make_key(p1, key_hash=HASH_A)
        make_key(p1, key_hash=HASH_B, status="revoked", revoked_at=now)
        make_key(p1, key_hash="c" * 64, status="revoked", revoked_at=now)
        make_key(p2, key_hash="d" * 64)  # another project may have its own active key
        db.session.add(ApiKey(project_id=p1.id, key_prefix="dup", key_hash="e" * 64))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        assert ApiKey.query.filter_by(project_id=p1.id).count() == 3


def test_a_new_active_key_is_allowed_once_the_old_one_is_revoked(model_app):
    with model_app.app_context():
        p = make_project()
        old = make_key(p, key_hash=HASH_A)
        old.status, old.revoked_at = "revoked", datetime.now(timezone.utc)
        db.session.commit()
        make_key(p, key_hash=HASH_B)
        assert ApiKey.query.filter_by(project_id=p.id, status="active").count() == 1
