"""Project model (Task 2.1.1).

DB-level behaviour is checked on a real PostgreSQL schema built with
``create_all``; the migration itself is tested in Task 2.1.2.
"""
import pytest
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import (
    DEFAULT_LINK_EXPIRY_MINUTES,
    DEFAULT_OTP_EXPIRY_MINUTES,
    DEFAULT_OTP_MAX_ATTEMPTS,
    DEFAULT_OTP_MAX_RESENDS,
    DEFAULT_OTP_RESEND_COOLDOWN_SECONDS,
    Project,
    User,
)


@pytest.fixture
def model_app(pg_app):
    with pg_app.app_context():
        db.create_all()
    return pg_app


def make_user(email="owner@example.com"):
    u = User(email=email, password_hash="x")
    db.session.add(u)
    db.session.commit()
    return u


def test_defaults_applied(model_app):
    with model_app.app_context():
        u = make_user()
        p = Project(user_id=u.id, name="My app")
        db.session.add(p)
        db.session.commit()
        db.session.refresh(p)
        assert p.status == "active" and p.is_active
        assert p.description is None
        assert p.created_at is not None and p.created_at.tzinfo is not None
        assert p.otp_expiry_minutes == DEFAULT_OTP_EXPIRY_MINUTES
        assert p.otp_max_attempts == DEFAULT_OTP_MAX_ATTEMPTS
        assert p.link_expiry_minutes == DEFAULT_LINK_EXPIRY_MINUTES
        assert p.otp_resend_cooldown_seconds == DEFAULT_OTP_RESEND_COOLDOWN_SECONDS == 60
        assert p.otp_max_resends == DEFAULT_OTP_MAX_RESENDS == 3
        assert p.redirect_allowlist == ""


def test_server_defaults_apply_to_raw_inserts(model_app):
    with model_app.app_context():
        u = make_user()
        db.session.execute(
            db.text("INSERT INTO projects (user_id, name) VALUES (:u, 'raw')"), {"u": u.id}
        )
        db.session.commit()
        p = Project.query.one()
        assert p.status == "active"
        assert (p.otp_expiry_minutes, p.otp_max_attempts, p.link_expiry_minutes) == (
            DEFAULT_OTP_EXPIRY_MINUTES, DEFAULT_OTP_MAX_ATTEMPTS, DEFAULT_LINK_EXPIRY_MINUTES,
        )
        assert (p.otp_resend_cooldown_seconds, p.otp_max_resends) == (
            DEFAULT_OTP_RESEND_COOLDOWN_SECONDS, DEFAULT_OTP_MAX_RESENDS,
        )
        assert p.redirect_allowlist == ""


def test_name_is_stripped():
    assert Project(name="  Shop  ").name == "Shop"


def test_name_and_user_required(model_app):
    with model_app.app_context():
        u = make_user()
        db.session.add(Project(user_id=u.id, name=None))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        db.session.add(Project(user_id=None, name="orphan"))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_foreign_key_rejects_unknown_user(model_app):
    with model_app.app_context():
        db.session.add(Project(user_id=9999, name="ghost"))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


@pytest.mark.parametrize("field,value", [
    ("status", "archived"),
    ("otp_expiry_minutes", 0),
    ("otp_max_attempts", 0),
    ("link_expiry_minutes", -1),
    ("otp_resend_cooldown_seconds", 0),
    ("otp_resend_cooldown_seconds", -5),
    ("otp_max_resends", -1),
])
def test_database_rejects_invalid_values(model_app, field, value):
    with model_app.app_context():
        u = make_user()
        db.session.add(Project(user_id=u.id, name="bad", **{field: value}))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_disabled_status_allowed(model_app):
    with model_app.app_context():
        u = make_user()
        p = Project(user_id=u.id, name="off", status="disabled")
        db.session.add(p)
        db.session.commit()
        assert not p.is_active


def test_deleting_user_cascades_to_projects(model_app):
    with model_app.app_context():
        u = make_user()
        other = make_user("other@example.com")
        db.session.add_all([Project(user_id=u.id, name="a"), Project(user_id=u.id, name="b"),
                            Project(user_id=other.id, name="keep")])
        db.session.commit()
        db.session.execute(db.text("DELETE FROM users WHERE id = :i"), {"i": u.id})
        db.session.commit()
        assert [p.name for p in Project.query.all()] == ["keep"]


def test_same_name_allowed_across_and_within_users(model_app):
    # Names are labels, not identifiers; ids identify projects.
    with model_app.app_context():
        u = make_user()
        other = make_user("other@example.com")
        db.session.add_all([Project(user_id=u.id, name="Same"), Project(user_id=u.id, name="Same"),
                            Project(user_id=other.id, name="Same")])
        db.session.commit()
        assert Project.query.count() == 3


def test_repr_has_no_name_or_description():
    r = repr(Project(id=1, user_id=2, name="Secret Name", description="private", status="active"))
    assert "Secret Name" not in r and "private" not in r


def test_zero_resends_is_allowed_by_the_database(model_app):
    """Task 4.3.1: 0 is how a project turns resend off, so the check is >= 0."""
    with model_app.app_context():
        u = make_user()
        db.session.add(Project(user_id=u.id, name="no resend", otp_max_resends=0))
        db.session.commit()
        assert Project.query.one().otp_max_resends == 0


def test_resend_columns_are_required(model_app):
    with model_app.app_context():
        u = make_user()
        for field in ("otp_resend_cooldown_seconds", "otp_max_resends"):
            db.session.execute(
                db.text("INSERT INTO projects (user_id, name) VALUES (:u, 'x')"), {"u": u.id}
            )
            db.session.commit()
            with pytest.raises(IntegrityError):
                db.session.execute(db.text(f"UPDATE projects SET {field} = NULL"))
                db.session.commit()
            db.session.rollback()
            db.session.execute(db.text("DELETE FROM projects"))
            db.session.commit()


def test_redirect_allowlist_is_required_and_keeps_text_as_given(model_app):
    """Task 4.4.6.2: NOT NULL, default empty, stored byte for byte (no normalising here)."""
    with model_app.app_context():
        u = make_user()
        # Raw SQL: the ORM turns an explicit None into the column default.
        with pytest.raises(IntegrityError):
            db.session.execute(
                db.text("INSERT INTO projects (user_id, name, redirect_allowlist) "
                        "VALUES (:u, 'No list', NULL)"), {"u": u.id})
        db.session.rollback()

        raw = "https://app.example.com/done\r\nhttps://app.example.com/other?x=1\n"
        p = Project(user_id=u.id, name="With list", redirect_allowlist=raw)
        db.session.add(p)
        db.session.commit()
        db.session.refresh(p)
        assert p.redirect_allowlist == raw
