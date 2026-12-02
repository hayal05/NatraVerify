import pytest
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import User


def test_email_is_stripped_and_lowercased(migrated_app):
    with migrated_app.app_context():
        u = User(email="  Alice@Example.COM ", password_hash="x")
        db.session.add(u)
        db.session.commit()
        assert u.email == "alice@example.com"


def test_defaults_applied(migrated_app):
    with migrated_app.app_context():
        u = User(email="a@example.com", password_hash="x")
        db.session.add(u)
        db.session.commit()
        db.session.refresh(u)
        assert u.is_active is True
        assert u.created_at is not None and u.created_at.tzinfo is not None
        assert u.id == 1


def test_duplicate_email_rejected_case_insensitively(migrated_app):
    with migrated_app.app_context():
        db.session.add(User(email="dup@example.com", password_hash="x"))
        db.session.commit()
        db.session.add(User(email="DUP@example.com", password_hash="x"))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_database_rejects_uppercase_email_even_bypassing_model(migrated_app):
    with migrated_app.app_context():
        with pytest.raises(IntegrityError):
            db.session.execute(
                db.text("INSERT INTO users (email, password_hash) VALUES ('Bad@Example.com', 'x')")
            )
        db.session.rollback()


def test_email_and_password_hash_required(migrated_app):
    with migrated_app.app_context():
        db.session.add(User(email="n@example.com", password_hash=None))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_repr_does_not_leak_password_hash():
    assert "secret-hash" not in repr(User(email="a@example.com", password_hash="secret-hash"))
