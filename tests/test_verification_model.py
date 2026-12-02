"""Verification model (Task 4.1.1). No-DB checks first, then a real PostgreSQL schema via ``create_all``
(the migration is Task 4.1.2)."""
import hashlib
import re
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import DataError, IntegrityError

from app import models
from app.extensions import db
from app.models import (
    VERIFICATION_STATUSES, VERIFICATION_TYPES, Project, User, Verification, new_verification_id,
)

H1 = hashlib.sha256(b"one").hexdigest()
H2 = hashlib.sha256(b"two").hexdigest()


# ---- no database ----

def test_constants():
    assert VERIFICATION_TYPES == ("otp", "link")
    assert VERIFICATION_STATUSES == ("pending", "sent", "verified", "failed", "expired", "locked")


def test_id_format_and_uniqueness():
    ids = {new_verification_id() for _ in range(2000)}
    assert len(ids) == 2000
    assert all(re.fullmatch(r"ver_[a-z0-9]{24}", i) for i in ids)


def test_id_uses_secrets_not_random(monkeypatch):
    calls = []
    monkeypatch.setattr(models.secrets, "choice", lambda alphabet: calls.append(1) or "a")
    assert new_verification_id() == "ver_" + "a" * 24 and len(calls) == 24
    assert "import random" not in open(models.__file__).read()


def test_id_covers_the_whole_alphabet():
    seen = set("".join(new_verification_id()[4:] for _ in range(3000)))
    assert seen == set("abcdefghijklmnopqrstuvwxyz0123456789")


def test_recipient_is_trimmed_and_lowercased_by_the_model():
    assert Verification(recipient="  Bob@Example.COM ").recipient == "bob@example.com"


def test_repr_has_no_recipient_or_hash():
    v = Verification(id="ver_" + "a" * 24, project_id=3, type="otp", status="sent",
                     recipient="bob@example.com", code_hash=H1)
    text = repr(v)
    assert "bob@example.com" not in text and H1 not in text and "ver_" + "a" * 24 in text


# ---- real PostgreSQL ----

@pytest.fixture
def model_app(pg_app):
    with pg_app.app_context():
        db.create_all()
    return pg_app


def make_project(email="owner@example.com"):
    u = db.session.query(User).filter_by(email=email).one_or_none()
    if u is None:
        u = User(email=email, password_hash="x")
        db.session.add(u)
        db.session.commit()
    p = Project(user_id=u.id, name="P")
    db.session.add(p)
    db.session.commit()
    return p


def make(project, **kw):
    kw.setdefault("type", "otp")
    kw.setdefault("recipient", "bob@example.com")
    kw.setdefault("purpose", "signup")
    kw.setdefault("expires_at", datetime.now(timezone.utc) + timedelta(minutes=10))
    if kw["type"] == "otp":
        kw.setdefault("code_hash", H1)
    v = Verification(project_id=project.id, **kw)
    db.session.add(v)
    db.session.commit()
    return v


def test_defaults(model_app):
    with model_app.app_context():
        v = make(make_project())
        db.session.refresh(v)
        assert re.fullmatch(r"ver_[a-z0-9]{24}", v.id)
        assert (v.status, v.attempts, v.max_attempts, v.resend_count) == ("pending", 0, 5, 0)
        assert v.created_at is not None
        assert v.last_sent_at is None and v.verified_at is None and v.sender_slot_used is None
        assert v.token_hash is None


def test_raw_insert_gets_the_server_defaults(model_app):
    with model_app.app_context():
        p = make_project()
        db.session.execute(db.text(
            "INSERT INTO verifications (id, project_id, type, recipient, purpose, expires_at) "
            "VALUES (:i, :p, 'otp', 'a@b.com', 'x', now())"), {"i": "ver_" + "b" * 24, "p": p.id})
        db.session.commit()
        v = db.session.get(Verification, "ver_" + "b" * 24)
        assert (v.status, v.attempts, v.max_attempts, v.resend_count) == ("pending", 0, 5, 0)


def test_link_row_with_a_token_hash(model_app):
    with model_app.app_context():
        v = make(make_project(), type="link", token_hash=H2)
        assert v.token_hash == H2 and v.code_hash is None


@pytest.mark.parametrize("changes", [
    {"id": "ver_short"}, {"id": "VER_" + "a" * 24}, {"id": "ver_" + "A" * 24}, {"id": "xxx_" + "a" * 24},
    {"type": "sms"}, {"status": "done"}, {"status": "PENDING"},
    {"recipient": ""}, {"purpose": ""},
    {"code_hash": "plain-123456"}, {"code_hash": H1.upper()}, {"code_hash": H1[:-1]}, {"code_hash": "123456"},
    {"token_hash": "not-a-hash"},
    {"token_hash": H2},                      # an otp row never has a token hash
    {"type": "link", "code_hash": H1},       # a link row never has a code hash
    {"attempts": -1}, {"max_attempts": 0}, {"attempts": 6, "max_attempts": 5}, {"resend_count": -1},
    {"sender_slot_used": "third"},
    {"status": "verified"},                  # verified needs verified_at
    {"verified_at": datetime(2026, 1, 1, tzinfo=timezone.utc)},  # verified_at needs status verified
])
def test_invalid_rows_are_rejected(model_app, changes):
    with model_app.app_context():
        p = make_project()
        with pytest.raises((IntegrityError, DataError)):
            make(p, **changes)
        db.session.rollback()


def test_valid_edge_values_are_accepted(model_app):
    with model_app.app_context():
        p = make_project()
        now = datetime.now(timezone.utc)
        make(p, status="verified", verified_at=now, sender_slot_used="backup")
        make(p, attempts=5, max_attempts=5, status="locked", code_hash=None)
        make(p, status="sent", last_sent_at=now, resend_count=3, sender_slot_used="primary")
        make(p, type="link", token_hash=H2, status="expired")


def test_recipient_is_lowercase_in_the_database_and_raw_uppercase_is_refused(model_app):
    with model_app.app_context():
        p = make_project()
        assert make(p, recipient=" Mixed@Example.COM ").recipient == "mixed@example.com"
        with pytest.raises(IntegrityError):
            db.session.execute(db.text(
                "INSERT INTO verifications (id, project_id, type, recipient, purpose, expires_at) "
                "VALUES (:i, :p, 'otp', 'A@B.com', 'x', now())"), {"i": "ver_" + "c" * 24, "p": p.id})
        db.session.rollback()


def test_duplicate_id_is_rejected(model_app):
    with model_app.app_context():
        p = make_project()
        make(p, id="ver_" + "d" * 24)
        with pytest.raises(IntegrityError):
            make(p, id="ver_" + "d" * 24)
        db.session.rollback()


def test_unknown_project_is_rejected(model_app):
    with model_app.app_context():
        db.session.add(Verification(project_id=999999, type="otp", recipient="a@b.com", purpose="x",
                                    expires_at=datetime.now(timezone.utc), code_hash=H1))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_two_verifications_may_share_a_recipient_and_a_token_hash_is_indexed(model_app):
    with model_app.app_context():
        p = make_project()
        make(p), make(p)
        names = {r[0] for r in db.session.execute(db.text(
            "SELECT indexname FROM pg_indexes WHERE tablename = 'verifications'"))}
        assert {"ix_verifications_project_id_created_at", "ix_verifications_token_hash"} <= names


def test_rows_disappear_with_their_project_and_with_their_user(model_app):
    with model_app.app_context():
        p = make_project()
        make(p)
        db.session.delete(p)
        db.session.commit()
        assert db.session.query(Verification).count() == 0
        p2 = make_project("second@example.com")
        make(p2)
        db.session.delete(db.session.get(User, p2.user_id))
        db.session.commit()
        assert db.session.query(Verification).count() == 0
