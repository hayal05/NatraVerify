"""OAuthState model (Task 3.1.2).

DB-level behaviour runs on a real PostgreSQL schema built with ``create_all``; the
migration itself is tested in ``test_migrations.py``.
"""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import SENDER_SLOT_NAMES, OAuthState, Project, User


def _hash(n=0):
    return hashlib.sha256(f"state-{n}".encode()).hexdigest()


def _in(minutes=10):
    return datetime.now(timezone.utc) + timedelta(minutes=minutes)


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
    p = Project(user_id=u.id, name="My app")
    db.session.add(p)
    db.session.commit()
    return u, p


def add_state(**kw):
    row = OAuthState(**kw)
    db.session.add(row)
    db.session.commit()
    return row


def test_slot_names_match_the_senders_tab():
    from app.projects import SENDER_SLOTS

    assert SENDER_SLOT_NAMES == ("primary", "backup")
    assert tuple(s[0] for s in SENDER_SLOTS) == SENDER_SLOT_NAMES


def test_project_state_defaults(model_app):
    with model_app.app_context():
        user, project = make_project()
        row = add_state(state_hash=_hash(), user_id=user.id, project_id=project.id,
                        slot="primary", expires_at=_in())
        db.session.refresh(row)
        assert row.is_system is False
        assert row.used_at is None
        assert row.created_at is not None and row.created_at.tzinfo is not None
        assert row.expires_at.tzinfo is not None


def test_server_default_for_is_system_applies_to_raw_inserts(model_app):
    with model_app.app_context():
        user, project = make_project()
        db.session.execute(db.text(
            "INSERT INTO oauth_states (state_hash, user_id, project_id, slot, expires_at) "
            "VALUES (:h, :u, :p, 'backup', now())"), {"h": _hash(), "u": user.id, "p": project.id})
        db.session.commit()
        assert db.session.execute(db.text("SELECT is_system FROM oauth_states")).scalar() is False


def test_system_state_has_no_project_and_no_slot(model_app):
    with model_app.app_context():
        user, _ = make_project()
        row = add_state(state_hash=_hash(), user_id=user.id, is_system=True, expires_at=_in())
        assert row.project_id is None and row.slot is None and row.is_system is True


def test_both_slots_are_accepted(model_app):
    with model_app.app_context():
        user, project = make_project()
        for n, slot in enumerate(SENDER_SLOT_NAMES):
            add_state(state_hash=_hash(n), user_id=user.id, project_id=project.id,
                      slot=slot, expires_at=_in())
        assert db.session.query(OAuthState).count() == 2


@pytest.mark.parametrize("kwargs", [
    {"project": True, "slot": "third"},          # unknown slot
    {"project": True, "slot": None},             # project without a slot
    {"project": False, "slot": "primary"},       # slot without a project
    {"project": False, "slot": None},            # neither project nor system
    {"project": True, "slot": "primary", "is_system": True},   # system with a project
    {"project": False, "slot": "primary", "is_system": True},  # system with a slot
    {"project": True, "slot": None, "is_system": True},        # system with a project, no slot
])
def test_invalid_targets_are_rejected(model_app, kwargs):
    with model_app.app_context():
        user, project = make_project()
        with pytest.raises(IntegrityError):
            add_state(state_hash=_hash(), user_id=user.id,
                      project_id=project.id if kwargs["project"] else None,
                      slot=kwargs["slot"], is_system=kwargs.get("is_system", False),
                      expires_at=_in())
        db.session.rollback()
        assert db.session.query(OAuthState).count() == 0


def test_expiry_is_required(model_app):
    with model_app.app_context():
        user, project = make_project()
        with pytest.raises(IntegrityError):
            add_state(state_hash=_hash(), user_id=user.id, project_id=project.id, slot="primary")


def test_state_hash_must_be_a_sha256_hex_digest(model_app):
    with model_app.app_context():
        user, project = make_project()
        for bad in (secrets.token_urlsafe(32), _hash().upper(), _hash()[:-1], "", _hash() + "0"):
            with pytest.raises(IntegrityError):
                add_state(state_hash=bad, user_id=user.id, project_id=project.id,
                          slot="primary", expires_at=_in())
            db.session.rollback()
        assert db.session.query(OAuthState).count() == 0


def test_state_hash_is_unique(model_app):
    with model_app.app_context():
        user, project = make_project()
        add_state(state_hash=_hash(), user_id=user.id, project_id=project.id,
                  slot="primary", expires_at=_in())
        with pytest.raises(IntegrityError):
            add_state(state_hash=_hash(), user_id=user.id, project_id=project.id,
                      slot="backup", expires_at=_in())


def test_unknown_user_or_project_is_rejected(model_app):
    with model_app.app_context():
        user, project = make_project()
        with pytest.raises(IntegrityError):
            add_state(state_hash=_hash(1), user_id=user.id + 100, project_id=project.id,
                      slot="primary", expires_at=_in())
        db.session.rollback()
        with pytest.raises(IntegrityError):
            add_state(state_hash=_hash(2), user_id=user.id, project_id=project.id + 100,
                      slot="primary", expires_at=_in())


def test_used_at_can_be_set(model_app):
    with model_app.app_context():
        user, project = make_project()
        row = add_state(state_hash=_hash(), user_id=user.id, project_id=project.id,
                        slot="primary", expires_at=_in())
        row.used_at = datetime.now(timezone.utc)
        db.session.commit()
        db.session.refresh(row)
        assert row.used_at is not None


def test_many_states_per_slot_are_allowed(model_app):
    # A person can start the flow twice; only single use is enforced (Task 3.1.3).
    with model_app.app_context():
        user, project = make_project()
        for n in range(3):
            add_state(state_hash=_hash(n), user_id=user.id, project_id=project.id,
                      slot="primary", expires_at=_in())
        assert db.session.query(OAuthState).count() == 3


def test_states_cascade_when_the_project_or_user_is_deleted(model_app):
    with model_app.app_context():
        user, project = make_project()
        _, other = make_project("other@example.com")
        add_state(state_hash=_hash(1), user_id=user.id, project_id=project.id, slot="primary", expires_at=_in())
        add_state(state_hash=_hash(2), user_id=user.id, is_system=True, expires_at=_in())
        add_state(state_hash=_hash(3), user_id=other.user_id, project_id=other.id, slot="primary", expires_at=_in())
        db.session.delete(project)
        db.session.commit()
        assert {r.state_hash for r in db.session.query(OAuthState)} == {_hash(2), _hash(3)}
        db.session.delete(db.session.get(User, user.id))
        db.session.commit()
        assert {r.state_hash for r in db.session.query(OAuthState)} == {_hash(3)}


def test_repr_has_no_hash(model_app):
    with model_app.app_context():
        user, project = make_project()
        row = add_state(state_hash=_hash(), user_id=user.id, project_id=project.id,
                        slot="primary", expires_at=_in())
        text = repr(row)
        assert _hash() not in text and str(row.state_hash) not in text
        assert "project=" in text and "slot=primary" in text
        sysrow = add_state(state_hash=_hash(5), user_id=user.id, is_system=True, expires_at=_in())
        assert "system" in repr(sysrow) and _hash(5) not in repr(sysrow)
