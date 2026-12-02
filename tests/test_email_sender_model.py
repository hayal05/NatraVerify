"""EmailSender model (Task 3.2.2).

DB behaviour is checked on a schema built with ``create_all``; the migration is
tested in Task 3.2.3.
"""
import pytest
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import SENDER_SLOT_NAMES, SENDER_STATUSES, EmailSender, Project, User

CIPHERTEXT = "gAAAAABfake-ciphertext"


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


def make_sender(project, **kw):
    kw.setdefault("slot", "primary")
    kw.setdefault("gmail_address", "Sender@Gmail.com")
    kw.setdefault("encrypted_refresh_token", CIPHERTEXT)
    s = EmailSender(project_id=project.id, **kw)
    db.session.add(s)
    db.session.commit()
    return s


def test_constants():
    assert SENDER_STATUSES == ("connected", "needs_reconnect", "error")
    assert SENDER_SLOT_NAMES == ("primary", "backup")


def test_defaults_and_address_lowercased(model_app):
    with model_app.app_context():
        s = make_sender(make_project())
        db.session.refresh(s)
        assert s.status == "connected" and s.gmail_address == "sender@gmail.com"
        assert s.created_at.tzinfo is not None and s.updated_at is not None
        assert s.last_tested_at is None and s.last_error is None


def test_server_defaults_apply_to_raw_inserts(model_app):
    with model_app.app_context():
        p = make_project()
        db.session.execute(
            db.text(
                "INSERT INTO email_senders (project_id, slot, gmail_address, encrypted_refresh_token)"
                " VALUES (:p, 'backup', 'a@gmail.com', 'ct')"
            ),
            {"p": p.id},
        )
        db.session.commit()
        s = EmailSender.query.one()
        assert s.status == "connected" and s.created_at is not None and s.updated_at is not None


def test_updated_at_changes_on_update(model_app):
    with model_app.app_context():
        s = make_sender(make_project())
        before = s.updated_at
        db.session.execute(db.text("SELECT pg_sleep(0.05)"))
        s.status = "error"
        s.last_error = "temporary"
        db.session.commit()
        db.session.refresh(s)
        assert s.updated_at > before


@pytest.mark.parametrize("missing", ["slot", "gmail_address", "encrypted_refresh_token"])
def test_required_columns(model_app, missing):
    with model_app.app_context():
        p = make_project()
        kw = {"slot": "primary", "gmail_address": "a@gmail.com", "encrypted_refresh_token": "ct"}
        kw[missing] = None
        db.session.add(EmailSender(project_id=p.id, **kw))
        with pytest.raises(IntegrityError):
            db.session.commit()


def test_project_required_and_must_exist(model_app):
    with model_app.app_context():
        for pid in (None, 9999):
            db.session.add(EmailSender(project_id=pid, slot="primary", gmail_address="a@g.com",
                                       encrypted_refresh_token="ct"))
            with pytest.raises(IntegrityError):
                db.session.commit()
            db.session.rollback()


def test_duplicate_slot_rejected_but_other_slot_and_project_allowed(model_app):
    with model_app.app_context():
        p1, p2 = make_project(name="One"), make_project(name="Two")
        make_sender(p1, slot="primary")
        make_sender(p1, slot="backup")
        make_sender(p2, slot="primary")
        db.session.add(EmailSender(project_id=p1.id, slot="primary", gmail_address="b@g.com",
                                   encrypted_refresh_token="ct"))
        with pytest.raises(IntegrityError):
            db.session.commit()


@pytest.mark.parametrize(
    "bad",
    [
        {"slot": "third"},
        {"slot": ""},
        {"status": "disabled"},
        {"gmail_address": ""},
        {"encrypted_refresh_token": ""},
    ],
)
def test_check_constraints(model_app, bad):
    with model_app.app_context():
        p = make_project()
        kw = {"slot": "primary", "gmail_address": "a@gmail.com", "encrypted_refresh_token": "ct", **bad}
        db.session.add(EmailSender(project_id=p.id, **kw))
        with pytest.raises(IntegrityError):
            db.session.commit()


def test_database_rejects_uppercase_address_on_raw_insert(model_app):
    with model_app.app_context():
        p = make_project()
        with pytest.raises(IntegrityError):
            db.session.execute(
                db.text(
                    "INSERT INTO email_senders (project_id, slot, gmail_address, encrypted_refresh_token)"
                    " VALUES (:p, 'primary', 'A@Gmail.com', 'ct')"
                ),
                {"p": p.id},
            )


def test_deleting_project_deletes_its_senders(model_app):
    with model_app.app_context():
        p = make_project()
        make_sender(p, slot="primary")
        make_sender(p, slot="backup")
        db.session.delete(p)
        db.session.commit()
        assert EmailSender.query.count() == 0


def test_deleting_user_cascades_through_project(model_app):
    with model_app.app_context():
        p = make_project()
        make_sender(p)
        db.session.delete(db.session.get(User, p.user_id))
        db.session.commit()
        assert EmailSender.query.count() == 0


def test_repr_never_includes_token_or_address(model_app):
    with model_app.app_context():
        s = make_sender(make_project())
        text = repr(s)
        assert CIPHERTEXT not in text and "gmail.com" not in text
        assert f"project={s.project_id}" in text and "primary" in text
