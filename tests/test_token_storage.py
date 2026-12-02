"""Task 3.2 test: encrypted token storage, end to end on a real PostgreSQL schema.

Single checks live in ``test_crypto.py`` (helper), ``test_email_sender_model.py`` (columns,
duplicate slot), ``test_email_sender_token.py`` (accessors) and ``test_sender_save.py``
(callback upsert). This file covers what only shows across a restart: the same database
read by an app with the right key, a rotated key list and a wrong key.
"""
import pytest
import sqlalchemy as sa
from cryptography.fernet import Fernet
from sqlalchemy.exc import IntegrityError

from app.crypto import TokenDecryptionError
from app.extensions import db
from app.models import EmailSender, Project, User

TOKEN = "1//0gStoredRefreshToken-abc123"


def new_key():
    return Fernet.generate_key().decode()


@pytest.fixture
def stored(make_app, clean_db_url):
    """A database holding one sender saved by an app using ``key``; yields (url, key, id)."""
    key = new_key()
    app = make_app(DATABASE_URL=clean_db_url, TOKEN_ENCRYPTION_KEY=key)
    with app.app_context():
        db.create_all()
        user = User(email="o@example.com", password_hash="x")
        db.session.add(user)
        db.session.commit()
        project = Project(user_id=user.id, name="p")
        db.session.add(project)
        db.session.commit()
        sender = EmailSender(project_id=project.id, slot="primary", gmail_address="a@gmail.com")
        sender.set_refresh_token(TOKEN)
        db.session.add(sender)
        db.session.commit()
        sender_id, project_id = sender.id, project.id
        db.session.remove()
        db.engine.dispose()
    yield clean_db_url, key, sender_id, project_id


def read_token(make_app, url, key, sender_id):
    app = make_app(DATABASE_URL=url, TOKEN_ENCRYPTION_KEY=key)
    try:
        with app.app_context():
            return db.session.get(EmailSender, sender_id).get_refresh_token()
    finally:
        with app.app_context():
            db.session.remove()
            db.engine.dispose()


def test_round_trip_after_restart_with_the_same_key(make_app, stored):
    url, key, sender_id, _ = stored
    assert read_token(make_app, url, key, sender_id) == TOKEN


def test_no_plaintext_anywhere_in_the_database(make_app, stored):
    url, _, _, _ = stored
    app = make_app(DATABASE_URL=url)
    with app.app_context():
        tables = [t for t in sa.inspect(db.engine).get_table_names()]
        dump = " ".join(str(c) for t in tables for r in db.session.execute(sa.text(f'SELECT * FROM "{t}"')) for c in r)
        assert TOKEN not in dump and "gAAAA" in dump  # only Fernet ciphertext is stored
        db.session.remove()
        db.engine.dispose()


def test_wrong_key_fails_cleanly_and_leaves_the_row_unchanged(make_app, stored):
    url, _, sender_id, _ = stored
    with pytest.raises(TokenDecryptionError) as exc:
        read_token(make_app, url, new_key(), sender_id)
    assert TOKEN not in str(exc.value)
    app = make_app(DATABASE_URL=url)
    with app.app_context():
        row = db.session.get(EmailSender, sender_id)
        assert row.status == "connected" and row.last_error is None  # reading never changes state
        db.session.remove()
        db.engine.dispose()


def test_key_rotation_new_key_first_old_key_kept(make_app, stored):
    url, old, sender_id, _ = stored
    new = new_key()
    assert read_token(make_app, url, f"{new},{old}", sender_id) == TOKEN
    # Re-encrypt under the new key, then the old key can be dropped.
    app = make_app(DATABASE_URL=url, TOKEN_ENCRYPTION_KEY=f"{new},{old}")
    with app.app_context():
        from app.crypto import get_cipher

        row = db.session.get(EmailSender, sender_id)
        row.encrypted_refresh_token = get_cipher().rotate(row.encrypted_refresh_token)
        db.session.commit()
        db.session.remove()
        db.engine.dispose()
    assert read_token(make_app, url, new, sender_id) == TOKEN
    with pytest.raises(TokenDecryptionError):
        read_token(make_app, url, old, sender_id)


def test_a_second_sender_in_the_same_slot_is_rejected_even_with_a_new_token(make_app, stored):
    url, key, _, project_id = stored
    app = make_app(DATABASE_URL=url, TOKEN_ENCRYPTION_KEY=key)
    with app.app_context():
        dup = EmailSender(project_id=project_id, slot="primary", gmail_address="b@gmail.com")
        dup.set_refresh_token("another-token")
        db.session.add(dup)
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        assert EmailSender.query.count() == 1
        db.session.remove()
        db.engine.dispose()
