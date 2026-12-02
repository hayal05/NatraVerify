"""EmailSender token accessors (Task 3.2.4). Needs the ORM but not a database."""
import pytest
from cryptography.fernet import Fernet

from app.crypto import TokenCryptoNotConfigured, TokenDecryptionError
from app.models import EmailSender

TOKEN = "1//0gSecretRefreshToken-xyz"


@pytest.fixture
def app_ctx(make_app):
    app = make_app(TOKEN_ENCRYPTION_KEY=Fernet.generate_key().decode())
    with app.app_context():
        yield app


def test_set_then_get_round_trip_and_column_holds_ciphertext(app_ctx):
    s = EmailSender(slot="primary", gmail_address="a@gmail.com")
    s.set_refresh_token(TOKEN)
    assert s.encrypted_refresh_token and TOKEN not in s.encrypted_refresh_token
    assert s.get_refresh_token() == TOKEN


def test_setting_again_replaces_the_old_token(app_ctx):
    s = EmailSender(slot="primary", gmail_address="a@gmail.com")
    s.set_refresh_token(TOKEN)
    first = s.encrypted_refresh_token
    s.set_refresh_token("new-token")
    assert s.encrypted_refresh_token != first
    assert s.get_refresh_token() == "new-token"


@pytest.mark.parametrize("bad", ["", None])
def test_empty_token_is_rejected_and_nothing_is_changed(app_ctx, bad):
    s = EmailSender(slot="primary", gmail_address="a@gmail.com")
    s.set_refresh_token(TOKEN)
    before = s.encrypted_refresh_token
    with pytest.raises(TypeError):
        s.set_refresh_token(bad)
    assert s.encrypted_refresh_token == before


def test_wrong_key_fails_cleanly(make_app):
    a = make_app(TOKEN_ENCRYPTION_KEY=Fernet.generate_key().decode())
    with a.app_context():
        s = EmailSender(slot="primary", gmail_address="a@gmail.com")
        s.set_refresh_token(TOKEN)
        ct = s.encrypted_refresh_token
    b = make_app(TOKEN_ENCRYPTION_KEY=Fernet.generate_key().decode())
    with b.app_context():
        with pytest.raises(TokenDecryptionError) as exc:
            EmailSender(encrypted_refresh_token=ct).get_refresh_token()
        assert TOKEN not in str(exc.value) and ct not in str(exc.value)


def test_corrupt_stored_value_fails_cleanly(app_ctx):
    with pytest.raises(TokenDecryptionError):
        EmailSender(encrypted_refresh_token="plaintext-not-ciphertext").get_refresh_token()


def test_no_key_configured_fails_cleanly(make_app):
    with make_app(TOKEN_ENCRYPTION_KEY=None).app_context():
        s = EmailSender()
        with pytest.raises(TokenCryptoNotConfigured):
            s.set_refresh_token(TOKEN)
        with pytest.raises(TokenCryptoNotConfigured):
            EmailSender(encrypted_refresh_token="x").get_refresh_token()


def test_repr_and_str_never_contain_token_or_ciphertext(app_ctx):
    s = EmailSender(id=1, project_id=2, slot="primary", status="connected", gmail_address="a@gmail.com")
    s.set_refresh_token(TOKEN)
    for text in (repr(s), str(s)):
        assert TOKEN not in text and s.encrypted_refresh_token not in text


def test_token_survives_a_database_round_trip(make_app, clean_db_url):
    from app.extensions import db
    from app.models import Project, User

    app = make_app(DATABASE_URL=clean_db_url, TOKEN_ENCRYPTION_KEY=Fernet.generate_key().decode())
    with app.app_context():
        db.create_all()
        u = User(email="o@example.com", password_hash="x")
        db.session.add(u)
        db.session.commit()
        p = Project(user_id=u.id, name="p")
        db.session.add(p)
        db.session.commit()
        s = EmailSender(project_id=p.id, slot="primary", gmail_address="a@gmail.com")
        s.set_refresh_token(TOKEN)
        db.session.add(s)
        db.session.commit()
        db.session.expire_all()
        assert EmailSender.query.one().get_refresh_token() == TOKEN
        raw = db.session.execute(db.text("SELECT encrypted_refresh_token FROM email_senders")).scalar()
        assert TOKEN not in raw
        db.session.remove()
        db.engine.dispose()
