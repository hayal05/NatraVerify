"""Token encryption helper (Task 3.2.1). No database needed."""
import pytest
from cryptography.fernet import Fernet

from app import create_app
from app.crypto import (
    TokenCipher,
    TokenCryptoNotConfigured,
    TokenDecryptionError,
    decrypt_token,
    encrypt_token,
    get_cipher,
    init_token_cipher,
    parse_keys,
)

TOKEN = "1//0gRefreshTokenValue-abc_DEF"


def new_key():
    return Fernet.generate_key().decode()


def cipher(*keys):
    return TokenCipher(parse_keys(",".join(keys)))


# ---- The helper ------------------------------------------------------------------------------


def test_round_trip_and_ciphertext_hides_plaintext():
    c = cipher(new_key())
    ct = c.encrypt(TOKEN)
    assert ct != TOKEN and TOKEN not in ct
    assert c.decrypt(ct) == TOKEN


def test_same_token_encrypts_differently_each_time():
    c = cipher(new_key())
    assert c.encrypt(TOKEN) != c.encrypt(TOKEN)


def test_unicode_round_trip():
    c = cipher(new_key())
    assert c.decrypt(c.encrypt("tøken-é")) == "tøken-é"


@pytest.mark.parametrize("bad", ["", None, 123, b"bytes"])
def test_encrypt_rejects_empty_or_non_string(bad):
    with pytest.raises(TypeError):
        cipher(new_key()).encrypt(bad)


def test_wrong_key_fails_cleanly_without_leaking():
    ct = cipher(new_key()).encrypt(TOKEN)
    other = cipher(new_key())
    with pytest.raises(TokenDecryptionError) as exc:
        other.decrypt(ct)
    assert TOKEN not in str(exc.value) and ct not in str(exc.value)


@pytest.mark.parametrize("junk", ["", "not-a-token", "gAAAA", None, 5, "é", b"\xff\xfe"])
def test_garbage_and_tampered_input_fail_with_one_error(junk):
    with pytest.raises(TokenDecryptionError):
        cipher(new_key()).decrypt(junk)


def test_tampered_ciphertext_is_rejected():
    c = cipher(new_key())
    ct = c.encrypt(TOKEN)
    flipped = ct[:-4] + ("AAAA" if not ct.endswith("AAAA") else "BBBB")
    with pytest.raises(TokenDecryptionError):
        c.decrypt(flipped)


def test_rotation_new_key_first_old_key_still_decrypts():
    old, new = new_key(), new_key()
    ct_old = cipher(old).encrypt(TOKEN)
    both = cipher(new, old)
    assert both.decrypt(ct_old) == TOKEN
    rotated = both.rotate(ct_old)
    assert cipher(new).decrypt(rotated) == TOKEN  # now readable with the new key alone
    with pytest.raises(TokenDecryptionError):
        cipher(old).decrypt(rotated)  # and no longer with the old one
    assert both.encrypt(TOKEN) and cipher(new).decrypt(both.encrypt(TOKEN)) == TOKEN


def test_rotate_rejects_garbage():
    with pytest.raises(TokenDecryptionError):
        cipher(new_key()).rotate("nope")


def test_repr_has_no_key_material():
    key = new_key()
    assert key not in repr(cipher(key))


@pytest.mark.parametrize("raw", [None, "", "   ", ",", "abc", new_key() + ",", "," + new_key(), "é" * 44])
def test_parse_keys_rejects_bad_values_without_echoing_them(raw):
    with pytest.raises(ValueError) as exc:
        parse_keys(raw)
    if raw and raw.strip():
        assert raw not in str(exc.value) or raw.strip(", ") == ""


def test_parse_keys_tolerates_spaces_around_keys():
    a, b = new_key(), new_key()
    assert len(parse_keys(f" {a} , {b} ")) == 2


def test_key_that_is_not_32_bytes_is_rejected():
    import base64

    short = base64.urlsafe_b64encode(b"x" * 16).decode()
    with pytest.raises(ValueError):
        parse_keys(short)


# ---- Startup ---------------------------------------------------------------------------------


def test_app_starts_with_valid_key_and_helpers_work(make_app):
    app = make_app(TOKEN_ENCRYPTION_KEY=new_key())
    with app.app_context():
        assert decrypt_token(encrypt_token(TOKEN)) == TOKEN


def test_missing_key_is_allowed_in_tests_but_use_fails_cleanly(make_app):
    app = make_app(TOKEN_ENCRYPTION_KEY=None)
    with app.app_context():
        with pytest.raises(TokenCryptoNotConfigured):
            get_cipher()
        with pytest.raises(TokenCryptoNotConfigured):
            encrypt_token(TOKEN)


@pytest.mark.parametrize("missing", [None, "", "   "])
def test_missing_key_stops_startup_outside_tests(make_app, missing):
    with pytest.raises(RuntimeError, match="TOKEN_ENCRYPTION_KEY"):
        make_app(TESTING=False, TOKEN_ENCRYPTION_KEY=missing)


@pytest.mark.parametrize("testing", [True, False])
def test_invalid_key_stops_startup_everywhere_without_echoing_it(make_app, testing):
    bad = "definitely-not-a-fernet-key"
    with pytest.raises(RuntimeError) as exc:
        make_app(TESTING=testing, TOKEN_ENCRYPTION_KEY=bad)
    assert bad not in str(exc.value)


def test_rotation_list_accepted_at_startup(make_app):
    old, new = new_key(), new_key()
    ct = cipher(old).encrypt(TOKEN)
    app = make_app(TOKEN_ENCRYPTION_KEY=f"{new},{old}")
    with app.app_context():
        assert decrypt_token(ct) == TOKEN


def test_init_token_cipher_returns_the_cipher(make_app):
    app = make_app(TOKEN_ENCRYPTION_KEY=new_key())
    assert isinstance(init_token_cipher(app), TokenCipher)
