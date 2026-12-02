"""API key generator (Task 2.2.3)."""
import hashlib
import re
import string

import pytest

from app import api_keys
from app.api_keys import (
    PREFIX_LENGTH,
    SECRET_LENGTH,
    extract_prefix,
    generate_api_key,
    hash_api_key,
)

FORMAT = re.compile(r"evaas_live_[a-z0-9]{8}_[A-Za-z0-9]{40}")


def test_format():
    key = generate_api_key()
    assert FORMAT.fullmatch(key.plaintext)
    assert len(key.plaintext) == len("evaas_live_") + PREFIX_LENGTH + 1 + SECRET_LENGTH
    scheme, live, prefix, secret = key.plaintext.split("_")
    assert (scheme, live) == ("evaas", "live")
    assert prefix == key.prefix and len(prefix) == 8 and len(secret) == 40


def test_neither_part_contains_an_underscore_so_the_key_splits_unambiguously():
    for _ in range(200):
        assert generate_api_key().plaintext.count("_") == 3


def test_prefix_and_hash_belong_to_the_plaintext():
    key = generate_api_key()
    assert key.plaintext.startswith(f"evaas_live_{key.prefix}_")
    assert key.key_hash == hashlib.sha256(key.plaintext.encode()).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", key.key_hash)


def test_keys_are_unique():
    keys = [generate_api_key() for _ in range(2000)]
    assert len({k.plaintext for k in keys}) == 2000
    assert len({k.key_hash for k in keys}) == 2000
    assert len({k.plaintext.rsplit("_", 1)[1] for k in keys}) == 2000  # secrets
    # 8 characters of base 36: a few prefix collisions are possible in principle, a mass of them is not.
    assert len({k.prefix for k in keys}) > 1990


def test_every_character_of_both_alphabets_gets_used():
    keys = [generate_api_key() for _ in range(300)]
    prefix_chars = {c for k in keys for c in k.prefix}
    secret_chars = {c for k in keys for c in k.plaintext.rsplit("_", 1)[1]}
    assert prefix_chars == set(string.ascii_lowercase + string.digits)
    assert secret_chars == set(string.ascii_letters + string.digits)


def test_uses_the_secrets_module_for_every_character(monkeypatch):
    calls = []

    def fake_choice(alphabet):
        calls.append(alphabet)
        return alphabet[0]

    monkeypatch.setattr(api_keys.secrets, "choice", fake_choice)
    key = generate_api_key()
    assert len(calls) == PREFIX_LENGTH + SECRET_LENGTH
    assert key.plaintext == "evaas_live_" + "a" * 8 + "_" + "a" * 40


def test_the_module_does_not_use_the_random_module():
    source = open(api_keys.__file__).read()
    assert not re.search(r"^\s*(import random|from random import)", source, re.M)


def test_hash_known_vector_and_determinism():
    assert hash_api_key("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert hash_api_key("x") == hash_api_key("x")


def test_hash_changes_with_any_character():
    key = generate_api_key().plaintext
    flipped = key[:-1] + ("a" if key[-1] != "a" else "b")
    assert hash_api_key(key) != hash_api_key(flipped)
    assert hash_api_key(key) != hash_api_key(key + " ")
    assert hash_api_key(key) != hash_api_key(key.upper())


@pytest.mark.parametrize("bad", [None, 5, b"bytes", ["a"]])
def test_hash_rejects_non_strings(bad):
    with pytest.raises(TypeError):
        hash_api_key(bad)


def test_plaintext_is_not_in_repr_or_str():
    key = generate_api_key()
    secret = key.plaintext.rsplit("_", 1)[1]
    for text in (repr(key), str(key), f"{key}", f"{key!r}"):
        assert key.plaintext not in text and secret not in text
    assert key.prefix in repr(key)  # the prefix is public


def test_generated_key_is_immutable():
    key = generate_api_key()
    with pytest.raises(Exception):
        key.plaintext = "other"


def test_extract_prefix_round_trip():
    for _ in range(50):
        key = generate_api_key()
        assert extract_prefix(key.plaintext) == key.prefix


GOOD_SECRET = "A" * 40


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "",
        " ",
        123,
        b"evaas_live_abcd1234_" + b"A" * 40,
        "evaas_test_abcd1234_" + GOOD_SECRET,        # wrong scheme
        "EVAAS_LIVE_abcd1234_" + GOOD_SECRET,        # wrong case
        "evaas_live_ABCD1234_" + GOOD_SECRET,        # uppercase prefix
        "evaas_live_abcd123_" + GOOD_SECRET,         # short prefix
        "evaas_live_abcd12345_" + GOOD_SECRET,       # long prefix
        "evaas_live_abcd1234_" + "A" * 39,           # short secret
        "evaas_live_abcd1234_" + "A" * 41,           # long secret
        "evaas_live_abcd1234_" + "A" * 39 + "-",    # bad character
        "evaas_live_abcd1234_" + "A" * 39 + "_",
        "evaas_live_abcd1234_" + GOOD_SECRET + "_x",  # extra segment
        "evaas_live_abcd1234" + GOOD_SECRET,         # missing separator
        " evaas_live_abcd1234_" + GOOD_SECRET,       # leading space
        "evaas_live_abcd1234_" + GOOD_SECRET + " ",  # trailing space
        "evaas_live_abcd1234_" + GOOD_SECRET + "\n",  # trailing newline
        "Bearer evaas_live_abcd1234_" + GOOD_SECRET,
        "evaas_live_abcd1234_" + "\u0661" * 40,      # non-ASCII digits
        "evaas_live_abcd\u00e91234_" + GOOD_SECRET,
        "a" * 100_000,                               # huge input is rejected quickly
    ],
)
def test_extract_prefix_rejects_anything_malformed(bad):
    assert extract_prefix(bad) is None


def test_extract_prefix_accepts_a_hand_written_valid_key():
    assert extract_prefix("evaas_live_abcd1234_" + GOOD_SECRET) == "abcd1234"


# ---- A generated key fits the table (real PostgreSQL) -----------------------------


def test_generated_key_is_accepted_by_the_database(migrated_app):
    from app.extensions import db
    from app.models import ApiKey, Project, User

    with migrated_app.app_context():
        user = User(email="o@example.com", password_hash="x")
        db.session.add(user)
        db.session.commit()
        project = Project(user_id=user.id, name="p")
        db.session.add(project)
        db.session.commit()
        for _ in range(20):
            key = generate_api_key()
            # Revoked, because a project may have only one active key (Task 2.2.8).
            db.session.add(ApiKey(
                project_id=project.id, key_prefix=key.prefix, key_hash=key.key_hash,
                status="revoked", revoked_at=db.func.now(),
            ))
        db.session.commit()
        assert ApiKey.query.count() == 20
        # The plaintext itself is rejected as a hash by the database check.
        from sqlalchemy.exc import DataError, IntegrityError
        bad = generate_api_key()
        db.session.add(ApiKey(project_id=project.id, key_prefix=bad.prefix, key_hash=bad.plaintext))
        with pytest.raises((IntegrityError, DataError)):
            db.session.commit()
