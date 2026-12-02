"""Task 4.1.4: OTP generator and keyed hash. No database, no Flask app needed."""
import ast
import hashlib
import hmac
import logging
import re
from pathlib import Path

import pytest

from app import otp
from app.models import new_verification_id
from app.otp import (
    OTP_LENGTH,
    derive_otp_key,
    generate_otp,
    hash_otp,
    is_valid_otp_format,
)

SECRET = "test-only"
VER_ID = "ver_abcdefghijklmnopqrstuvwx"

# Computed outside this module (HMAC-SHA256 by hand and cross-checked with openssl):
#   key  = HMAC-SHA256(key=b"test-only", msg=b"evaas/otp-code-hmac/v1")
#   hash = HMAC-SHA256(key=key, msg=b"ver_abcdefghijklmnopqrstuvwx:012345")
KNOWN_KEY = "6146def15167ee69546ec731813ff952a87fac72455cceaa7fd6fea2866047cc"
KNOWN_HASH = "ff0b59509fe30cf47bba0c9a0048798397de460d62480d4ea9f11142d8e687e2"


# ---- generate_otp -------------------------------------------------------------


def test_code_is_six_ascii_digits():
    for _ in range(2000):
        code = generate_otp()
        assert isinstance(code, str)
        assert re.fullmatch(r"[0-9]{6}", code)
        assert is_valid_otp_format(code)


def test_length_constant_is_six():
    assert OTP_LENGTH == 6


@pytest.mark.parametrize(
    "drawn, expected",
    [(0, "000000"), (7, "000007"), (42, "000042"), (12345, "012345"), (100000, "100000"), (999999, "999999")],
)
def test_zero_padding(monkeypatch, drawn, expected):
    monkeypatch.setattr(otp.secrets, "randbelow", lambda n: drawn)
    assert generate_otp() == expected


def test_draws_from_the_whole_space_with_secrets(monkeypatch):
    seen = []

    def spy(n):
        seen.append(n)
        return 5

    monkeypatch.setattr(otp.secrets, "randbelow", spy)
    generate_otp()
    assert seen == [1_000_000]  # exactly one draw, from 0..999999 inclusive


def test_module_does_not_use_the_random_module():
    tree = ast.parse(Path(otp.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert "random" not in imported
    assert imported <= {"hashlib", "hmac", "re", "secrets"}  # stdlib only: no Flask, no database


def test_codes_are_spread_out():
    # Loose statistical sanity (limits are many standard deviations wide, so no flakiness).
    codes = [generate_otp() for _ in range(20000)]
    assert len(set(codes)) > 19000  # expected about 19,800 distinct values
    first_digits = [int(c[0]) for c in codes]
    for digit in range(10):
        assert 1500 < first_digits.count(digit) < 2500  # expected 2000 each, leading zero included
    assert any(c.startswith("0") for c in codes)  # leading zeros really occur


# ---- is_valid_otp_format --------------------------------------------------------


@pytest.mark.parametrize("code", ["000000", "123456", "999999", "012345"])
def test_valid_formats(code):
    assert is_valid_otp_format(code)


@pytest.mark.parametrize(
    "code",
    [
        "", "1", "12345", "1234567", "12345a", "abcdef", " 123456", "123456 ", "123456\n", "\n123456",
        "12 456", "+12345", "-12345", "1.2345", "1e5000", "０１２３４５",  # full-width digits
        "١٢٣٤٥٦",  # Arabic-Indic digits
        "12345\x00", "123\u200b456",
        123456, 12345.0, None, b"123456", ["1", "2", "3", "4", "5", "6"], True, object(),
    ],
)
def test_invalid_formats(code):
    assert is_valid_otp_format(code) is False


# ---- derive_otp_key -----------------------------------------------------------


def test_known_key():
    assert derive_otp_key(SECRET).hex() == KNOWN_KEY


def test_key_is_32_bytes_deterministic_and_not_the_secret():
    key = derive_otp_key(SECRET)
    assert isinstance(key, bytes) and len(key) == 32
    assert key == derive_otp_key(SECRET)
    assert key != SECRET.encode()
    assert SECRET.encode() not in key


def test_different_secrets_give_different_keys():
    assert derive_otp_key("a") != derive_otp_key("b")
    assert derive_otp_key("a") != derive_otp_key("a ")


def test_str_and_bytes_secret_are_equivalent():
    assert derive_otp_key("héllo") == derive_otp_key("héllo".encode("utf-8"))
    assert derive_otp_key(SECRET) == derive_otp_key(SECRET.encode()) == derive_otp_key(bytearray(SECRET.encode()))


@pytest.mark.parametrize("bad", ["", b"", bytearray()])
def test_empty_secret_refused(bad):
    with pytest.raises(ValueError):
        derive_otp_key(bad)
    with pytest.raises(ValueError):
        hash_otp(bad, VER_ID, "123456")


@pytest.mark.parametrize("bad", [None, 123, 1.5, ["a"], object()])
def test_non_string_secret_refused(bad):
    with pytest.raises(TypeError):
        derive_otp_key(bad)
    with pytest.raises(TypeError):
        hash_otp(bad, VER_ID, "123456")


# ---- hash_otp ---------------------------------------------------------------------


def test_known_answer():
    assert hash_otp(SECRET, VER_ID, "012345") == KNOWN_HASH


def test_matches_an_independent_hmac():
    key = hmac.new(b"another-secret", b"evaas/otp-code-hmac/v1", hashlib.sha256).digest()
    expected = hmac.new(key, f"{VER_ID}:987654".encode(), hashlib.sha256).hexdigest()
    assert hash_otp("another-secret", VER_ID, "987654") == expected


def test_output_shape_fits_the_database_check():
    # models.Verification.code_hash: lowercase 64-hex only.
    value = hash_otp(SECRET, VER_ID, "123456")
    assert re.fullmatch(r"[0-9a-f]{64}", value)
    assert isinstance(value, str)


def test_deterministic():
    assert hash_otp(SECRET, VER_ID, "123456") == hash_otp(SECRET, VER_ID, "123456")


def test_str_and_bytes_secret_give_the_same_hash():
    assert hash_otp(SECRET, VER_ID, "123456") == hash_otp(SECRET.encode(), VER_ID, "123456")


def test_hash_depends_on_the_code():
    assert hash_otp(SECRET, VER_ID, "123456") != hash_otp(SECRET, VER_ID, "123457")
    assert hash_otp(SECRET, VER_ID, "000000") != hash_otp(SECRET, VER_ID, "000001")


def test_hash_is_bound_to_the_verification_id():
    other = "ver_" + "z" * 24
    assert hash_otp(SECRET, VER_ID, "123456") != hash_otp(SECRET, other, "123456")
    # one character of difference anywhere in the id changes the result
    changed = VER_ID[:-1] + "y"
    assert hash_otp(SECRET, VER_ID, "123456") != hash_otp(SECRET, changed, "123456")


def test_hash_depends_on_the_secret_key():
    assert hash_otp("key-one", VER_ID, "123456") != hash_otp("key-two", VER_ID, "123456")


def test_same_code_in_two_rows_never_shares_a_hash():
    ids = {new_verification_id() for _ in range(50)}
    assert len({hash_otp(SECRET, i, "123456") for i in ids}) == len(ids)


def test_not_a_plain_hash_of_the_code():
    # The point of 4.1.4: a copy of the table must not be brute-forceable without the key.
    value = hash_otp(SECRET, VER_ID, "123456")
    plain_candidates = [
        hashlib.sha256(b"123456").hexdigest(),
        hashlib.sha256(f"{VER_ID}:123456".encode()).hexdigest(),
        hashlib.sha256(f"{VER_ID}123456".encode()).hexdigest(),
        hashlib.sha256(f"{SECRET}{VER_ID}:123456".encode()).hexdigest(),
        hashlib.sha256(f"{VER_ID}:123456{SECRET}".encode()).hexdigest(),
        hmac.new(SECRET.encode(), f"{VER_ID}:123456".encode(), hashlib.sha256).hexdigest(),  # raw SECRET_KEY as key
    ]
    assert value not in plain_candidates


def test_an_attacker_without_the_key_cannot_find_the_code_from_the_table():
    stored = hash_otp(SECRET, VER_ID, "424242")
    wrong_key_guesses = {hash_otp("not-the-key", VER_ID, f"{n:06d}") for n in range(2000)}
    assert stored not in wrong_key_guesses
    with_key = {hash_otp(SECRET, VER_ID, f"{n:06d}") for n in (424241, 424242, 424243)}
    assert stored in with_key  # and the right key does reproduce it


def test_ten_thousand_codes_hash_to_ten_thousand_values():
    assert len({hash_otp(SECRET, VER_ID, f"{n:06d}") for n in range(10000)}) == 10000


def test_works_for_every_generated_id_and_code():
    for _ in range(200):
        assert re.fullmatch(r"[0-9a-f]{64}", hash_otp(SECRET, new_verification_id(), generate_otp()))


# ---- hash_otp input checks (nothing malformed is ever hashed) -------------------------


@pytest.mark.parametrize(
    "bad",
    [
        "", "ver_", "ver_" + "a" * 23, "ver_" + "a" * 25, "ver_" + "A" * 24, "VER_" + "a" * 24,
        "ver-" + "a" * 24, " ver_" + "a" * 24, "ver_" + "a" * 24 + "\n", "ver_" + "a" * 23 + "é",
        "ver_" + "a" * 23 + ":", "abcdefghijklmnopqrstuvwxyz", "ver_" + "a" * 24 + ":123456",
    ],
)
def test_bad_verification_id_shape(bad):
    with pytest.raises(ValueError):
        hash_otp(SECRET, bad, "123456")


@pytest.mark.parametrize(
    "bad",
    ["", "12345", "1234567", "12345a", " 123456", "123456\n", "１２３４５６", "123456:", "1:23456"],
)
def test_bad_code_shape(bad):
    with pytest.raises(ValueError):
        hash_otp(SECRET, VER_ID, bad)


@pytest.mark.parametrize("bad", [None, 123456, b"123456", ["123456"], 12.5])
def test_non_string_code_or_id(bad):
    with pytest.raises(TypeError):
        hash_otp(SECRET, VER_ID, bad)
    with pytest.raises(TypeError):
        hash_otp(SECRET, bad, "123456")


def test_error_messages_never_contain_inputs():
    leaks = {
        "secret": "S3CR3T-KEY-VALUE",
        "code": "99999x",
        "ver": "ver_NOT-A-VALID-ID",
    }
    attempts = [
        lambda: hash_otp(leaks["secret"], VER_ID, leaks["code"]),
        lambda: hash_otp(leaks["secret"], leaks["ver"], "123456"),
        lambda: hash_otp("", VER_ID, "123456"),
        lambda: hash_otp(leaks["secret"], VER_ID, 123456),
        lambda: derive_otp_key(12345),
    ]
    for attempt in attempts:
        with pytest.raises((TypeError, ValueError)) as info:
            attempt()
        text = str(info.value) + repr(info.value)
        for value in leaks.values():
            assert value not in text


def test_a_valid_call_logs_and_prints_nothing(caplog, capsys):
    with caplog.at_level(logging.DEBUG):
        code = generate_otp()
        value = hash_otp(SECRET, VER_ID, code)
    out = capsys.readouterr()
    assert caplog.records == []
    assert out.out == "" and out.err == ""
