"""Task 4.4.2: link tokens, their stored hash and the mailed link. No database.

``generate_link_token`` / ``hash_link_token`` / ``build_verify_link`` are pure; ``link_for`` reads
``APP_BASE_URL`` from the app config and nothing from the request.
"""
import hashlib
import inspect
import re

import flask
import pytest

from app import links
from app.links import (
    TOKEN_LENGTH, VERIFY_PATH, LinkBaseUrlError, build_verify_link, generate_link_token, hash_link_token,
    is_valid_link_token_format, link_for,
)

TOKEN = "A" * 43


def test_a_token_is_43_urlsafe_characters():
    for _ in range(200):
        token = generate_link_token()
        assert len(token) == TOKEN_LENGTH == 43
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", token) and is_valid_link_token_format(token)


def test_tokens_do_not_repeat():
    assert len({generate_link_token() for _ in range(2000)}) == 2000


def test_the_token_comes_from_secrets_with_32_bytes(monkeypatch):
    seen = []
    monkeypatch.setattr(links.secrets, "token_urlsafe", lambda n: seen.append(n) or "B" * 43)
    assert generate_link_token() == "B" * 43 and seen == [32]


def test_the_hash_is_sha256_hex_in_the_column_format():
    h = hash_link_token(TOKEN)
    assert h == hashlib.sha256(TOKEN.encode()).hexdigest()
    assert re.fullmatch(r"[0-9a-f]{64}", h)            # the token_hash check constraint
    assert hash_link_token(TOKEN) == h and hash_link_token("B" * 43) != h


def test_the_hash_does_not_contain_the_token():
    token = generate_link_token()
    assert token not in hash_link_token(token)


@pytest.mark.parametrize("bad", [
    "", "A" * 42, "A" * 44, "A" * 42 + "=", "A" * 42 + "\n", "A" * 42 + " ", "A" * 42 + "+", "A" * 42 + "/",
    "A" * 42 + "é", "A" * 42 + "١", None, 5, b"A" * 43, ["A" * 43],
])
def test_a_malformed_token_is_not_valid_and_not_hashed(bad):
    assert is_valid_link_token_format(bad) is False
    with pytest.raises((TypeError, ValueError)):
        hash_link_token(bad)
    with pytest.raises((TypeError, ValueError)):
        build_verify_link("https://example.com", bad)


# ---- the link -----------------------------------------------------------------------------------


@pytest.mark.parametrize("base, expected", [
    ("https://example.com", "https://example.com" + VERIFY_PATH),
    ("https://example.com/", "https://example.com" + VERIFY_PATH),
    ("https://example.com///", "https://example.com" + VERIFY_PATH),
    ("  https://example.com  ", "https://example.com" + VERIFY_PATH),
    ("https://example.com/evaas", "https://example.com/evaas" + VERIFY_PATH),
    ("https://app.example.com:8443", "https://app.example.com:8443" + VERIFY_PATH),
    ("http://localhost:5000", "http://localhost:5000" + VERIFY_PATH),
])
def test_the_link_is_base_plus_path_plus_token(base, expected):
    assert build_verify_link(base, TOKEN) == expected + TOKEN


def test_the_path_is_the_documented_route():
    assert VERIFY_PATH == "/api/v1/links/verify/"


@pytest.mark.parametrize("base", [
    None, "", "   ", 5, "example.com", "//example.com", "ftp://example.com", "javascript:alert(1)",
    "https://", "https:///x", "https://user@example.com", "https://user:pw@example.com",
    "https://example.com?x=1", "https://example.com#frag", "https://example.com:99999",
    "https://example.com:abc", "https://exa mple.com", "https://example.com\\evil",
])
def test_an_unusable_base_url_raises_a_fixed_error(base):
    with pytest.raises(LinkBaseUrlError) as caught:
        build_verify_link(base, TOKEN)
    assert str(caught.value) == "APP_BASE_URL is not set to a usable http(s) address."
    assert "pw" not in str(caught.value) and "evil" not in str(caught.value)


def test_the_link_for_a_token_uses_the_config_and_never_the_request():
    app = flask.Flask("t")
    app.config["APP_BASE_URL"] = "https://real.example.com"
    with app.test_request_context("/", base_url="https://attacker.example", headers={"Host": "attacker.example"}):
        assert link_for(TOKEN) == f"https://real.example.com{VERIFY_PATH}{TOKEN}"
    app.config["APP_BASE_URL"] = ""
    with app.test_request_context("/", base_url="https://attacker.example"):
        with pytest.raises(LinkBaseUrlError):               # no fallback to the Host header
            link_for(TOKEN)


def test_the_module_has_no_logging_database_or_request_access():
    import ast

    tree = ast.parse(inspect.getsource(links))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0] if node.level == 0 else "." + (node.module or ""))
    assert imported == {"hashlib", "re", "secrets", "urllib", "flask"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & {"request", "url_for", "db", "print", "logging", "getLogger", "_log"}
