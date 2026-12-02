"""API key generation and hashing (Task 2.2.3). Pure functions: no Flask, no database.

A key looks like ``evaas_live_<prefix>_<secret>``:

* ``prefix``: 8 random lowercase letters and digits. Public. It is stored in
  ``api_keys.key_prefix`` and shown in the dashboard, and is how a presented key is
  found (Task 2.3.3). It is not a secret and carries no authority on its own.
* ``secret``: 40 random letters and digits (about 238 bits). Never stored.

Neither part contains ``_``, so the key splits unambiguously. Only the SHA-256 hex
digest of the whole key is stored. The secret has far too much entropy for
brute force, which is why a fast unsalted hash is appropriate here (unlike
passwords).
"""
import hashlib
import re
import secrets
import string
from dataclasses import dataclass, field

KEY_SCHEME = "evaas_live"
PREFIX_LENGTH = 8
SECRET_LENGTH = 40

_PREFIX_ALPHABET = string.ascii_lowercase + string.digits
_SECRET_ALPHABET = string.ascii_letters + string.digits

_KEY_RE = re.compile(
    rf"{KEY_SCHEME}_(?P<prefix>[a-z0-9]{{{PREFIX_LENGTH}}})_(?P<secret>[A-Za-z0-9]{{{SECRET_LENGTH}}})"
)


@dataclass(frozen=True)
class GeneratedKey:
    """A freshly generated key. ``plaintext`` exists only here: show it once, then drop it."""

    plaintext: str = field(repr=False)  # repr and str never include the key
    prefix: str
    key_hash: str


def hash_api_key(key):
    """SHA-256 hex digest (64 lowercase hex characters) of a full API key."""
    if not isinstance(key, str):
        raise TypeError("API key must be a string")
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def generate_api_key():
    """Create a new key using the ``secrets`` module (a cryptographically secure source)."""
    prefix = "".join(secrets.choice(_PREFIX_ALPHABET) for _ in range(PREFIX_LENGTH))
    secret = "".join(secrets.choice(_SECRET_ALPHABET) for _ in range(SECRET_LENGTH))
    plaintext = f"{KEY_SCHEME}_{prefix}_{secret}"
    return GeneratedKey(plaintext=plaintext, prefix=prefix, key_hash=hash_api_key(plaintext))


def extract_prefix(raw):
    """Return the prefix of a well-formed key, or None for anything else.

    Strict: exact scheme, exact lengths, exact alphabets, nothing before or after.
    It never raises, whatever it is given.
    """
    if not isinstance(raw, str):
        return None
    match = _KEY_RE.fullmatch(raw)
    return match.group("prefix") if match else None
