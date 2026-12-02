"""Encryption of secrets at rest, mainly Gmail refresh tokens (Task 3.2.1).

A refresh token lets us send mail as a customer until they revoke it, so it is never
stored in plain text. It is encrypted with Fernet (AES-128-CBC + HMAC-SHA256, from the
``cryptography`` package) using ``TOKEN_ENCRYPTION_KEY``.

Key rotation: ``TOKEN_ENCRYPTION_KEY`` may hold several Fernet keys separated by commas.
The first one encrypts; every key can decrypt. To rotate: put the new key first and keep
the old one after it, deploy, re-encrypt stored tokens if wanted (``rotate``), then drop
the old key. A single key is the normal case.

Errors never contain a key, a token or a ciphertext. A bad or missing key makes the app
refuse to start (outside tests), so a misconfiguration shows up at deploy time and not
when the first customer connects Gmail.
"""
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from flask import current_app

EXTENSION_NAME = "token_cipher"


class TokenCryptoError(Exception):
    """Base class; messages are fixed text and never include secrets."""


class TokenDecryptionError(TokenCryptoError):
    """The stored value is not valid ciphertext for any configured key."""


class TokenCryptoNotConfigured(TokenCryptoError):
    """No usable ``TOKEN_ENCRYPTION_KEY`` (only possible in tests; startup fails otherwise)."""


def parse_keys(raw):
    """Turn the setting into a list of ``Fernet`` objects, primary first.

    Raises ``ValueError`` naming the position of a bad key (never its value).
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("TOKEN_ENCRYPTION_KEY is not set")
    parts = [p.strip() for p in raw.split(",")]
    fernets = []
    for position, part in enumerate(parts, start=1):
        if not part:
            raise ValueError(f"TOKEN_ENCRYPTION_KEY has an empty entry at position {position}")
        try:
            fernets.append(Fernet(part.encode("ascii")))
        except (ValueError, TypeError, UnicodeEncodeError):
            raise ValueError(
                f"TOKEN_ENCRYPTION_KEY entry {position} is not a valid Fernet key "
                "(32 url-safe base64-encoded bytes)"
            ) from None
    return fernets


class TokenCipher:
    """Encrypts and decrypts short strings. ``repr`` shows nothing secret."""

    def __init__(self, fernets):
        self._multi = MultiFernet(list(fernets))
        self._count = len(fernets)

    def __repr__(self):
        return f"<TokenCipher keys={self._count}>"

    def encrypt(self, plaintext):
        """Return the ciphertext (URL-safe text) of a non-empty string."""
        if not isinstance(plaintext, str) or not plaintext:
            raise TypeError("plaintext must be a non-empty string")
        return self._multi.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext):
        """Return the original string, or raise ``TokenDecryptionError``.

        Wrong key, tampered, truncated or non-Fernet input all give the same error.
        """
        try:
            if isinstance(ciphertext, str):
                ciphertext = ciphertext.encode("ascii")
            return self._multi.decrypt(ciphertext).decode("utf-8")
        except (InvalidToken, ValueError, TypeError, UnicodeError):
            raise TokenDecryptionError("stored value could not be decrypted") from None

    def rotate(self, ciphertext):
        """Re-encrypt with the primary key (for key rotation). Same errors as ``decrypt``."""
        try:
            if isinstance(ciphertext, str):
                ciphertext = ciphertext.encode("ascii")
            return self._multi.rotate(ciphertext).decode("ascii")
        except (InvalidToken, ValueError, TypeError, UnicodeError):
            raise TokenDecryptionError("stored value could not be decrypted") from None


def init_token_cipher(app):
    """Build the cipher at startup and store it on the app.

    Outside tests a missing or invalid key raises ``RuntimeError``. In tests a missing
    key is allowed (tests that need crypto set a key); an invalid key is always an error.
    """
    raw = app.config.get("TOKEN_ENCRYPTION_KEY")
    if not (isinstance(raw, str) and raw.strip()):
        if app.config.get("TESTING"):
            app.extensions[EXTENSION_NAME] = None
            return None
        raise RuntimeError("TOKEN_ENCRYPTION_KEY environment variable is required")
    try:
        cipher = TokenCipher(parse_keys(raw))
    except ValueError as exc:
        raise RuntimeError(str(exc)) from None
    app.extensions[EXTENSION_NAME] = cipher
    return cipher


def get_cipher():
    """The running app's cipher, or ``TokenCryptoNotConfigured``."""
    cipher = current_app.extensions.get(EXTENSION_NAME)
    if cipher is None:
        raise TokenCryptoNotConfigured("TOKEN_ENCRYPTION_KEY is not configured")
    return cipher


def encrypt_token(plaintext):
    return get_cipher().encrypt(plaintext)


def decrypt_token(ciphertext):
    return get_cipher().decrypt(ciphertext)
