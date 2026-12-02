"""OTP generation and keyed hashing (Task 4.1.4). Pure functions: no Flask, no database.

A code is six decimal digits, drawn with ``secrets.randbelow`` (a cryptographically secure
source) and zero-padded, so ``000042`` is as likely as ``731905``.

Why the stored value is a keyed hash and not a plain SHA-256: there are only a million
possible codes, so anyone who obtains the ``verifications`` table could try all of them
against a plain hash in well under a second. The hash here is HMAC-SHA256 under a key that
is derived from ``SECRET_KEY`` and never stored in the database, so a copy of the table
alone is not enough to recover a code. The HMAC input also contains the verification id,
so a hash cannot be copied from one row to another to make a known code valid there, and
two rows holding the same code have different hashes.

The derived key is domain separated (a fixed label is mixed in), so ``SECRET_KEY`` itself is
never used as an HMAC key and this key cannot collide with any other use of the secret.

Consequence to know about: changing ``SECRET_KEY`` makes every pending code unverifiable.
Codes live only minutes (the project's ``otp_expiry_minutes``), so this is accepted.

Nothing here logs, and no error message contains a code, a hash or a key.
"""
import hashlib
import hmac
import re
import secrets

OTP_LENGTH = 6
_OTP_SPACE = 10**OTP_LENGTH

# Domain-separation label for the derived key. Changing it invalidates all pending codes.
_KEY_LABEL = b"evaas/otp-code-hmac/v1"

_CODE_RE = re.compile(rf"[0-9]{{{OTP_LENGTH}}}")  # ASCII digits only, used with fullmatch
_VERIFICATION_ID_RE = re.compile(r"ver_[a-z0-9]{24}")  # same shape as models.new_verification_id


def generate_otp():
    """Return a new code: ``OTP_LENGTH`` decimal digits, zero-padded, uniformly random."""
    return f"{secrets.randbelow(_OTP_SPACE):0{OTP_LENGTH}d}"


def is_valid_otp_format(code):
    """True only for a ``str`` of exactly six ASCII digits. Never raises.

    Strict on purpose: no whitespace, no sign, no non-ASCII digits (``str.isdigit`` accepts
    those), and no trailing newline.
    """
    return isinstance(code, str) and _CODE_RE.fullmatch(code) is not None


def is_valid_verification_id(value):
    """True only for a ``str`` shaped like ``new_verification_id()`` output. Never raises.

    ``ver_`` plus 24 of ``[a-z0-9]``: the same strict shape ``hash_otp`` insists on (Task 4.2.1).
    """
    return isinstance(value, str) and _VERIFICATION_ID_RE.fullmatch(value) is not None


def derive_otp_key(secret_key):
    """Derive the 32-byte HMAC key for OTP hashing from the application ``SECRET_KEY``.

    ``secret_key`` may be ``str`` or ``bytes`` and must not be empty.
    """
    if isinstance(secret_key, str):
        secret_key = secret_key.encode("utf-8")
    elif not isinstance(secret_key, (bytes, bytearray)):
        raise TypeError("secret key must be a string or bytes")
    if not secret_key:
        raise ValueError("secret key must not be empty")
    return hmac.new(bytes(secret_key), _KEY_LABEL, hashlib.sha256).digest()


def hash_otp(secret_key, verification_id, code):
    """HMAC-SHA256 hex digest (64 lowercase hex characters) of ``code`` for one verification.

    The digest depends on the key derived from ``secret_key``, on ``verification_id`` and on
    ``code``. Both of the latter are format-checked first (``TypeError`` for a non-string,
    ``ValueError`` for a wrong shape), so a malformed value can never be hashed by mistake,
    and the fixed shapes also make the input unambiguous.

    Comparing a stored hash with a freshly computed one must use ``hmac.compare_digest``
    (Task 4.2.5); this function only produces the value.
    """
    if not isinstance(verification_id, str):
        raise TypeError("verification id must be a string")
    if not isinstance(code, str):
        raise TypeError("code must be a string")
    if _VERIFICATION_ID_RE.fullmatch(verification_id) is None:
        raise ValueError("verification id has the wrong format")
    if _CODE_RE.fullmatch(code) is None:
        raise ValueError("code has the wrong format")
    key = derive_otp_key(secret_key)
    message = f"{verification_id}:{code}".encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def otp_matches(secret_key, verification_id, code, stored_hash):
    """True if ``code`` is the code whose keyed hash is ``stored_hash`` (Task 4.2.5).

    The submitted code is hashed exactly as ``/otp/send`` hashed the real one and the two
    digests are compared with ``hmac.compare_digest``, so the time taken does not depend on
    how many leading characters agree. A missing hash (a spent code, 4.2.7) never matches.
    ``code`` and ``verification_id`` are format-checked by ``hash_otp`` (raises as it does).
    """
    candidate = hash_otp(secret_key, verification_id, code)
    if not isinstance(stored_hash, str) or not stored_hash:
        return False
    return hmac.compare_digest(candidate.encode("ascii"), stored_hash.encode("ascii", "replace"))
