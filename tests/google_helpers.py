"""Shared helpers for tests that need a Google id_token (Task 3.1.7)."""
import base64
import json
import time

CLIENT_ID = "1234-abc.apps.googleusercontent.com"
SEND_SCOPE = "https://www.googleapis.com/auth/gmail.send"
GOOD_SCOPE = f"openid {SEND_SCOPE} https://www.googleapis.com/auth/userinfo.email"


def b64(raw):
    if not isinstance(raw, bytes):
        raw = json.dumps(raw).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def good_claims(**changes):
    claims = {
        "iss": "https://accounts.google.com", "aud": CLIENT_ID, "sub": "110169484474386276334",
        "email": "sender@gmail.com", "email_verified": True,
        "iat": int(time.time()), "exp": int(time.time()) + 3600,
    }
    claims.update(changes)
    return {k: v for k, v in claims.items() if v is not _DROP}


_DROP = object()
DROP = _DROP  # ``good_claims(email=DROP)`` leaves the claim out


def make_id_token(claims=None, **changes):
    """An unsigned-looking id_token (Google's signature is not checked by the app)."""
    payload = good_claims(**changes) if claims is None else claims
    return f"{b64({'alg': 'RS256', 'typ': 'JWT'})}.{b64(payload)}.{b64(b'signature-bytes')}"
