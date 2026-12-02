"""Google authorization URL (Task 3.1.4). No database needed."""
from urllib.parse import parse_qs, urlsplit

from app.google_config import GoogleOAuthSettings
from app.google_oauth import AUTH_ENDPOINT, GMAIL_SEND_SCOPE, SCOPES, build_auth_url

SETTINGS = GoogleOAuthSettings(
    client_id="1234-abc.apps.googleusercontent.com",
    client_secret="GOCSPX-super-secret-value",
    redirect_uri="https://evaas.onrender.com/oauth/google/callback",
)


def parts(url):
    split = urlsplit(url)
    return split, parse_qs(split.query, keep_blank_values=True)


def test_endpoint_and_exact_parameters():
    split, q = parts(build_auth_url(SETTINGS, "STATE123"))
    assert f"{split.scheme}://{split.netloc}{split.path}" == AUTH_ENDPOINT
    assert AUTH_ENDPOINT == "https://accounts.google.com/o/oauth2/v2/auth"
    assert {k: v for k, v in q.items()} == {
        "client_id": [SETTINGS.client_id],
        "redirect_uri": [SETTINGS.redirect_uri],
        "response_type": ["code"],
        "scope": ["https://www.googleapis.com/auth/gmail.send openid email"],
        "access_type": ["offline"],
        "prompt": ["consent"],
        "state": ["STATE123"],
    }
    assert split.fragment == ""


def test_scopes_are_only_gmail_send_openid_and_email():
    assert SCOPES == (GMAIL_SEND_SCOPE, "openid", "email")
    scope = parts(build_auth_url(SETTINGS, "s"))[1]["scope"][0].split(" ")
    assert scope == ["https://www.googleapis.com/auth/gmail.send", "openid", "email"]
    # nothing that can read mail, and no accumulation of earlier grants
    assert "gmail.readonly" not in scope and "mail.google.com" not in " ".join(scope)
    assert "include_granted_scopes" not in build_auth_url(SETTINGS, "s")


def test_the_client_secret_is_never_in_the_url():
    url = build_auth_url(SETTINGS, "s")
    assert SETTINGS.client_secret not in url and "secret" not in url.lower()


def test_values_are_percent_encoded_with_no_plus_signs():
    url = build_auth_url(SETTINGS, "s")
    assert "scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.send%20openid%20email" in url
    assert "+" not in url
    assert "redirect_uri=https%3A%2F%2Fevaas.onrender.com%2Foauth%2Fgoogle%2Fcallback" in url


def test_awkward_values_cannot_inject_parameters():
    evil = GoogleOAuthSettings("id&scope=gmail.readonly#x", "s", "https://h.example/oauth/google/callback")
    _, q = parts(build_auth_url(evil, "a&state=b c#d"))
    assert q["client_id"] == ["id&scope=gmail.readonly#x"]
    assert q["state"] == ["a&state=b c#d"]
    assert q["scope"] == ["https://www.googleapis.com/auth/gmail.send openid email"]
    assert len(q["state"]) == 1 and len(q["scope"]) == 1


def test_url_safe_state_passes_through_unchanged():
    state = "Ab-_09" * 7 + "x"
    assert parts(build_auth_url(SETTINGS, state))[1]["state"] == [state]
    assert f"state={state}" in build_auth_url(SETTINGS, state)
