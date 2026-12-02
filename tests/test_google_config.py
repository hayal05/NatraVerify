"""Google OAuth configuration check (Task 3.1.1)."""
import logging

import pytest
from cryptography.fernet import Fernet

from app.google_config import (
    CALLBACK_PATH,
    SETTING_NAMES,
    USER_MESSAGE,
    GoogleOAuthSettings,
    check_google_config,
)

GOOD = {
    "GOOGLE_CLIENT_ID": "1234-abc.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "GOCSPX-super-secret-value",
    "GOOGLE_REDIRECT_URI": "https://evaas.onrender.com" + CALLBACK_PATH,
}


def cfg(**changes):
    return {**GOOD, **changes}


# ---- The check itself (no database, no app) ---------------------------------------------


def test_complete_valid_settings_are_ok():
    status = check_google_config(GOOD)
    assert status.ok and status.missing == () and status.invalid == ()
    assert status.settings.client_id == GOOD["GOOGLE_CLIENT_ID"]
    assert status.settings.redirect_uri == GOOD["GOOGLE_REDIRECT_URI"]
    assert status.user_message is None and status.operator_message is None


@pytest.mark.parametrize("name", SETTING_NAMES)
@pytest.mark.parametrize("empty", [None, "", "   ", "\t\n"])
def test_each_missing_or_blank_setting_disables_connect(name, empty):
    status = check_google_config(cfg(**{name: empty}))
    assert not status.ok and status.settings is None
    assert status.missing == (name,) and status.invalid == ()


def test_nothing_set_lists_all_three():
    status = check_google_config({})
    assert not status.ok and status.missing == SETTING_NAMES


def test_non_string_values_count_as_missing():
    assert check_google_config(cfg(GOOGLE_CLIENT_ID=123, GOOGLE_CLIENT_SECRET=["x"])).missing == (
        "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET")


def test_surrounding_whitespace_from_an_env_file_is_trimmed():
    status = check_google_config(cfg(
        GOOGLE_CLIENT_ID="  id  ", GOOGLE_CLIENT_SECRET="secret\n",
        GOOGLE_REDIRECT_URI=f" https://x.example{CALLBACK_PATH} "))
    assert status.ok
    assert (status.settings.client_id, status.settings.client_secret) == ("id", "secret")
    assert status.settings.redirect_uri == f"https://x.example{CALLBACK_PATH}"


@pytest.mark.parametrize("name", ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"])
def test_whitespace_inside_id_or_secret_is_invalid(name):
    status = check_google_config(cfg(**{name: "ab cd"}))
    assert not status.ok and [n for n, _ in status.invalid] == [name]


@pytest.mark.parametrize(
    "uri",
    [
        f"http://evaas.onrender.com{CALLBACK_PATH}",             # http on a public host
        f"ftp://evaas.example{CALLBACK_PATH}",
        CALLBACK_PATH,                                           # relative
        "evaas.example/oauth/google/callback",                   # no scheme
        "https:///oauth/google/callback",                        # no host
        "https://evaas.example/oauth/google/callback#frag",
        "https://evaas.example/oauth/google/callback?x=1",
        "https://user:pw@evaas.example/oauth/google/callback",
        "https://evaas.example/oauth/google/callback/",          # trailing slash differs
        "https://evaas.example/other/path",
        "https://evaas.example",
        "https://evaas.example:notaport/oauth/google/callback",
        "https://evaas .example/oauth/google/callback",
    ],
)
def test_bad_redirect_uris_are_invalid(uri):
    status = check_google_config(cfg(GOOGLE_REDIRECT_URI=uri))
    assert not status.ok and status.missing == ()
    assert [n for n, _ in status.invalid] == ["GOOGLE_REDIRECT_URI"]


@pytest.mark.parametrize(
    "uri",
    [
        f"http://localhost:5000{CALLBACK_PATH}",
        f"http://127.0.0.1:5000{CALLBACK_PATH}",
        f"http://localhost{CALLBACK_PATH}",
        f"https://evaas.onrender.com{CALLBACK_PATH}",
        f"https://evaas.onrender.com:8443{CALLBACK_PATH}",
    ],
)
def test_good_redirect_uris(uri):
    assert check_google_config(cfg(GOOGLE_REDIRECT_URI=uri)).ok


def test_http_is_only_allowed_for_loopback_hosts():
    assert not check_google_config(cfg(GOOGLE_REDIRECT_URI=f"http://localhost.evil.example{CALLBACK_PATH}")).ok
    assert not check_google_config(cfg(GOOGLE_REDIRECT_URI=f"http://192.168.1.5{CALLBACK_PATH}")).ok


def test_several_problems_are_reported_together():
    status = check_google_config({"GOOGLE_CLIENT_SECRET": "a b", "GOOGLE_REDIRECT_URI": "http://x.example/nope"})
    assert status.missing == ("GOOGLE_CLIENT_ID",)
    assert [n for n, _ in status.invalid] == ["GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"]


# ---- What the messages may say -------------------------------------------------------------


def test_user_message_is_generic_and_names_no_settings():
    status = check_google_config({})
    assert status.user_message == USER_MESSAGE
    assert not any(name in status.user_message for name in SETTING_NAMES)
    assert "GOOGLE" not in status.user_message and "environment" not in status.user_message.lower()


def test_operator_message_names_settings_but_never_values():
    secret, bad_uri = "TOP-SECRET-VALUE", "http://evil.example/steal?token=abc"
    status = check_google_config({"GOOGLE_CLIENT_SECRET": secret + " x", "GOOGLE_REDIRECT_URI": bad_uri})
    text = status.operator_message
    assert "GOOGLE_CLIENT_ID" in text and "GOOGLE_CLIENT_SECRET" in text and "GOOGLE_REDIRECT_URI" in text
    assert secret not in text and "evil.example" not in text and "token=abc" not in text


def test_secret_is_not_in_repr_or_str():
    settings = check_google_config(GOOD).settings
    assert isinstance(settings, GoogleOAuthSettings)
    assert GOOD["GOOGLE_CLIENT_SECRET"] not in repr(settings) + str(settings)
    assert GOOD["GOOGLE_CLIENT_SECRET"] not in repr(check_google_config(GOOD))


# ---- Startup logging --------------------------------------------------------------------------


def test_startup_warns_once_with_names_only_when_not_configured(make_app, caplog):
    caplog.set_level(logging.WARNING)
    app = make_app(TESTING=False, TOKEN_ENCRYPTION_KEY=Fernet.generate_key().decode(),
                   GOOGLE_CLIENT_ID=None, GOOGLE_CLIENT_SECRET="s3cret-value",
                   GOOGLE_REDIRECT_URI="http://bad.example/x")
    messages = [r.getMessage() for r in caplog.records if "Google OAuth" in r.getMessage()]
    assert len(messages) == 1
    assert "GOOGLE_CLIENT_ID" in messages[0] and "GOOGLE_REDIRECT_URI" in messages[0]
    assert "s3cret-value" not in caplog.text and "bad.example" not in caplog.text
    assert app is not None


def test_startup_is_quiet_when_configured_or_testing(make_app, caplog):
    caplog.set_level(logging.WARNING)
    make_app(TESTING=False, TOKEN_ENCRYPTION_KEY=Fernet.generate_key().decode(), **GOOD)
    make_app(TESTING=True, GOOGLE_CLIENT_ID=None)
    assert "Google OAuth" not in caplog.text


def test_missing_google_settings_do_not_stop_the_app_from_booting(make_app):
    app = make_app(GOOGLE_CLIENT_ID=None, GOOGLE_CLIENT_SECRET=None, GOOGLE_REDIRECT_URI=None)
    assert app.test_client().get("/health").status_code in (200, 503)


def test_env_example_redirect_uri_passes_the_check():
    """The documented example must itself be valid."""
    import re
    from pathlib import Path

    text = (Path(__file__).resolve().parent.parent / ".env.example").read_text()
    uri = re.search(r"^GOOGLE_REDIRECT_URI=(\S+)", text, re.M).group(1)
    assert check_google_config(cfg(GOOGLE_REDIRECT_URI=uri)).ok
