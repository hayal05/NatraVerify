"""Fail-fast production checks (Task S.3) and the Render blueprint."""
import os
import re

import pytest
import yaml
from cryptography.fernet import Fernet

from app import create_app
from app.production_check import enforce_production_config, production_problems

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://evaas.onrender.com"
GOOD = {
    "APP_ENV": "production",
    "SECRET_KEY": "k" * 40,
    "APP_BASE_URL": BASE,
    "GOOGLE_CLIENT_ID": "1234-abc.apps.googleusercontent.com",
    "GOOGLE_CLIENT_SECRET": "GOCSPX-super-secret-value",
    "GOOGLE_REDIRECT_URI": BASE + "/oauth/google/callback",
    "SYSTEM_MAIL_BACKEND": "gmail",
    "ADMIN_EMAILS": "me@example.com",
    "SUPPORT_EMAIL": "support@example.com",
}


def cfg(**changes):
    return {**GOOD, **changes}


def test_a_complete_production_config_has_no_problems():
    assert production_problems(GOOD) == ([], [])


@pytest.mark.parametrize("value", ["", None, "no-at-sign"])
def test_missing_support_email_is_only_a_warning(value):
    errors, warnings = production_problems(cfg(SUPPORT_EMAIL=value))
    assert errors == [] and any("SUPPORT_EMAIL" in w for w in warnings)


@pytest.mark.parametrize("changes, name", [
    ({"SECRET_KEY": "short"}, "SECRET_KEY"),
    ({"APP_BASE_URL": ""}, "APP_BASE_URL"),
    ({"APP_BASE_URL": "http://evaas.onrender.com"}, "APP_BASE_URL"),
    ({"GOOGLE_CLIENT_ID": ""}, "GOOGLE_CLIENT_ID"),
    ({"GOOGLE_REDIRECT_URI": "https://other.example.com/oauth/google/callback"}, "GOOGLE_REDIRECT_URI"),
    ({"SESSION_COOKIE_SECURE": False}, "SESSION_COOKIE_SECURE"),
    ({"SYSTEM_MAIL_BACKEND": "console"}, "SYSTEM_MAIL_BACKEND"),
    ({"ADMIN_EMAILS": " , "}, "ADMIN_EMAILS"),
])
def test_each_unsafe_setting_is_an_error_that_names_it(changes, name):
    errors, _ = production_problems(cfg(**changes))
    assert any(name in e for e in errors)


def test_disabled_mail_only_warns():
    errors, warnings = production_problems(cfg(SYSTEM_MAIL_BACKEND="disabled", ADMIN_EMAILS=""))
    assert errors == [] and any("SYSTEM_MAIL_BACKEND" in w for w in warnings)


def test_messages_never_contain_a_value():
    bad = cfg(SECRET_KEY="s3cr3t-short", GOOGLE_CLIENT_SECRET="GOCSPX top secret", APP_BASE_URL="http://x.example")
    text = " ".join(sum(production_problems(bad), []))
    for value in ("s3cr3t-short", "GOCSPX", "x.example"):
        assert value not in text


def test_outside_production_nothing_is_checked():
    enforce_production_config({"APP_ENV": "development"})
    enforce_production_config({})


def test_enforce_raises_and_lists_every_error():
    with pytest.raises(RuntimeError) as exc:
        enforce_production_config(cfg(SECRET_KEY="short", APP_BASE_URL=""))
    assert "SECRET_KEY" in str(exc.value) and "APP_BASE_URL" in str(exc.value)


def _real_app(**changes):
    # TESTING off, as on Render; the database is never contacted at startup.
    return create_app({"TESTING": False, "DATABASE_URL": "postgresql+psycopg://x/y",
                       "TOKEN_ENCRYPTION_KEY": Fernet.generate_key().decode(), **cfg(**changes)})


def test_create_app_refuses_an_unsafe_production_config():
    with pytest.raises(RuntimeError, match="Refusing to start in production"):
        _real_app(APP_BASE_URL="http://evaas.onrender.com")


def test_create_app_starts_with_a_good_production_config():
    assert _real_app() is not None


def test_development_config_still_starts_without_the_production_settings():
    app = create_app({"TESTING": False, "APP_ENV": "development", "SECRET_KEY": "dev",
                      "DATABASE_URL": "postgresql+psycopg://x/y",
                      "TOKEN_ENCRYPTION_KEY": Fernet.generate_key().decode()})
    assert app is not None


# ---- render.yaml ------------------------------------------------------------------------


@pytest.fixture(scope="module")
def blueprint():
    with open(os.path.join(ROOT, "render.yaml")) as fh:
        return yaml.safe_load(fh)


def test_blueprint_runs_migrations_then_gunicorn_on_the_given_port(blueprint):
    cmd = blueprint["services"][0]["startCommand"]
    assert cmd.index("db upgrade") < cmd.index("gunicorn wsgi:app") and "$PORT" in cmd
    assert "access-logfile" not in cmd  # the link token is in the URL path


def test_blueprint_sets_every_variable_the_production_check_needs(blueprint):
    keys = {e["key"] for e in blueprint["services"][0]["envVars"]}
    needed = {"APP_ENV", "SECRET_KEY", "DATABASE_URL", "TOKEN_ENCRYPTION_KEY", "APP_BASE_URL",
              "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI",
              "SYSTEM_MAIL_BACKEND", "ADMIN_EMAILS"}
    assert needed <= keys
    env = {e["key"]: e for e in blueprint["services"][0]["envVars"]}
    assert env["APP_ENV"]["value"] == "production" and env["SYSTEM_MAIL_BACKEND"]["value"] == "gmail"


def test_blueprint_keeps_secrets_out_of_git(blueprint):
    for e in blueprint["services"][0]["envVars"]:
        if re.search(r"SECRET|KEY|CLIENT_ID|EMAILS|URL|URI", e["key"]) and e["key"] != "SYSTEM_MAIL_BACKEND":
            assert "value" not in e, e["key"]


def test_blueprint_health_check_is_the_health_route(blueprint):
    assert blueprint["services"][0]["healthCheckPath"] == "/health"
