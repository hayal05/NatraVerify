"""Application configuration. All secrets come from environment variables."""
import os
from datetime import timedelta


def normalize_database_url(url):
    """Render supplies postgres:// URLs; SQLAlchemy + psycopg 3 needs postgresql+psycopg://."""
    if not url:
        return url
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def _env_bool(name, default):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


class Config:
    # "production" turns on the fail-fast checks of app/production_check.py (Task S.3).
    APP_ENV = os.environ.get("APP_ENV") or "development"

    SECRET_KEY = os.environ.get("SECRET_KEY")
    DATABASE_URL = normalize_database_url(os.environ.get("DATABASE_URL"))
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID")
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET")
    GOOGLE_REDIRECT_URI = os.environ.get("GOOGLE_REDIRECT_URI")
    TOKEN_ENCRYPTION_KEY = os.environ.get("TOKEN_ENCRYPTION_KEY")

    # Sessions: signed cookie, not readable by JS, not sent cross-site on POST.
    # SESSION_COOKIE_SECURE=0 is only for plain-http local development.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", True)
    PERMANENT_SESSION_LIFETIME = timedelta(days=int(os.environ.get("SESSION_LIFETIME_DAYS") or 7))

    # CSRF tokens live as long as the session instead of expiring after an hour.
    WTF_CSRF_TIME_LIMIT = None

    # Absolute base URL used in emailed links (e.g. https://evaas.onrender.com).
    # Set it in production so links never depend on the request's Host header.
    APP_BASE_URL = (os.environ.get("APP_BASE_URL") or "").rstrip("/")

    # Platform emails (password reset). "disabled" sends nothing, "console"
    # prints the full message (local development only), "memory" is for tests.
    # The Gmail-backed sender is added in Task 3.3.
    SYSTEM_MAIL_BACKEND = os.environ.get("SYSTEM_MAIL_BACKEND") or "disabled"

    # Who may connect the platform's own Gmail sender (Task 3.3.8): a comma- or
    # space-separated list of account emails. Empty means nobody (fails closed).
    ADMIN_EMAILS = os.environ.get("ADMIN_EMAILS") or ""

    # Public pages (home, privacy, terms, Gmail access). SITE_NAME must match the app
    # name on the Google consent screen; SUPPORT_EMAIL is the contact shown on them.
    SITE_NAME = (os.environ.get("SITE_NAME") or "NatraVerify").strip()
    SUPPORT_EMAIL = (os.environ.get("SUPPORT_EMAIL") or "").strip()
    PASSWORD_RESET_LIFETIME_MINUTES = 60

    # API keys: how often a key's last_used_at may be written (Task 2.3.5). A
    # busy client would otherwise cause one database write per request.
    API_KEY_LAST_USED_INTERVAL_SECONDS = 60

    # Google OAuth `state` values (Task 3.1.3): how long a connect attempt may take.
    OAUTH_STATE_LIFETIME_MINUTES = 10

    # Calls to Google's servers (Task 3.1.6): read timeout in seconds. A request that
    # hangs would otherwise hold a gunicorn worker, which is scarce on Render Free.
    GOOGLE_HTTP_TIMEOUT_SECONDS = 10
