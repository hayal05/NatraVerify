import os
import uuid

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from app import create_app
from app.config import normalize_database_url


@pytest.fixture(autouse=True)
def no_real_http(monkeypatch):
    """Tests never talk to Google (or anyone). Mock ``requests.post`` to test a call."""
    import requests.adapters

    def blocked(self, request, **kwargs):
        raise AssertionError(f"real HTTP request attempted in a test: {request.method} {request.url}")

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", blocked)


@pytest.fixture
def make_app():
    def _make(db_check=None, **extra):
        cfg = {
            "TESTING": True,
            "SECRET_KEY": "test-only",
            "DATABASE_URL": "postgresql+psycopg://x",
            # Most tests post forms without tokens and use plain http; the
            # CSRF and cookie-flag tests switch these back on explicitly.
            "WTF_CSRF_ENABLED": False,
            "SESSION_COOKIE_SECURE": False,
        }
        if db_check:
            cfg["DB_CHECK"] = db_check
        cfg.update(extra)
        return create_app(cfg)

    return _make


# ---- Real PostgreSQL fixtures -------------------------------------------------
# Set TEST_DATABASE_URL to any PostgreSQL URL whose role may CREATE DATABASE.
# Each test gets its own throwaway database, so tests never touch real data.


@pytest.fixture(scope="session")
def pg_admin_url():
    raw = os.environ.get("TEST_DATABASE_URL")
    if not raw:
        pytest.skip("TEST_DATABASE_URL not set; skipping real-PostgreSQL tests")
    return normalize_database_url(raw)


@pytest.fixture
def clean_db_url(pg_admin_url):
    """URL of a freshly created, empty database (dropped after the test)."""
    name = f"evaas_test_{uuid.uuid4().hex[:12]}"
    admin = sa.create_engine(pg_admin_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    url = make_url(pg_admin_url).set(database=name).render_as_string(hide_password=False)
    try:
        yield url
    finally:
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture
def pg_app(make_app, clean_db_url):
    """App bound to an empty real database (no schema yet)."""
    app = make_app(DATABASE_URL=clean_db_url)
    yield app
    from app.extensions import db

    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def migrated_app(pg_app):
    """App bound to a real database upgraded to the latest migration."""
    from flask_migrate import upgrade

    with pg_app.app_context():
        upgrade()
    return pg_app
