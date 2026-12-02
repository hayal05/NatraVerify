import pytest

from app import create_app
from app.config import normalize_database_url
from app.dbcheck import check_database


def test_health_ok(make_app):
    client = make_app(db_check=lambda url: (True, "ok")).test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok", "database": "ok"}


def test_health_503_when_db_down(make_app):
    client = make_app(db_check=lambda url: (False, "database unreachable (OperationalError)")).test_client()
    resp = client.get("/health")
    assert resp.status_code == 503
    assert resp.get_json()["status"] == "error"


def test_health_does_not_leak_database_url(make_app):
    client = make_app(
        db_check=lambda url: (False, "database unreachable (X)"),
        DATABASE_URL="postgresql+psycopg://user:s3cret@host/db",
    ).test_client()
    assert "s3cret" not in client.get("/health").get_data(as_text=True)


def test_check_database_without_url_fails_cleanly():
    ok, detail = check_database(None)
    assert ok is False and "not configured" in detail


def test_check_database_unreachable_does_not_raise_or_leak():
    ok, detail = check_database("postgresql+psycopg://user:s3cret@127.0.0.1:1/db")
    assert ok is False
    assert "s3cret" not in detail


def test_secret_key_required_outside_testing(monkeypatch):
    monkeypatch.setattr("app.config.Config.SECRET_KEY", None)
    with pytest.raises(RuntimeError):
        create_app({"TESTING": False})


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("postgres://u:p@h/d", "postgresql+psycopg://u:p@h/d"),
        ("postgresql://u:p@h/d", "postgresql+psycopg://u:p@h/d"),
        ("postgresql+psycopg://u:p@h/d", "postgresql+psycopg://u:p@h/d"),
        (None, None),
    ],
)
def test_normalize_database_url(raw, expected):
    assert normalize_database_url(raw) == expected


# ---- Real PostgreSQL path (skipped unless TEST_DATABASE_URL is set) ----------


def test_check_database_real_postgres(clean_db_url):
    assert check_database(clean_db_url) == (True, "ok")


def test_health_endpoint_real_postgres(make_app, clean_db_url):
    resp = make_app(DATABASE_URL=clean_db_url).test_client().get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok", "database": "ok"}


def test_database_url_required_outside_testing(monkeypatch):
    monkeypatch.setattr("app.config.Config.DATABASE_URL", None)
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        create_app({"TESTING": False, "SECRET_KEY": "k"})
