"""Database connectivity check used by /health (ORM setup lives in extensions.py)."""


def check_database(database_url):
    """Return (ok, detail). Never raises, never leaks the connection URL."""
    if not database_url:
        return False, "DATABASE_URL not configured"
    try:
        from sqlalchemy import create_engine, text

        engine = create_engine(database_url, connect_args={"connect_timeout": 5})
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        finally:
            engine.dispose()
        return True, "ok"
    except Exception as exc:  # noqa: BLE001 - report type only, avoid leaking credentials
        return False, f"database unreachable ({type(exc).__name__})"
