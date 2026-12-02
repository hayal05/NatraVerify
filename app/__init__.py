import os

from flask import Flask

from .config import Config, normalize_database_url
from .extensions import csrf, db, migrate
from .mailer import build_mailer

MIGRATIONS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "migrations")


def create_app(config_overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if config_overrides:
        app.config.update(config_overrides)

    if not app.config.get("SECRET_KEY") and not app.config.get("TESTING"):
        raise RuntimeError("SECRET_KEY environment variable is required")

    # Overrides may replace DATABASE_URL; always derive the SQLAlchemy URI from it.
    database_url = normalize_database_url(app.config.get("DATABASE_URL"))
    app.config["DATABASE_URL"] = database_url
    if not database_url and not app.config.get("TESTING"):
        raise RuntimeError("DATABASE_URL environment variable is required")
    app.config.setdefault("SQLALCHEMY_DATABASE_URI", database_url or "postgresql+psycopg://unconfigured/unconfigured")
    app.config.setdefault("SQLALCHEMY_ENGINE_OPTIONS", {"pool_pre_ping": True})

    from .production_check import enforce_production_config

    if not app.config.get("TESTING"):
        enforce_production_config(app.config)  # no-op unless APP_ENV=production

    from .crypto import init_token_cipher

    init_token_cipher(app)  # fails fast outside tests if TOKEN_ENCRYPTION_KEY is missing or invalid

    db.init_app(app)
    migrate.init_app(app, db, directory=MIGRATIONS_DIR)
    csrf.init_app(app)

    from .google_config import log_google_status

    log_google_status(app)
    app.extensions["system_mailer"] = build_mailer(app.config["SYSTEM_MAIL_BACKEND"])

    from . import admin, api, auth, health, main, models, oauth_google, password_reset, projects, senders, site  # noqa: F401 - models imported so metadata is registered
    from .errors import register_error_handlers

    app.register_blueprint(health.bp)
    app.register_blueprint(api.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(password_reset.bp)
    app.register_blueprint(projects.bp)
    app.register_blueprint(oauth_google.bp)
    app.register_blueprint(senders.bp)
    app.register_blueprint(admin.bp)
    app.register_blueprint(site.bp)
    app.register_blueprint(main.bp)
    register_error_handlers(app)
    return app
