from flask import Blueprint, current_app, jsonify

from .dbcheck import check_database

bp = Blueprint("health", __name__)


@bp.get("/health")
def health():
    checker = current_app.config.get("DB_CHECK") or check_database
    ok, detail = checker(current_app.config.get("DATABASE_URL"))
    body = {"status": "ok" if ok else "error", "database": detail}
    return jsonify(body), (200 if ok else 503)
