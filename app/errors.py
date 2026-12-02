"""Error pages. Browser requests get an HTML page, /api/ requests get JSON."""
from flask import jsonify, render_template, request
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from .api_errors import ApiError, error_body, error_response
from .extensions import db

_COPY = {
    400: ("bad_request", "Bad request", "The request could not be understood."),
    403: ("forbidden", "Access denied", "You do not have access to this page."),
    404: ("not_found", "Page not found", "The page you are looking for does not exist."),
    405: ("method_not_allowed", "Method not allowed", "This page does not accept that kind of request."),
    500: ("internal_error", "Something went wrong", "An unexpected error occurred. Please try again in a moment."),
}
_CSRF_MESSAGE = "Your session expired or the form was invalid. Reload the page and try again."


def _wants_json():
    return request.path.startswith("/api/")


def _respond(status, message=None):
    code, heading, default_message = _COPY.get(
        status, ("error", "Request failed", "The request could not be completed.")
    )
    message = message or default_message
    if _wants_json():
        return jsonify(error_body(code, message)), status
    try:
        html = render_template("errors/error.html", status=status, heading=heading, message=message)
    except Exception:  # never let the error page itself fail
        html = f"<h1>{heading}</h1><p>{message}</p>"
    return html, status


def register_error_handlers(app):
    @app.errorhandler(ApiError)
    def api_error(exc):
        return error_response(exc.code, exc.message, exc.status, exc.headers, exc.details)

    @app.errorhandler(CSRFError)
    def csrf_error(_exc):
        return _respond(400, _CSRF_MESSAGE)

    @app.errorhandler(HTTPException)
    def http_error(exc):
        return _respond(exc.code or 500)

    @app.errorhandler(500)
    def server_error(_exc):
        try:
            db.session.rollback()  # leave no half-finished transaction behind
        except Exception:
            pass
        return _respond(500)
