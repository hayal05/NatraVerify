"""The /api/v1 blueprint (Task 2.3.1): registered, CSRF-exempt, JSON errors, no cookies.

The blueprint has no endpoints yet, so the tests add probe routes to the app.
A probe whose endpoint is named ``api.<name>`` belongs to the blueprint, which is
what the CSRF exemption looks at.
"""
from flask import g, jsonify

PASSWORD = "correct horse battery"
ALL_WRITE_METHODS = ["POST", "PUT", "PATCH", "DELETE"]


def with_probes(app):
    def api_probe():
        return jsonify({"ok": True, "session_user_loaded": g.user is not None})

    def boom():
        raise RuntimeError("secret internal detail")

    app.add_url_rule("/api/v1/_probe", endpoint="api.probe", view_func=api_probe, methods=ALL_WRITE_METHODS)
    app.add_url_rule("/api/v1/_get_only", endpoint="api.get_only", view_func=api_probe, methods=["GET"])
    app.add_url_rule("/api/v1/_boom", endpoint="api.boom", view_func=boom, methods=["GET"])
    # Same shape but outside the blueprint: must still be protected.
    app.add_url_rule("/apix/_probe", endpoint="main.outside_probe", view_func=api_probe, methods=["POST"])
    return app


def csrf_app(make_app):
    return with_probes(make_app(WTF_CSRF_ENABLED=True))


# ---- Registration ---------------------------------------------------------------------


def test_blueprint_is_registered_under_api_v1(make_app):
    app = make_app()
    assert "api" in app.blueprints and app.blueprints["api"].url_prefix == "/api/v1"


# ---- CSRF ---------------------------------------------------------------------------


def test_api_writes_need_no_csrf_token(make_app):
    client = csrf_app(make_app).test_client()
    for method in ALL_WRITE_METHODS:
        resp = client.open("/api/v1/_probe", method=method, json={"x": 1})
        assert resp.status_code == 200, method
        assert resp.get_json()["ok"] is True


def test_csrf_is_still_enforced_outside_the_api(make_app):
    client = csrf_app(make_app).test_client()
    assert client.post("/apix/_probe").status_code == 400        # a lookalike path
    assert client.post("/login", data={"email": "a@example.com", "password": "x"}).status_code == 400
    assert client.post("/forgot-password", data={"email": "a@example.com"}).status_code == 400


# ---- JSON errors -----------------------------------------------------------------------


def test_unknown_api_path_is_a_json_404(make_app):
    resp = with_probes(make_app()).test_client().get("/api/v1/does-not-exist")
    assert resp.status_code == 404 and resp.is_json
    assert resp.get_json() == {"error": {"code": "not_found", "message": "The page you are looking for does not exist."}}


def test_wrong_method_is_a_json_405(make_app):
    resp = with_probes(make_app()).test_client().post("/api/v1/_get_only")
    assert resp.status_code == 405 and resp.is_json
    assert resp.get_json()["error"]["code"] == "method_not_allowed"


def test_server_error_is_json_and_hides_details(make_app):
    app = with_probes(make_app())
    app.config["PROPAGATE_EXCEPTIONS"] = False
    resp = app.test_client().get("/api/v1/_boom")
    assert resp.status_code == 500 and resp.is_json
    assert resp.get_json()["error"]["code"] == "internal_error"
    assert "secret internal detail" not in resp.get_data(as_text=True)


def test_csrf_failure_outside_the_api_is_html_not_json(make_app):
    resp = csrf_app(make_app).test_client().post("/apix/_probe")
    assert resp.status_code == 400 and not resp.is_json


# ---- No cookies in the API --------------------------------------------------------------


def test_api_requests_never_load_the_session_user_and_need_no_database(make_app):
    """A session cookie naming a user is ignored. The app here has no real database,
    so this would fail with an error if the user were looked up."""
    app = with_probes(make_app())
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = 1
    resp = client.get("/api/v1/_get_only")
    assert resp.status_code == 200 and resp.get_json()["session_user_loaded"] is False


def test_api_responses_set_no_cookie_and_do_not_vary_on_cookie(make_app):
    app = with_probes(make_app())
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = 1
    for resp in (client.get("/api/v1/_get_only"), client.get("/api/v1/nope"), client.post("/api/v1/_probe")):
        assert resp.headers.getlist("Set-Cookie") == []
        assert "cookie" not in resp.headers.get("Vary", "").lower()


# ---- With a real database ------------------------------------------------------------------


def test_signed_in_browser_session_does_not_authenticate_api_calls(migrated_app):
    app = with_probes(migrated_app)
    client = app.test_client()
    resp = client.post(
        "/register",
        data={"email": "alice@example.com", "password": PASSWORD, "confirm_password": PASSWORD},
    )
    assert resp.status_code == 302
    assert client.get("/dashboard").status_code == 200       # the browser session works on the site
    api = client.get("/api/v1/_get_only")                    # same cookie, API path
    assert api.status_code == 200 and api.get_json()["session_user_loaded"] is False
    assert client.get("/dashboard").status_code == 200       # and the API call did not end the session


def test_website_pages_still_load_the_session_user(migrated_app):
    client = migrated_app.test_client()
    client.post(
        "/register",
        data={"email": "alice@example.com", "password": PASSWORD, "confirm_password": PASSWORD},
    )
    assert "alice@example.com" in client.get("/dashboard").get_data(as_text=True)
