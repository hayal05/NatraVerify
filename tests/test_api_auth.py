"""``require_api_key`` (Task 2.3.3).

Header parsing and format rejection need no database. Lookups use real PostgreSQL.
The last-used update is tested in test_api_last_used.py (2.3.5); the full matrix is 2.3.7.
"""
import pytest

from app import api_auth
from app.api_auth import parse_bearer
from app.api_keys import generate_api_key, hash_api_key
from api_helpers import bearer, code_of, make_key, make_project, with_auth_probe
from app.extensions import db
from app.models import ApiKey, Project


# ---- parse_bearer -------------------------------------------------------------------


@pytest.mark.parametrize("value", ["Bearer abc", "bearer abc", "BEARER abc", "  Bearer abc  "])
def test_parse_bearer_accepts_the_scheme_in_any_case(value):
    assert parse_bearer(value) == "abc"


@pytest.mark.parametrize(
    "value",
    [None, "", " ", "Bearer", "Bearer ", "Bearer  abc", "Bearer a b", "Basic abc", "Token abc",
     "abc", "Bearerabc", "Bearer\tabc", "Bearer abc\n", "Bearer\nabc"],
)
def test_parse_bearer_rejects_everything_else(value):
    # "Bearer abc\n" has its trailing whitespace stripped, so it is the one valid-looking case.
    expected = "abc" if value == "Bearer abc\n" else None
    assert parse_bearer(value) == expected


def test_parse_bearer_never_raises_on_odd_types():
    assert parse_bearer(123) is None and parse_bearer(b"Bearer abc") is None


# ---- No database needed: these never reach a query ---------------------------------------


def test_missing_header_is_missing_api_key(make_app):
    resp = with_auth_probe(make_app()).test_client().get("/api/v1/_whoami")
    assert resp.status_code == 401 and code_of(resp) == "missing_api_key"


@pytest.mark.parametrize("value", ["", "Bearer", "Bearer ", "Basic dXNlcjpwYXNz", "Bearer a b", "evaas_live_x"])
def test_malformed_header_is_missing_api_key(make_app, value):
    resp = with_auth_probe(make_app()).test_client().get("/api/v1/_whoami", headers={"Authorization": value})
    assert resp.status_code == 401 and code_of(resp) == "missing_api_key"


@pytest.mark.parametrize(
    "token",
    [
        "garbage",
        "evaas_live_abc",
        "evaas_test_abcd1234_" + "A" * 40,          # wrong scheme
        "evaas_live_ABCD1234_" + "A" * 40,          # prefix must be lowercase
        "evaas_live_abcd1234_" + "A" * 39,          # secret too short
        "evaas_live_abcd1234_" + "A" * 41,          # secret too long
        "evaas_live_abcd1234_" + "A" * 39 + "-",    # bad character
        "x" * 5000,
    ],
)
def test_badly_formed_key_is_invalid_without_touching_the_database(make_app, token, monkeypatch):
    def no_db(*a, **k):
        raise AssertionError("database was queried")

    monkeypatch.setattr(db.session, "execute", no_db)
    resp = with_auth_probe(make_app()).test_client().get("/api/v1/_whoami", headers=bearer(token))
    assert resp.status_code == 401 and code_of(resp) == "invalid_api_key"


def test_session_cookie_does_not_substitute_for_a_key(make_app):
    app = with_auth_probe(make_app())
    client = app.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = 1
    assert code_of(client.get("/api/v1/_whoami")) == "missing_api_key"


def test_error_responses_never_echo_the_presented_key(make_app):
    token = "evaas_live_abcd1234_" + "S" * 39 + "-"
    resp = with_auth_probe(make_app()).test_client().get("/api/v1/_whoami", headers=bearer(token))
    assert token not in resp.get_data(as_text=True) and "S" * 40 not in resp.get_data(as_text=True)


def test_compare_digest_is_used_for_the_hash_comparison(make_app, monkeypatch):
    """A static check that the comparison goes through hmac.compare_digest."""
    calls = []
    real = api_auth.hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(api_auth.hmac, "compare_digest", spy)

    class Row:
        def __init__(self, h):
            self.key_hash = h

    key = generate_api_key()

    class FakeResult:
        def all(self):
            return [(Row(key.key_hash), "project", True), (Row("0" * 64), "other", True)]

    monkeypatch.setattr(db.session, "execute", lambda *a, **k: FakeResult())
    app = make_app()
    with app.app_context():
        found = api_auth.find_api_key(key.plaintext)
    assert found[1] == "project"
    assert len(calls) == 2  # every candidate compared, no early exit


# ---- Real database ----------------------------------------------------------------------


@pytest.fixture
def auth_app(migrated_app):
    return with_auth_probe(migrated_app)


def test_valid_key_authenticates_and_sets_project_and_key(auth_app):
    with auth_app.app_context():
        project = make_project()
        gen, row = make_key(project)
        project_id, key_id = project.id, row.id
    resp = auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    assert resp.status_code == 200
    assert resp.get_json() == {"project_id": project_id, "key_id": key_id}


def test_works_for_post_without_csrf(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project())
    assert auth_app.test_client().post("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 200


def test_scheme_is_case_insensitive(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project())
    resp = auth_app.test_client().get("/api/v1/_whoami", headers={"Authorization": f"bearer {gen.plaintext}"})
    assert resp.status_code == 200


def test_unknown_prefix_is_invalid_api_key(auth_app):
    with auth_app.app_context():
        make_key(make_project())
    other = generate_api_key()
    resp = auth_app.test_client().get("/api/v1/_whoami", headers=bearer(other.plaintext))
    assert resp.status_code == 401 and code_of(resp) == "invalid_api_key"


def test_right_prefix_wrong_secret_is_invalid_api_key(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project())
    forged = gen.plaintext[:-1] + ("A" if gen.plaintext[-1] != "A" else "B")
    resp = auth_app.test_client().get("/api/v1/_whoami", headers=bearer(forged))
    assert resp.status_code == 401 and code_of(resp) == "invalid_api_key"


def test_unknown_and_wrong_secret_look_identical(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project())
    last = gen.plaintext[-1]
    wrong_secret = gen.plaintext[:-1] + ("y" if last != "y" else "z")
    client = auth_app.test_client()
    a = client.get("/api/v1/_whoami", headers=bearer(wrong_secret))
    b = client.get("/api/v1/_whoami", headers=bearer(generate_api_key().plaintext))
    assert a.status_code == b.status_code == 401
    assert a.get_json() == b.get_json()


def test_prefix_collision_still_finds_the_right_key(auth_app):
    """The prefix is only 8 characters and not unique; the hash decides."""
    prefix = "samepfx1"
    key_a = f"evaas_live_{prefix}_" + "A" * 40
    key_b = f"evaas_live_{prefix}_" + "B" * 40
    with auth_app.app_context():
        project_a, project_b = make_project(name="A"), make_project(name="B")
        for project, key in ((project_a, key_a), (project_b, key_b)):
            db.session.add(ApiKey(project_id=project.id, key_prefix=prefix, key_hash=hash_api_key(key)))
        db.session.commit()
        a_id, b_id = project_a.id, project_b.id
    client = auth_app.test_client()
    assert client.get("/api/v1/_whoami", headers=bearer(key_a)).get_json()["project_id"] == a_id
    assert client.get("/api/v1/_whoami", headers=bearer(key_b)).get_json()["project_id"] == b_id
    third = f"evaas_live_{prefix}_" + "C" * 40
    assert code_of(client.get("/api/v1/_whoami", headers=bearer(third))) == "invalid_api_key"


def test_revoked_key_is_key_revoked(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project(), status="revoked")
    resp = auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    assert resp.status_code == 401 and code_of(resp) == "key_revoked"


def test_disabled_project_is_project_disabled(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project(status="disabled"))
    resp = auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    assert resp.status_code == 403 and code_of(resp) == "project_disabled"


def test_revoked_key_in_a_disabled_project_reports_the_key(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project(status="disabled"), status="revoked")
    assert code_of(auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))) == "key_revoked"


def test_key_works_again_after_the_project_is_re_enabled(auth_app):
    with auth_app.app_context():
        project = make_project(status="disabled")
        gen, _ = make_key(project)
        pid = project.id
    client = auth_app.test_client()
    assert client.get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 403
    with auth_app.app_context():
        db.session.get(Project, pid).status = "active"
        db.session.commit()
    assert client.get("/api/v1/_whoami", headers=bearer(gen.plaintext)).status_code == 200


def test_authentication_sets_no_cookie(auth_app):
    with auth_app.app_context():
        gen, _ = make_key(make_project())
    resp = auth_app.test_client().get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    assert resp.headers.getlist("Set-Cookie") == []


def test_plaintext_key_is_not_logged(auth_app, caplog):
    with auth_app.app_context():
        gen, _ = make_key(make_project())
    caplog.set_level("DEBUG")
    client = auth_app.test_client()
    client.get("/api/v1/_whoami", headers=bearer(gen.plaintext))
    client.get("/api/v1/_whoami", headers=bearer(gen.plaintext[:-1] + "Q"))
    secret = gen.plaintext.rsplit("_", 1)[1]
    assert secret not in caplog.text and gen.key_hash not in caplog.text
