"""Task 4.2.2: ``POST /api/v1/otp/verify`` loads the verification inside the calling project.

The code is not checked yet (4.2.3 to 4.2.7): a verification that is found answers the temporary
(since 4.2.7 a right code verifies it). What is tested here is the part that stays:
validation first, then ``404 not_found`` for every id the calling project does not own.
"""
import logging
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from api_helpers import bearer, code_of
from otp_helpers import make_otp_app, setup_project
from app import api, verifications
from app.api_errors import ERROR_CODES
from app.extensions import db
from app.models import Verification, new_verification_id
from app.otp import hash_otp

URL = "/api/v1/otp/verify"
SECRET = "test-only"
GOOD_ID = "ver_" + "a1b2c3d4e5f6g7h8i9j0k1l2"
NOT_FOUND = ERROR_CODES["not_found"]


# ---- No database --------------------------------------------------------------------------


def test_route_exists_and_is_post_only(make_app):
    rules = [r for r in make_app().url_map.iter_rules() if r.rule == URL]
    assert len(rules) == 1 and rules[0].endpoint == "api.otp_verify"
    assert "POST" in rules[0].methods
    assert not ({"GET", "PUT", "PATCH", "DELETE"} & rules[0].methods)


def test_requires_a_key_before_anything_else(make_app):
    client = make_app().test_client()
    body = {"verification_id": GOOD_ID, "code": "123456"}
    for resp in (client.post(URL, json=body), client.post(URL, data="not json"), client.post(URL)):
        assert resp.status_code == 401 and code_of(resp) == "missing_api_key"


def test_other_methods_are_a_json_405(make_app):
    client = make_app().test_client()
    for method in ("get", "put", "patch", "delete"):
        resp = getattr(client, method)(URL)
        assert resp.status_code == 405 and code_of(resp) == "method_not_allowed", method


def test_the_temporary_501_is_gone():
    assert "not_implemented" not in ERROR_CODES


def test_the_loader_selects_by_id_project_and_type():
    """Static guard: the scoping is in the query, not in a check after it."""
    import inspect

    src = inspect.getsource(verifications.get_project_otp_verification)
    for needle in ("Verification.id ==", "Verification.project_id ==", 'Verification.type == "otp"'):
        assert needle in src


# ---- Real database ------------------------------------------------------------------------


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def add_verification(app, project_id, *, type="otp", status="sent", code="123456", attempts=0, **over):
    """Insert one verification row directly. Returns its id."""
    vid = over.pop("id", None) or new_verification_id()
    now = datetime.now(timezone.utc)
    cols = dict(
        id=vid, project_id=project_id, type=type, recipient="user@example.com", purpose="signup",
        expires_at=now + timedelta(minutes=10), max_attempts=5, attempts=attempts, status=status,
    )
    if type == "otp":
        cols["code_hash"] = hash_otp(SECRET, vid, code)
    else:
        cols["token_hash"] = "ab" * 32
    cols.update(over)
    with app.app_context():
        db.session.add(Verification(**cols))
        db.session.commit()
    return vid


def snapshot(app):
    """Every verification row as a dict, to prove a request changed nothing."""
    with app.app_context():
        result = db.session.execute(sa.text("SELECT * FROM verifications ORDER BY id")).mappings().all()
        return [dict(r) for r in result]


def verify(app, key, body=None, **kw):
    body = {"verification_id": GOOD_ID, "code": "123456"} if body is None else body
    return app.test_client().post(URL, json=body, headers=bearer(key), **kw)


def test_a_verification_of_the_calling_project_is_found(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    resp = verify(api_app, key, {"verification_id": vid, "code": "123456"})
    assert resp.status_code == 200  # found (and, with the right code, verified: 4.2.7)


def test_a_missing_id_is_not_found(api_app):
    pid, key = setup_project(api_app, sender=False)
    add_verification(api_app, pid)
    resp = verify(api_app, key, {"verification_id": new_verification_id(), "code": "123456"})
    assert resp.status_code == 404 and code_of(resp) == "not_found"
    assert resp.get_json()["error"]["message"] == NOT_FOUND[1]


def test_another_projects_id_is_not_found_and_identical_to_a_missing_one(api_app):
    pid_a, key_a = setup_project(api_app, email="a@example.com", sender=False)
    pid_b, key_b = setup_project(api_app, email="b@example.com", sender=False)
    id_b = add_verification(api_app, pid_b)
    missing = verify(api_app, key_a, {"verification_id": new_verification_id(), "code": "123456"})
    foreign = verify(api_app, key_a, {"verification_id": id_b, "code": "123456"})
    assert foreign.status_code == 404 and code_of(foreign) == "not_found"
    assert (foreign.status, foreign.get_data()) == (missing.status, missing.get_data())
    assert dict(foreign.headers).keys() == dict(missing.headers).keys()
    # ... and it is still B's own:
    assert verify(api_app, key_b, {"verification_id": id_b, "code": "123456"}).status_code == 200


def test_another_project_of_the_same_owner_is_not_found(api_app):
    with api_app.app_context():
        from api_helpers import make_key, make_project

        first = make_project(name="One")
        second = make_project(name="Two")
        gen, _ = make_key(second)
        first_id, key_second = first.id, gen.plaintext
    vid = add_verification(api_app, first_id)
    resp = verify(api_app, key_second, {"verification_id": vid, "code": "123456"})
    assert resp.status_code == 404 and code_of(resp) == "not_found"


def test_a_link_verification_is_not_found_here(api_app):
    pid, key = setup_project(api_app, sender=False)
    link_id = add_verification(api_app, pid, type="link")
    resp = verify(api_app, key, {"verification_id": link_id, "code": "123456"})
    assert resp.status_code == 404 and code_of(resp) == "not_found"


@pytest.mark.parametrize("status", ["pending", "sent", "verified", "failed", "expired", "locked"])
def test_lookup_does_not_depend_on_status(api_app, status):
    """The lookup finds a row in every state; what each state answers is tested in 4.2.4's file."""
    extra = {"verified_at": datetime.now(timezone.utc)} if status == "verified" else {}
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid, status=status, **extra)
    resp = verify(api_app, key, {"verification_id": vid, "code": "123456"})
    assert resp.status_code != 404  # found, whatever it then answers


def test_nothing_is_changed_by_any_outcome(api_app):
    pid, key = setup_project(api_app, sender=False)
    pid_b, _ = setup_project(api_app, email="b@example.com", sender=False)
    mine = add_verification(api_app, pid)  # not called below: any code on a live own row counts or verifies
    theirs = add_verification(api_app, pid_b)
    link = add_verification(api_app, pid, type="link")
    before = snapshot(api_app)
    for vid in (theirs, link, new_verification_id()):
        for code in ("123456", "000000", "999999"):
            verify(api_app, key, {"verification_id": vid, "code": code})
    assert snapshot(api_app) == before  # not even attempts


def test_validation_comes_before_the_database(api_app, monkeypatch):
    pid, key = setup_project(api_app, sender=False)

    def boom(*a, **k):
        raise AssertionError("the database was read for an invalid request")

    monkeypatch.setattr(api, "get_project_otp_verification", boom)
    for body in ({"verification_id": "nope", "code": "123456"}, {"verification_id": GOOD_ID, "code": "12"},
                 {"verification_id": GOOD_ID}, {"code": "123456"}, {}, {"verification_id": GOOD_ID, "code": "123456", "x": 1}):
        resp = verify(api_app, key, body)
        assert resp.status_code == 400 and code_of(resp) == "validation_error"
    assert api_app.test_client().post(URL, data="x", headers=bearer(key), content_type="text/plain").status_code == 415


def test_the_project_comes_from_the_key_never_from_the_body(api_app):
    pid_a, key_a = setup_project(api_app, email="a@example.com", sender=False)
    pid_b, _ = setup_project(api_app, email="b@example.com", sender=False)
    id_b = add_verification(api_app, pid_b)
    resp = verify(api_app, key_a, {"verification_id": id_b, "code": "123456", "project_id": pid_b})
    assert resp.status_code == 400 and code_of(resp) == "validation_error"
    resp = verify(api_app, key_a, {"verification_id": id_b, "code": "123456"})
    assert resp.status_code == 404
    resp = api_app.test_client().post(f"{URL}?project_id={pid_b}", json={"verification_id": id_b, "code": "123456"},
                                      headers={**bearer(key_a), "X-Project-Id": str(pid_b)})
    assert resp.status_code == 404


def test_a_disabled_project_cannot_look_anything_up(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    with api_app.app_context():
        db.session.execute(sa.text("UPDATE projects SET status = 'disabled' WHERE id = :i"), {"i": pid})
        db.session.commit()
    resp = verify(api_app, key, {"verification_id": vid, "code": "123456"})
    assert resp.status_code == 403 and code_of(resp) == "project_disabled"


def test_a_revoked_key_cannot_look_anything_up(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    with api_app.app_context():
        db.session.execute(sa.text("UPDATE api_keys SET status = 'revoked', revoked_at = now() WHERE project_id = :i"),
                           {"i": pid})
        db.session.commit()
    assert verify(api_app, key, {"verification_id": vid, "code": "123456"}).status_code == 401


def test_a_database_failure_is_a_plain_500_with_nothing_leaked(api_app, monkeypatch, caplog):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    from sqlalchemy.exc import OperationalError

    real = db.session.execute

    def failing(statement, *a, **k):
        if "verifications" in str(statement):
            raise OperationalError("SELECT secret-sql", {"p": "secret-param"}, Exception("secret-driver-text"))
        return real(statement, *a, **k)

    monkeypatch.setattr(db.session, "execute", failing)
    with caplog.at_level(logging.DEBUG):
        resp = verify(api_app, key, {"verification_id": vid, "code": "123456"})
    assert resp.status_code == 500 and code_of(resp) == "internal_error"
    text = resp.get_data(as_text=True) + caplog.text
    assert "secret" not in text and vid not in text and "123456" not in text
    assert "OperationalError" in caplog.text  # the class name only


def test_the_code_and_id_are_never_logged_or_echoed(api_app, caplog):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid, code="424242")
    with caplog.at_level(logging.DEBUG):
        found = verify(api_app, key, {"verification_id": vid, "code": "424242"})
        missing = verify(api_app, key, {"verification_id": GOOD_ID, "code": "424242"})
    assert found.status_code == 200 and "424242" not in found.get_data(as_text=True)
    assert "424242" not in missing.get_data(as_text=True) and vid not in missing.get_data(as_text=True)
    assert "424242" not in caplog.text and vid not in caplog.text


def test_responses_set_no_cookie_and_the_transaction_is_ended(api_app):
    pid, key = setup_project(api_app, sender=False)
    vid = add_verification(api_app, pid)
    resp = verify(api_app, key, {"verification_id": vid, "code": "123456"})
    assert "Set-Cookie" not in resp.headers
    with api_app.app_context():
        # a fresh session sees no leftover lock or open write from the request
        assert db.session.scalar(sa.text("SELECT count(*) FROM pg_stat_activity "
                                         "WHERE state = 'idle in transaction' AND datname = current_database()")) == 0
