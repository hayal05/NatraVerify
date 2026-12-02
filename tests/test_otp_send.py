"""Tasks 4.1.5 and 4.1.6: POST /api/v1/otp/send saves the OTP request, then mails it.

These tests cover the saving, the validation and the response (Google is mocked and always
accepts); what happens when the mail cannot be sent is in ``tests/test_otp_delivery.py``.
"""
import json
import logging
import re
from datetime import datetime, timedelta, timezone

import pytest
import requests
import sqlalchemy as sa
from sqlalchemy.exc import OperationalError

from api_helpers import bearer, code_of
from otp_helpers import Google, make_otp_app, setup_project
from app import verifications
from app.extensions import db
from app.otp import hash_otp
from app.models import Project, Verification

URL = "/api/v1/otp/send"
SECRET = "test-only"  # SECRET_KEY used by the make_app fixture
KNOWN_CODE = "424242"


# ---- No database --------------------------------------------------------------------------


def test_route_exists_and_is_post_only(make_app):
    rules = [r for r in make_app().url_map.iter_rules() if r.rule == URL]
    assert len(rules) == 1 and rules[0].endpoint == "api.otp_send"
    assert "POST" in rules[0].methods
    assert not ({"GET", "PUT", "PATCH", "DELETE"} & rules[0].methods)


def test_requires_a_key_before_anything_else(make_app):
    client = make_app().test_client()
    for resp in (client.post(URL, json={"email": "a@b.co"}), client.post(URL, data="not json"), client.post(URL)):
        assert resp.status_code == 401 and code_of(resp) == "missing_api_key"


def test_other_methods_are_a_json_405(make_app):
    client = make_app().test_client()
    for method in ("get", "put", "patch", "delete"):
        resp = getattr(client, method)(URL)
        assert resp.status_code == 405 and code_of(resp) == "method_not_allowed", method


def test_new_otp_hides_the_code_in_repr():
    new = verifications.NewOtp("ver_" + "a" * 24, datetime.now(timezone.utc), "pending", KNOWN_CODE)
    assert KNOWN_CODE not in repr(new) and KNOWN_CODE not in str(new)


def test_iso_utc_format_and_rounding_down():
    from app.api import iso_utc

    moment = datetime(2026, 12, 2, 9, 30, 15, 999999, tzinfo=timezone.utc)
    assert iso_utc(moment) == "2026-12-02T09:30:15Z"
    plus3 = timezone(timedelta(hours=3))
    assert iso_utc(datetime(2026, 12, 2, 12, 30, 15, tzinfo=plus3)) == "2026-12-02T09:30:15Z"


# ---- Real database ------------------------------------------------------------------------


@pytest.fixture
def google(monkeypatch):
    """Google accepts everything (the failure cases are in test_otp_delivery.py)."""
    g = Google()
    monkeypatch.setattr(requests, "post", g)
    return g


@pytest.fixture
def api_app(make_app, clean_db_url, google):
    app = make_otp_app(make_app, clean_db_url)
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def known_code(monkeypatch):
    """Make the generated code predictable, so the tests can look for it."""
    monkeypatch.setattr(verifications, "generate_otp", lambda: KNOWN_CODE)
    return KNOWN_CODE


def rows(app):
    with app.app_context():
        return db.session.execute(sa.select(Verification).order_by(Verification.created_at)).scalars().all()


def count(app):
    with app.app_context():
        return db.session.scalar(sa.select(sa.func.count()).select_from(Verification))


def send(app, key, body=None, **kw):
    return app.test_client().post(URL, json={"email": "user@example.com"} if body is None else body,
                                  headers=bearer(key), **kw)


def test_saves_the_row_mails_it_and_answers_201(api_app):
    pid, key = setup_project(api_app)
    before = datetime.now(timezone.utc)
    resp = send(api_app, key, {"email": "user@example.com", "purpose": "signup"})
    assert resp.status_code == 201 and resp.mimetype == "application/json"
    body = resp.get_json()
    assert set(body) == {"verification_id", "status", "expires_at"}
    assert re.fullmatch(r"ver_[a-z0-9]{24}", body["verification_id"])
    assert body["status"] == "sent"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", body["expires_at"])
    (row,) = rows(api_app)
    assert row.id == body["verification_id"] and row.project_id == pid
    assert (row.type, row.recipient, row.purpose, row.status) == ("otp", "user@example.com", "signup", "sent")
    assert (row.attempts, row.resend_count) == (0, 0)
    assert row.last_sent_at is not None and row.sender_slot_used == "primary" and row.verified_at is None
    assert row.token_hash is None and re.fullmatch(r"[0-9a-f]{64}", row.code_hash)
    # Default project setting is 10 minutes; the response never promises more than the row holds.
    assert row.expires_at - before <= timedelta(minutes=10, seconds=5)
    stated = datetime.strptime(body["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert stated <= row.expires_at < stated + timedelta(seconds=1)


def test_defaults_and_normalisation(api_app):
    _, key = setup_project(api_app)
    assert send(api_app, key, {"email": "  User@Example.COM "}).status_code == 201
    (row,) = rows(api_app)
    assert row.recipient == "user@example.com" and row.purpose == "verification"


def test_project_settings_are_copied_onto_the_row(api_app):
    _, key = setup_project(api_app, otp_expiry_minutes=3, otp_max_attempts=2)
    send(api_app, key)
    (row,) = rows(api_app)
    assert row.max_attempts == 2
    assert timedelta(minutes=2, seconds=50) < row.expires_at - row.created_at < timedelta(minutes=3, seconds=10)


def test_later_settings_changes_do_not_alter_a_request_already_issued(api_app):
    pid, key = setup_project(api_app, otp_max_attempts=4)
    send(api_app, key)
    with api_app.app_context():
        project = db.session.get(Project, pid)
        project.otp_max_attempts, project.otp_expiry_minutes = 9, 59
        db.session.commit()
    (row,) = rows(api_app)
    assert row.max_attempts == 4 and row.expires_at - row.created_at < timedelta(minutes=11)


def test_the_stored_hash_is_the_keyed_hash_of_the_generated_code(api_app, known_code):
    _, key = setup_project(api_app)
    send(api_app, key)
    (row,) = rows(api_app)
    assert row.code_hash == hash_otp(SECRET, row.id, known_code)


def test_the_final_state_is_committed_before_the_response_is_built(api_app):
    """Visible to a separate connection, i.e. really committed. (That the row is committed as
    ``pending`` *before* Gmail is called is checked in test_otp_delivery.py.)"""
    _, key = setup_project(api_app)
    body = send(api_app, key).get_json()
    other = sa.create_engine(api_app.config["DATABASE_URL"])
    try:
        with other.connect() as conn:
            status = conn.execute(sa.text("select status from verifications where id = :i"),
                                  {"i": body["verification_id"]}).scalar_one()
    finally:
        other.dispose()
    assert status == "sent"


def test_each_request_is_its_own_row_with_its_own_hash(api_app):
    _, key = setup_project(api_app)
    ids = {send(api_app, key).get_json()["verification_id"] for _ in range(5)}
    assert len(ids) == 5 and count(api_app) == 5
    assert len({r.code_hash for r in rows(api_app)}) == 5


def test_the_code_is_nowhere_but_in_memory(api_app, known_code, caplog, capsys):
    _, key = setup_project(api_app)
    with caplog.at_level(logging.DEBUG):
        resp = send(api_app, key)
    assert KNOWN_CODE not in resp.get_data(as_text=True)
    assert KNOWN_CODE not in str(dict(resp.headers))
    (row,) = rows(api_app)
    for column in Verification.__table__.columns:
        if column.name != "code_hash":  # a hash is hex and may by chance contain six digits
            assert KNOWN_CODE not in str(getattr(row, column.name))
    assert KNOWN_CODE not in caplog.text and KNOWN_CODE not in repr(row)
    out = capsys.readouterr()
    assert KNOWN_CODE not in out.out + out.err
    with api_app.app_context():
        raw = db.session.execute(sa.text("select * from verifications")).all()
    for record in raw:
        for value in record:
            if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value):
                continue  # the code hash: hex that may by chance contain six digits
            assert KNOWN_CODE not in str(value)


def test_response_headers(api_app):
    _, key = setup_project(api_app)
    assert send(api_app, key).headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("body", [
    {}, {"email": ""}, {"email": "nope"}, {"email": None}, {"email": 5}, {"email": ["a@b.co"]},
    {"email": "a@b.co", "purpose": "Bad Purpose"}, {"email": "a@b.co", "purpose": ""},
    {"email": "a@b.co", "purpose": 7}, {"email": "a@b.co", "code": "123456"},
    {"email": "a@b.co", "project_id": 1}, {"email": "a@b.co", "status": "sent"},
    {"email": "a@b.co\r\nBcc: x@y.co"}, [], "text", 12, None,
])
def test_invalid_bodies_create_nothing(api_app, body):
    _, key = setup_project(api_app)
    resp = api_app.test_client().post(URL, data=json.dumps(body), content_type="application/json",
                                      headers=bearer(key))  # literal JSON text, so `null` is really sent
    assert resp.status_code == 400 and code_of(resp) == "validation_error"
    assert count(api_app) == 0


def test_wrong_content_type_and_oversize_create_nothing(api_app):
    _, key = setup_project(api_app)
    client = api_app.test_client()
    form = client.post(URL, data={"email": "a@b.co"}, headers=bearer(key))
    assert form.status_code == 415 and code_of(form) == "unsupported_media_type"
    text = client.post(URL, data='{"email": "a@b.co"}', content_type="text/plain", headers=bearer(key))
    assert text.status_code == 415
    big = client.post(URL, json={"email": "a@b.co", "purpose": "x" * 10000}, headers=bearer(key))
    assert big.status_code == 413 and code_of(big) == "payload_too_large"
    broken = client.post(URL, data="{not json", content_type="application/json", headers=bearer(key))
    assert broken.status_code == 400
    assert count(api_app) == 0


def test_bad_keys_and_disabled_projects_create_nothing(api_app):
    pid, key = setup_project(api_app)
    client = api_app.test_client()
    assert client.post(URL, json={"email": "a@b.co"}).status_code == 401
    assert client.post(URL, json={"email": "a@b.co"}, headers=bearer("evaas_live_" + "a" * 8 + "_" + "b" * 40)).status_code == 401
    with api_app.app_context():
        db.session.get(Project, pid).status = "disabled"
        db.session.commit()
    resp = client.post(URL, json={"email": "a@b.co"}, headers=bearer(key))
    assert resp.status_code == 403 and code_of(resp) == "project_disabled"
    with api_app.app_context():
        from app.models import ApiKey
        db.session.query(ApiKey).update({"status": "revoked", "revoked_at": datetime.now(timezone.utc)})
        db.session.commit()
    assert code_of(client.post(URL, json={"email": "a@b.co"}, headers=bearer(key))) in ("key_revoked", "project_disabled")
    assert count(api_app) == 0


def test_a_row_belongs_to_the_project_of_the_key_only(api_app):
    a_id, a_key = setup_project(api_app, email="a@example.com")
    b_id, b_key = setup_project(api_app, email="b@example.com")
    send(api_app, a_key)
    send(api_app, b_key)
    send(api_app, b_key)
    by_project = {}
    for row in rows(api_app):
        by_project[row.project_id] = by_project.get(row.project_id, 0) + 1
    assert by_project == {a_id: 1, b_id: 2}


def test_a_failing_commit_is_a_clean_500_and_nothing_is_saved(api_app, known_code, monkeypatch, caplog):
    _, key = setup_project(api_app)

    def boom():
        raise OperationalError("INSERT secret-sql-text", {"p": KNOWN_CODE}, Exception("db password=hunter2"))

    real_commit = db.session.commit
    monkeypatch.setattr(db.session, "commit", boom)
    with caplog.at_level(logging.DEBUG):
        resp = send(api_app, key)
    monkeypatch.setattr(db.session, "commit", real_commit)
    assert resp.status_code == 500 and code_of(resp) == "internal_error"
    text = resp.get_data(as_text=True) + caplog.text
    for leak in ("secret-sql-text", "hunter2", KNOWN_CODE, "INSERT"):
        assert leak not in text
    assert "OperationalError" in caplog.text  # the class name is logged, nothing else
    assert count(api_app) == 0
    assert send(api_app, key).status_code == 201  # the session recovered
    assert count(api_app) == 1


def test_deleting_the_project_deletes_its_verifications(api_app):
    pid, key = setup_project(api_app)
    send(api_app, key)
    send(api_app, key)
    assert count(api_app) == 2
    with api_app.app_context():
        db.session.execute(sa.delete(Project).where(Project.id == pid))
        db.session.commit()
    assert count(api_app) == 0


def test_csrf_does_not_block_the_api_post(api_app):
    app = api_app
    app.config["WTF_CSRF_ENABLED"] = True
    _, key = setup_project(app)
    assert send(app, key).status_code == 201


def test_the_service_cleans_up_its_own_failed_insert(api_app, monkeypatch):
    """Not left to the end-of-request teardown: the session is usable straight after a failure."""
    pid, _ = setup_project(api_app)
    with api_app.app_context():
        project = db.session.get(Project, pid)
        real_commit = db.session.commit

        def boom():
            raise OperationalError("INSERT", {}, Exception("down"))

        monkeypatch.setattr(db.session, "commit", boom)
        with pytest.raises(verifications.VerificationStoreError) as info:
            verifications.create_otp_verification(project, "user@example.com", "signup")
        monkeypatch.setattr(db.session, "commit", real_commit)
        assert str(info.value) == "The verification could not be saved."
        assert not db.session.new and not db.session.dirty  # the failed row was rolled back
        created = verifications.create_otp_verification(project, "user@example.com", "signup")
        assert created.status == "pending"
    assert count(api_app) == 1
