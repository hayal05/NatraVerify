"""Task 4.2.8: the documented answers of ``/otp/verify`` are one table, and it is true.

The table lives in ``app.api.OTP_VERIFY_RESPONSES``, in ``docs/otp-verify.md`` and in
``ERROR_CODES``. These tests fail if any of the three, or the real behaviour, drifts.
"""
import pathlib
import re
from datetime import datetime, timedelta, timezone

import pytest

from api_helpers import code_of
from otp_helpers import make_otp_app, setup_project
from app.api import OTP_VERIFY_RESPONSES
from app.api_errors import ERROR_CODES
from app.extensions import db
from test_otp_verify_lookup import add_verification, verify

DOC = pathlib.Path(__file__).resolve().parents[1] / "docs" / "otp-verify.md"
FIXED = {(409, "already_verified"), (400, "invalid_code"), (410, "expired"), (429, "too_many_attempts"),
         (404, "not_found"), (409, "not_sent"), (400, "validation_error"), (200, "verified")}


def test_the_task_list_is_exactly_what_is_documented():
    assert {(s, c) for s, c, _ in OTP_VERIFY_RESPONSES} == FIXED


def test_every_error_row_matches_error_codes():
    for status, code, _ in OTP_VERIFY_RESPONSES:
        if code != "verified":
            assert ERROR_CODES[code][0] == status, code


def test_the_doc_table_has_the_same_rows():
    text = DOC.read_text()
    rows = set(re.findall(r"^\| (\d{3}) \| `?([a-z_()\w ]+?)`? \|", text, re.M))
    documented = {(int(s), "verified" if c.startswith("(") else c) for s, c in rows}
    assert documented == {(s, c) for s, c, _ in OTP_VERIFY_RESPONSES}
    for _, code, meaning in OTP_VERIFY_RESPONSES:
        assert meaning.replace("``", "`") in text, code


def test_no_other_verify_codes_are_invented():
    verify_codes = {"already_verified", "too_many_attempts", "expired", "not_sent", "invalid_code"}
    assert verify_codes <= set(ERROR_CODES)
    assert "not_implemented" not in ERROR_CODES


@pytest.fixture
def api_app(make_app, clean_db_url):
    app = make_otp_app(make_app, clean_db_url, SECRET_KEY="test-only")
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


def test_each_documented_answer_is_what_the_endpoint_gives(api_app):
    pid, key = setup_project(api_app, sender=False)
    other_pid, other_key = setup_project(api_app, email="b@example.com", sender=False)
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    ids = {
        "verified": add_verification(api_app, pid, status="sent"),
        "wrong": add_verification(api_app, pid, status="sent"),
        "done": add_verification(api_app, pid, status="verified", verified_at=datetime.now(timezone.utc)),
        "unsent": add_verification(api_app, pid, status="pending"),
        "late": add_verification(api_app, pid, status="sent", expires_at=past),
        "locked": add_verification(api_app, pid, status="locked"),
        "foreign": add_verification(api_app, other_pid, status="sent"),
    }

    def go(name, code="123456"):
        resp = verify(api_app, key, {"verification_id": ids[name], "code": code})
        return resp.status_code, ("verified" if resp.status_code == 200 else code_of(resp))

    seen = {
        go("verified"), go("wrong", "000000"), go("done"), go("unsent"), go("late"),
        go("locked"), go("foreign"),
        (lambda r: (r.status_code, code_of(r)))(verify(api_app, key, {"verification_id": "x", "code": "1"})),
    }
    assert seen == FIXED
