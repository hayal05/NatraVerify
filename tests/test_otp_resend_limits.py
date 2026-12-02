"""Task 4.3.3: the resend limit and the cooldown, as a pure decision table. No database."""
import inspect
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app import api, verifications
from app.api_errors import ERROR_CODES, ApiError
from app.verifications import BLOCK_COOLDOWN, BLOCK_LIMIT_REACHED, ResendBlock, resend_block

NOW = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)


def row(*, resend_count=0, sent_ago=timedelta(hours=1), created_ago=timedelta(hours=2)):
    return SimpleNamespace(
        resend_count=resend_count,
        last_sent_at=None if sent_ago is None else NOW - sent_ago,
        created_at=NOW - created_ago,
    )


def block(r, cooldown=60, limit=3, now=NOW):
    return resend_block(r, cooldown_seconds=cooldown, max_resends=limit, now=now)


# ---- error codes -----------------------------------------------------------------------------


def test_the_two_codes_are_registered_with_their_statuses():
    assert ERROR_CODES["cooldown_active"][0] == 429
    assert ERROR_CODES["resend_limit_reached"][0] == 409
    assert BLOCK_COOLDOWN in ERROR_CODES and BLOCK_LIMIT_REACHED in ERROR_CODES
    assert ERROR_CODES["cooldown_active"][1] != ERROR_CODES["resend_limit_reached"][1]


def test_the_cooldown_error_carries_retry_after_in_header_and_body(make_app):
    app = make_app()
    with app.app_context():
        exc = ApiError("cooldown_active", headers={"Retry-After": "7"}, details={"retry_after_seconds": 7})
    assert exc.status == 429 and exc.headers["Retry-After"] == "7" and exc.details == {"retry_after_seconds": 7}


def test_the_messages_name_no_setting_value_and_no_code():
    for name in ("cooldown_active", "resend_limit_reached"):
        message = ERROR_CODES[name][1]
        assert not any(ch.isdigit() for ch in message)


# ---- the decision table ----------------------------------------------------------------------


def test_nothing_blocks_a_fresh_enough_row():
    assert block(row()) is None


@pytest.mark.parametrize("count, limit, blocked", [
    (0, 3, False), (2, 3, False), (3, 3, True), (4, 3, True), (99, 3, True),
    (0, 0, True),                       # 0 switches resend off
    (0, 1, False), (1, 1, True), (9, 10, False), (10, 10, True),
])
def test_the_limit(count, limit, blocked):
    result = block(row(resend_count=count), limit=limit)
    assert (result == ResendBlock(BLOCK_LIMIT_REACHED)) is blocked
    assert result is None or result.retry_after is None or result.code == BLOCK_COOLDOWN


def test_resend_off_blocks_even_a_row_with_no_cooldown_left():
    assert block(row(resend_count=0), limit=0) == ResendBlock(BLOCK_LIMIT_REACHED)


@pytest.mark.parametrize("ago, expected", [
    (timedelta(seconds=0), 60),
    (timedelta(seconds=1), 59),
    (timedelta(seconds=30), 30),
    (timedelta(seconds=59), 1),
    (timedelta(seconds=59, milliseconds=1), 1),      # rounded UP, never 0
    (timedelta(seconds=59, milliseconds=999), 1),
    (timedelta(seconds=0, milliseconds=500), 60),    # 59.5 s left -> 60
    (timedelta(seconds=-5), 65),                     # a last-mail time slightly in the future (clock skew)
])
def test_the_cooldown_and_the_retry_after(ago, expected):
    assert block(row(sent_ago=ago)) == ResendBlock(BLOCK_COOLDOWN, expected)


def test_the_instant_the_cooldown_ends_is_allowed():
    assert block(row(sent_ago=timedelta(seconds=60))) is None
    assert block(row(sent_ago=timedelta(seconds=61))) is None


def test_waiting_exactly_the_retry_after_is_never_refused_again():
    for ms in (1, 250, 500, 999):
        r = row(sent_ago=timedelta(milliseconds=ms))
        first = block(r)
        later = NOW + timedelta(seconds=first.retry_after)
        assert block(r, now=later) is None, ms


def test_the_cooldown_follows_the_setting_not_a_constant():
    r = row(sent_ago=timedelta(seconds=30))
    assert block(r, cooldown=10) is None
    assert block(r, cooldown=600) == ResendBlock(BLOCK_COOLDOWN, 570)
    assert block(r, cooldown=31) == ResendBlock(BLOCK_COOLDOWN, 1)


def test_the_clock_starts_at_the_last_mail_not_at_creation():
    old_row_fresh_mail = row(sent_ago=timedelta(seconds=10), created_ago=timedelta(days=1))
    assert block(old_row_fresh_mail) == ResendBlock(BLOCK_COOLDOWN, 50)
    fresh_row_old_mail = row(sent_ago=timedelta(minutes=5), created_ago=timedelta(minutes=6))
    assert block(fresh_row_old_mail) is None


def test_a_row_that_was_never_mailed_counts_from_creation():
    pending = row(sent_ago=None, created_ago=timedelta(seconds=5))
    assert block(pending) == ResendBlock(BLOCK_COOLDOWN, 55)
    assert block(row(sent_ago=None, created_ago=timedelta(minutes=2))) is None


def test_the_limit_wins_over_the_cooldown():
    r = row(resend_count=3, sent_ago=timedelta(seconds=1))
    assert block(r) == ResendBlock(BLOCK_LIMIT_REACHED)       # no "wait" for something that never ends


def test_retry_after_is_a_whole_positive_int():
    for ms in range(0, 60000, 1337):
        result = block(row(sent_ago=timedelta(milliseconds=ms)))
        assert isinstance(result.retry_after, int) and 1 <= result.retry_after <= 60


def test_the_decision_changes_nothing():
    r = row(resend_count=1, sent_ago=timedelta(seconds=5))
    snapshot = dict(vars(r))
    block(r)
    assert vars(r) == snapshot


def test_the_rule_makes_no_query():
    src = inspect.getsource(verifications.resend_block)
    assert "db." not in src and "select(" not in src and "commit" not in src


# ---- the route uses it, in the right place ---------------------------------------------------


def test_the_route_checks_the_state_then_the_limits_then_starts_the_resend():
    src = inspect.getsource(api.otp_resend)
    assert (src.index("resend_problem(") < src.index("resend_block(") < src.index("begin_resend("))
    assert "g.project.otp_resend_cooldown_seconds" in src and "g.project.otp_max_resends" in src  # read once, first
    assert "Retry-After" in src and "retry_after_seconds" in src


def test_the_route_does_not_write_while_checking_the_limits():
    src = inspect.getsource(api.otp_resend)
    after = src[src.index("resend_block("):src.index("primary_sender_problem(")]
    assert "commit" not in after and "resend_count" not in after and "last_sent_at" not in after
