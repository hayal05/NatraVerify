import pytest

from app.validation import (
    PASSWORD_MAX_LENGTH,
    PASSWORD_MIN_LENGTH,
    normalize_email,
    validate_email,
    validate_int_setting,
    validate_password,
)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("alice@example.com", "alice@example.com"),
        ("  Alice@Example.COM ", "alice@example.com"),
        ("first.last+tag@sub.example.co.uk", "first.last+tag@sub.example.co.uk"),
    ],
)
def test_valid_emails(raw, expected):
    assert validate_email(raw) == (expected, None)


@pytest.mark.parametrize(
    "raw",
    [None, "", "   ", "plain", "a@b", "@example.com", "a@", "a b@example.com",
     "a@@example.com", ".a@example.com", "a..b@example.com", "a@-example.com",
     "a@example..com", "a" * 250 + "@example.com"],
)
def test_invalid_emails(raw):
    _, error = validate_email(raw)
    assert error


def test_normalize_email_handles_none():
    assert normalize_email(None) == ""


def test_password_length_bounds():
    assert validate_password("x" * (PASSWORD_MIN_LENGTH - 1))
    assert validate_password("x" * PASSWORD_MIN_LENGTH) is None
    assert validate_password("x" * PASSWORD_MAX_LENGTH) is None
    assert validate_password("x" * (PASSWORD_MAX_LENGTH + 1))
    assert validate_password(None)


# ---- Project fields (Task 2.1.5) ----------------------------------------------

from app.validation import (  # noqa: E402
    PROJECT_DESCRIPTION_MAX_LENGTH,
    PROJECT_NAME_MAX_LENGTH,
    validate_project_description,
    validate_project_name,
)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("My app", "My app"),
        ("  padded  ", "padded"),
        ("x", "x"),
        ("a" * PROJECT_NAME_MAX_LENGTH, "a" * PROJECT_NAME_MAX_LENGTH),
        ("Приложение 🚀", "Приложение 🚀"),
    ],
)
def test_valid_project_names(raw, expected):
    assert validate_project_name(raw) == (expected, None)


@pytest.mark.parametrize(
    "raw",
    [None, "", "   ", "\t\n", "a" * (PROJECT_NAME_MAX_LENGTH + 1), "two\nlines", "tab\there", "nul\x00byte", "bell\x07"],
)
def test_invalid_project_names(raw):
    _, error = validate_project_name(raw)
    assert error


def test_project_name_length_counts_characters_not_bytes():
    assert validate_project_name("é" * PROJECT_NAME_MAX_LENGTH)[1] is None


@pytest.mark.parametrize("raw", [None, "", "   ", "\n\n"])
def test_blank_description_is_none(raw):
    assert validate_project_description(raw) == (None, None)


def test_description_keeps_line_breaks_and_normalises_crlf():
    assert validate_project_description("  one\r\ntwo\rthree  ") == ("one\ntwo\nthree", None)


def test_description_length_limit():
    assert validate_project_description("a" * PROJECT_DESCRIPTION_MAX_LENGTH)[1] is None
    assert validate_project_description("a" * (PROJECT_DESCRIPTION_MAX_LENGTH + 1))[1]


@pytest.mark.parametrize("raw", ["nul\x00byte", "bell\x07", "esc\x1b[0m"])
def test_description_rejects_control_characters(raw):
    assert validate_project_description(raw)[1]


@pytest.mark.parametrize(
    "raw,expected",
    [("10", 10), (" 7 ", 7), ("1", 1), ("60", 60), ("007", 7), ("0000000000000010", 10)],
)
def test_int_setting_accepts_plain_digits_in_range(raw, expected):
    assert validate_int_setting(raw, "X", 1, 60) == (expected, None)


@pytest.mark.parametrize(
    "raw", [None, "", "   ", "abc", "5.0", "+5", "-5", "1e1", "1 0", "\u0665", "\uff15", "5\x00"]
)
def test_int_setting_rejects_non_integers(raw):
    value, error = validate_int_setting(raw, "X", 1, 60)
    assert value is None and error


@pytest.mark.parametrize("raw", ["0", "61", "999999999", "1" * 5000, "9" * 40])
def test_int_setting_rejects_out_of_range_without_crashing(raw):
    value, error = validate_int_setting(raw, "X", 1, 60)
    assert value is None and "between 1 and 60" in error


def test_project_settings_bounds_are_sane():
    from app.validation import PROJECT_SETTINGS

    assert set(PROJECT_SETTINGS) == {
        "otp_expiry_minutes", "otp_max_attempts", "link_expiry_minutes",
        "otp_resend_cooldown_seconds", "otp_max_resends",
    }
    for label, lo, hi in PROJECT_SETTINGS.values():
        assert label and 0 <= lo <= hi


def test_resend_setting_bounds_and_defaults_agree():
    """Task 4.3.1: the defaults sit inside the editable bounds, and only the resend
    count may be zero (that is how a project turns resend off)."""
    from app.models import DEFAULT_OTP_MAX_RESENDS, DEFAULT_OTP_RESEND_COOLDOWN_SECONDS
    from app.validation import PROJECT_SETTINGS

    _, lo, hi = PROJECT_SETTINGS["otp_resend_cooldown_seconds"]
    assert (lo, hi) == (10, 600) and lo <= DEFAULT_OTP_RESEND_COOLDOWN_SECONDS <= hi
    _, lo, hi = PROJECT_SETTINGS["otp_max_resends"]
    assert (lo, hi) == (0, 10) and lo <= DEFAULT_OTP_MAX_RESENDS <= hi
    assert [f for f, (_, low, _) in PROJECT_SETTINGS.items() if low == 0] == ["otp_max_resends"]


def test_zero_is_accepted_only_where_the_minimum_is_zero():
    assert validate_int_setting("0", "Maximum resends per code", 0, 10) == (0, None)
    assert validate_int_setting("000", "Maximum resends per code", 0, 10) == (0, None)
    value, error = validate_int_setting("0", "Resend cooldown (seconds)", 10, 600)
    assert value is None and "between 10 and 600" in error
