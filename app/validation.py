"""Input validation for account and project forms. Pure functions, no Flask or database."""
import re
import unicodedata

PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128  # bounds hashing cost for oversized input
EMAIL_MAX_LENGTH = 254
PROJECT_NAME_MAX_LENGTH = 100  # matches the projects.name column
PROJECT_DESCRIPTION_MAX_LENGTH = 500  # the column is unbounded text; this is the app limit

# Editable per-project settings: field -> (label, minimum, maximum). The database
# only requires > 0; these are the app bounds enforced on the Settings tab.
PROJECT_SETTINGS = {
    "otp_expiry_minutes": ("OTP expiry (minutes)", 1, 60),
    "otp_max_attempts": ("Maximum OTP attempts", 1, 10),
    "link_expiry_minutes": ("Link expiry (minutes)", 5, 1440),
    # Task 4.3.1: OTP resend. A maximum of 0 switches resend off for the project.
    "otp_resend_cooldown_seconds": ("Resend cooldown (seconds)", 10, 600),
    "otp_max_resends": ("Maximum resends per code", 0, 10),
}

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    rf"@{_LABEL}(?:\.{_LABEL})+$"
)


def normalize_email(raw):
    return (raw or "").strip().lower()


def validate_email(raw):
    """Return (normalized_email, error). error is None when valid."""
    email = normalize_email(raw)
    if not email:
        return email, "Enter your email address."
    if len(email) > EMAIL_MAX_LENGTH or not _EMAIL_RE.match(email):
        return email, "Enter a valid email address."
    return email, None


def validate_password(password):
    """Return an error message, or None when the password is acceptable."""
    password = password or ""
    if len(password) < PASSWORD_MIN_LENGTH:
        return f"Password must be at least {PASSWORD_MIN_LENGTH} characters."
    if len(password) > PASSWORD_MAX_LENGTH:
        return f"Password must be at most {PASSWORD_MAX_LENGTH} characters."
    return None


def _has_control_chars(text, allowed=""):
    """True if text holds control characters (this includes NUL, which PostgreSQL rejects)."""
    return any(unicodedata.category(ch) == "Cc" and ch not in allowed for ch in text)


def validate_project_name(raw):
    """Return (name, error). The name is stripped; error is None when valid."""
    name = (raw or "").strip()
    if not name:
        return name, "Enter a project name."
    if len(name) > PROJECT_NAME_MAX_LENGTH:
        return name, f"Project name must be at most {PROJECT_NAME_MAX_LENGTH} characters."
    if _has_control_chars(name):
        return name, "Project name cannot contain line breaks or control characters."
    return name, None


def validate_project_description(raw):
    """Return (description, error). Optional: blank input gives (None, None).

    Line breaks are kept (CRLF is normalised to LF); other control characters are rejected.
    """
    text = (raw or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return None, None
    if len(text) > PROJECT_DESCRIPTION_MAX_LENGTH:
        return text, f"Description must be at most {PROJECT_DESCRIPTION_MAX_LENGTH} characters."
    if _has_control_chars(text, allowed="\n"):
        return text, "Description cannot contain control characters."
    return text, None


def validate_int_setting(raw, label, minimum, maximum):
    """Return (value, error) for a whole-number setting within [minimum, maximum].

    Only plain ASCII digits are accepted: no sign, decimal point, spaces inside,
    or non-ASCII digits. Surrounding whitespace is ignored. value is None on error.
    """
    text = (raw or "").strip()
    if not text:
        return None, f"Enter a value for {label}."
    if not re.fullmatch(r"[0-9]+", text):
        return None, f"{label} must be a whole number."
    digits = text.lstrip("0") or "0"
    # Length check first so a huge number never reaches int() (which has a digit limit).
    if len(digits) > 9 or not minimum <= int(digits) <= maximum:
        return None, f"{label} must be between {minimum} and {maximum}."
    return int(digits), None
