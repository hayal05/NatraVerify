"""Database models."""
import secrets
from sqlalchemy import (
    CheckConstraint, DateTime, ForeignKey, Index, String, Text, UniqueConstraint, false, func, text, true,
)
from sqlalchemy.orm import Mapped, mapped_column, validates

from .crypto import decrypt_token, encrypt_token
from .extensions import db


class User(db.Model):
    __tablename__ = "users"
    __table_args__ = (
        # Defence in depth: the model lowercases emails, the database enforces it.
        CheckConstraint("email = lower(email)", name="email_lowercase"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    is_active: Mapped[bool] = mapped_column(
        server_default=true(), default=True, nullable=False
    )

    @validates("email")
    def _normalize_email(self, _key, value):
        return value.strip().lower()

    def __repr__(self):  # never include password_hash
        return f"<User {self.id} {self.email}>"


class PasswordReset(db.Model):
    """One password-reset request. Only the SHA-256 of the token is stored."""

    __tablename__ = "password_resets"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=False)
    # Set when the token is spent or superseded; NULL means still usable (until expiry).
    used_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=True)

    def __repr__(self):  # never include token_hash
        return f"<PasswordReset {self.id} user={self.user_id}>"


# ---- Projects ---------------------------------------------------------------

PROJECT_STATUS_ACTIVE = "active"
PROJECT_STATUS_DISABLED = "disabled"
PROJECT_STATUSES = (PROJECT_STATUS_ACTIVE, PROJECT_STATUS_DISABLED)

# Defaults for the per-project settings columns. Bounds for editing these live in
# app.validation.PROJECT_SETTINGS (Settings tab); the database only requires > 0
# (the resend cooldown) or >= 0 (the resend count, where 0 turns resend off).
DEFAULT_OTP_EXPIRY_MINUTES = 10
DEFAULT_OTP_MAX_ATTEMPTS = 5
DEFAULT_LINK_EXPIRY_MINUTES = 60
DEFAULT_OTP_RESEND_COOLDOWN_SECONDS = 60
DEFAULT_OTP_MAX_RESENDS = 3


class Project(db.Model):
    """A customer's project: the unit that owns an API key, senders and usage."""

    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint("status in ('active', 'disabled')", name="status_valid"),
        CheckConstraint("otp_expiry_minutes > 0", name="otp_expiry_positive"),
        CheckConstraint("otp_max_attempts > 0", name="otp_attempts_positive"),
        CheckConstraint("link_expiry_minutes > 0", name="link_expiry_positive"),
        CheckConstraint("otp_resend_cooldown_seconds > 0", name="otp_resend_cooldown_positive"),
        CheckConstraint("otp_max_resends >= 0", name="otp_max_resends_not_negative"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=PROJECT_STATUS_ACTIVE,
        server_default=PROJECT_STATUS_ACTIVE,
    )
    created_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # Settings (used by the verification engine in Phase 4).
    otp_expiry_minutes: Mapped[int] = mapped_column(
        nullable=False, default=DEFAULT_OTP_EXPIRY_MINUTES,
        server_default=text(str(DEFAULT_OTP_EXPIRY_MINUTES)),
    )
    otp_max_attempts: Mapped[int] = mapped_column(
        nullable=False, default=DEFAULT_OTP_MAX_ATTEMPTS,
        server_default=text(str(DEFAULT_OTP_MAX_ATTEMPTS)),
    )
    link_expiry_minutes: Mapped[int] = mapped_column(
        nullable=False, default=DEFAULT_LINK_EXPIRY_MINUTES,
        server_default=text(str(DEFAULT_LINK_EXPIRY_MINUTES)),
    )
    # OTP resend (Task 4.3): minimum wait between two sends of the same verification,
    # and how many resends one verification may have (0 = resend not allowed).
    otp_resend_cooldown_seconds: Mapped[int] = mapped_column(
        nullable=False, default=DEFAULT_OTP_RESEND_COOLDOWN_SECONDS,
        server_default=text(str(DEFAULT_OTP_RESEND_COOLDOWN_SECONDS)),
    )
    otp_max_resends: Mapped[int] = mapped_column(
        nullable=False, default=DEFAULT_OTP_MAX_RESENDS,
        server_default=text(str(DEFAULT_OTP_MAX_RESENDS)),
    )
    # Verification-link redirects (Task 4.4.6): the full https URLs a link send may
    # ask to redirect to after a click, one per line (at most 10; the rules are
    # enforced by the validators of 4.4.6.5 to 4.4.6.7, not by the database).
    # Empty means no redirect is allowed.
    redirect_allowlist: Mapped[str] = mapped_column(
        Text, nullable=False, default="", server_default=text("''"),
    )

    @validates("name")
    def _strip_name(self, _key, value):
        return value.strip() if isinstance(value, str) else value

    @property
    def is_active(self):
        return self.status == PROJECT_STATUS_ACTIVE

    def __repr__(self):
        return f"<Project {self.id} user={self.user_id} {self.status}>"


# ---- API keys ---------------------------------------------------------------

API_KEY_STATUS_ACTIVE = "active"
API_KEY_STATUS_REVOKED = "revoked"
API_KEY_STATUSES = (API_KEY_STATUS_ACTIVE, API_KEY_STATUS_REVOKED)


class ApiKey(db.Model):
    """A project's API key. The full key is never stored: only a short public
    prefix (used to find the row) and the SHA-256 hex digest of the whole key.
    """

    __tablename__ = "api_keys"
    __table_args__ = (
        CheckConstraint("status in ('active', 'revoked')", name="status_valid"),
        # A SHA-256 hex digest is exactly 64 lowercase hex characters. A plaintext
        # key (mixed case, underscores) can never satisfy this, so storing one by
        # mistake fails loudly.
        CheckConstraint("key_hash ~ '^[0-9a-f]{64}$'", name="key_hash_format"),
        CheckConstraint("length(key_prefix) > 0", name="key_prefix_not_empty"),
        # Revoked keys carry a revocation time; active keys never do.
        CheckConstraint(
            "(status = 'revoked') = (revoked_at is not null)", name="revoked_at_matches_status"
        ),
        # One active key per project (Task 2.2.8). A partial unique index: revoked
        # keys are not counted, so any number of them can pile up.
        Index(
            "uq_api_keys_one_active_per_project",
            "project_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Public part of the key, shown in the dashboard and used to look the key up.
    key_prefix: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    # SHA-256 hex digest of the full key. Unique, so one key can never be two rows.
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=API_KEY_STATUS_ACTIVE,
        server_default=API_KEY_STATUS_ACTIVE,
    )
    created_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    revoked_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def is_active(self):
        return self.status == API_KEY_STATUS_ACTIVE

    def __repr__(self):  # never include key_hash
        return f"<ApiKey {self.id} project={self.project_id} {self.status}>"


# ---- OAuth states -----------------------------------------------------------

# Sender slots a project can connect (Phase 3). The platform's own system sender
# (Task 3.3.8) has no slot and no project: it is flagged with ``is_system``.
SENDER_SLOT_NAMES = ("primary", "backup")


class OAuthState(db.Model):
    """One pending Google OAuth authorization (Task 3.1.2).

    The ``state`` value sent to Google is random and secret-ish; only its SHA-256 is
    stored. A row ties that value to the user who started the flow and to what they
    are connecting (a project's slot, or the platform system sender), so the callback
    can check all three. Expiry (10 minutes) and single use (``used_at``) are
    enforced by the helpers in Task 3.1.3; this table only stores and constrains.
    """

    __tablename__ = "oauth_states"
    __table_args__ = (
        # A SHA-256 hex digest: a raw state value (urlsafe base64) can never fit.
        CheckConstraint("state_hash ~ '^[0-9a-f]{64}$'", name="state_hash_format"),
        CheckConstraint("slot is null or slot in ('primary', 'backup')", name="slot_valid"),
        # Either a project slot (project and slot set, not system) or the system
        # sender (system, neither project nor slot): never a mixture.
        CheckConstraint(
            "(is_system and project_id is null and slot is null)"
            " or (not is_system and project_id is not null and slot is not null)",
            name="target_valid",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    # SHA-256 hex digest of the state value. Unique: one state, one row.
    state_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    slot: Mapped[str] = mapped_column(String(16), nullable=True)
    is_system: Mapped[bool] = mapped_column(
        server_default=false(), default=False, nullable=False
    )
    created_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    # Set when the state is consumed; NULL means unused (until expiry).
    used_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=True)

    def __repr__(self):  # never include state_hash
        target = "system" if self.is_system else f"project={self.project_id} slot={self.slot}"
        return f"<OAuthState {self.id} user={self.user_id} {target}>"


# ---- Email senders ----------------------------------------------------------

SENDER_STATUS_CONNECTED = "connected"
SENDER_STATUS_NEEDS_RECONNECT = "needs_reconnect"
SENDER_STATUS_ERROR = "error"
SENDER_STATUSES = (SENDER_STATUS_CONNECTED, SENDER_STATUS_NEEDS_RECONNECT, SENDER_STATUS_ERROR)


class EmailSender(db.Model):
    """A Gmail account a project sends from (Task 3.2.2): one row per slot.

    The refresh token is stored only as Fernet ciphertext (``app/crypto.py``); the
    accessor methods come in 3.2.4. ``last_error`` holds a short safe code or message,
    never a token or a raw Google response. The platform system sender (Task 3.3.8)
    is not stored here yet; that task decides between a NULL ``project_id`` and its own
    table.
    """

    __tablename__ = "email_senders"
    __table_args__ = (
        # A project has at most one sender per slot; reconnecting updates the row.
        UniqueConstraint("project_id", "slot", name="uq_email_senders_project_slot"),
        CheckConstraint("slot in ('primary', 'backup')", name="slot_valid"),
        CheckConstraint(
            "status in ('connected', 'needs_reconnect', 'error')", name="status_valid"
        ),
        CheckConstraint("gmail_address = lower(gmail_address)", name="gmail_address_lowercase"),
        CheckConstraint("length(gmail_address) > 0", name="gmail_address_not_empty"),
        CheckConstraint(
            "length(encrypted_refresh_token) > 0", name="encrypted_token_not_empty"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    slot: Mapped[str] = mapped_column(String(16), nullable=False)
    gmail_address: Mapped[str] = mapped_column(String(320), nullable=False)
    # Fernet ciphertext of the refresh token; never the token itself.
    encrypted_refresh_token: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=SENDER_STATUS_CONNECTED,
        server_default=SENDER_STATUS_CONNECTED,
    )
    last_tested_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    @validates("gmail_address")
    def _normalize_address(self, _key, value):
        return value.strip().lower() if isinstance(value, str) else value

    def set_refresh_token(self, token):
        """Encrypt ``token`` and store the ciphertext, replacing any earlier one (Task 3.2.4).

        Needs an app context with ``TOKEN_ENCRYPTION_KEY`` configured. The plaintext is
        not kept on the object.
        """
        self.encrypted_refresh_token = encrypt_token(token)

    def get_refresh_token(self):
        """Return the decrypted refresh token.

        Raises ``TokenDecryptionError`` if the stored value cannot be decrypted with
        the configured key(s), and ``TokenCryptoNotConfigured`` if there is no key.
        Callers must never log or display the result.
        """
        return decrypt_token(self.encrypted_refresh_token)

    def __repr__(self):  # never include the token
        return f"<EmailSender {self.id} project={self.project_id} {self.slot} {self.status}>"


class SystemSender(db.Model):
    """The platform's own Gmail sender (Task 3.3.8), used for emails EVaaS itself sends.

    A table of its own, not a project-less row of ``email_senders``: nothing that loops
    over project senders (cards, sweeps, cascades) can reach it by accident, and a
    unique constraint cannot enforce "one row" over a NULL ``project_id``. The row has
    a fixed ``id`` of 1 (a check constraint), so there is at most one. The refresh
    token is Fernet ciphertext like ``EmailSender``'s and never appears in ``repr``;
    ``last_error`` holds a short safe text, never a raw Google response.
    ``connected_by`` records which admin last connected it (kept as NULL if that
    account is deleted).
    """

    __tablename__ = "system_senders"
    __table_args__ = (
        CheckConstraint("id = 1", name="single_row"),
        CheckConstraint(
            "status in ('connected', 'needs_reconnect', 'error')", name="status_valid"
        ),
        CheckConstraint("gmail_address = lower(gmail_address)", name="gmail_address_lowercase"),
        CheckConstraint("length(gmail_address) > 0", name="gmail_address_not_empty"),
        CheckConstraint(
            "length(encrypted_refresh_token) > 0", name="encrypted_token_not_empty"
        ),
    )

    SINGLETON_ID = 1

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False, default=SINGLETON_ID)
    gmail_address: Mapped[str] = mapped_column(String(320), nullable=False)
    encrypted_refresh_token: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=SENDER_STATUS_CONNECTED,
        server_default=SENDER_STATUS_CONNECTED,
    )
    last_tested_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, nullable=True)
    connected_by: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    @validates("gmail_address")
    def _normalize_address(self, _key, value):
        return value.strip().lower() if isinstance(value, str) else value

    def set_refresh_token(self, token):
        """Encrypt ``token`` and store the ciphertext, replacing any earlier one."""
        self.encrypted_refresh_token = encrypt_token(token)

    def get_refresh_token(self):
        """Return the decrypted refresh token. Callers must never log or display it."""
        return decrypt_token(self.encrypted_refresh_token)

    def __repr__(self):  # never include the token
        return f"<SystemSender {self.status}>"


# ---- Verifications (Phase 4) ------------------------------------------------

VERIFICATION_TYPE_OTP = "otp"
VERIFICATION_TYPE_LINK = "link"
VERIFICATION_TYPES = (VERIFICATION_TYPE_OTP, VERIFICATION_TYPE_LINK)

VERIFICATION_STATUS_PENDING = "pending"
VERIFICATION_STATUS_SENT = "sent"
VERIFICATION_STATUS_VERIFIED = "verified"
VERIFICATION_STATUS_FAILED = "failed"
VERIFICATION_STATUS_EXPIRED = "expired"
VERIFICATION_STATUS_LOCKED = "locked"
VERIFICATION_STATUSES = (
    VERIFICATION_STATUS_PENDING, VERIFICATION_STATUS_SENT, VERIFICATION_STATUS_VERIFIED,
    VERIFICATION_STATUS_FAILED, VERIFICATION_STATUS_EXPIRED, VERIFICATION_STATUS_LOCKED,
)

VERIFICATION_ID_PREFIX = "ver_"
VERIFICATION_ID_RANDOM_LENGTH = 24
_VERIFICATION_ID_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"


def new_verification_id():
    """``ver_`` plus 24 random characters from ``[a-z0-9]`` (about 124 bits), drawn with ``secrets``.

    The id is the public handle customers send back to verify or resend, so it must not be
    guessable. Requests are also scoped to the calling project, so a guessed id from another
    project still gives ``not_found``.
    """
    return VERIFICATION_ID_PREFIX + "".join(
        secrets.choice(_VERIFICATION_ID_ALPHABET) for _ in range(VERIFICATION_ID_RANDOM_LENGTH)
    )


class Verification(db.Model):
    """One OTP or verification-link request (Task 4.1.1).

    Only hashes of the secret are stored: ``code_hash`` for an OTP (a keyed HMAC, Task 4.1.4)
    or ``token_hash`` for a link (SHA-256, Task 4.4.2), both lowercase 64-character hex, so
    a plaintext code or token can never be stored by mistake. An OTP row never has a
    ``token_hash`` and a link row never has a ``code_hash``; the code hash may be cleared
    once the OTP is spent (Task 4.2.7). ``sender_slot_used`` records which sender handled the
    mail (Task 5.1.6). ``max_attempts`` is copied from the project's settings when the
    request is created, so later settings changes do not alter a request in flight.
    ``recipient`` is lower case (the model lowercases it and the database checks it).
    """

    __tablename__ = "verifications"
    __table_args__ = (
        CheckConstraint("id ~ '^ver_[a-z0-9]{24}$'", name="id_format"),
        CheckConstraint("type in ('otp', 'link')", name="type_valid"),
        CheckConstraint(
            "status in ('pending', 'sent', 'verified', 'failed', 'expired', 'locked')",
            name="status_valid",
        ),
        CheckConstraint("recipient = lower(recipient)", name="recipient_lowercase"),
        CheckConstraint("length(recipient) > 0", name="recipient_not_empty"),
        CheckConstraint("length(purpose) > 0", name="purpose_not_empty"),
        CheckConstraint("code_hash is null or code_hash ~ '^[0-9a-f]{64}$'", name="code_hash_format"),
        CheckConstraint("token_hash is null or token_hash ~ '^[0-9a-f]{64}$'", name="token_hash_format"),
        CheckConstraint(
            "(type = 'otp' and token_hash is null) or (type = 'link' and code_hash is null)",
            name="hash_matches_type",
        ),
        CheckConstraint("attempts >= 0", name="attempts_not_negative"),
        CheckConstraint("max_attempts >= 1", name="max_attempts_positive"),
        CheckConstraint("attempts <= max_attempts", name="attempts_within_max"),
        CheckConstraint("resend_count >= 0", name="resend_count_not_negative"),
        CheckConstraint(
            "sender_slot_used is null or sender_slot_used in ('primary', 'backup')",
            name="sender_slot_valid",
        ),
        CheckConstraint(
            "(status = 'verified') = (verified_at is not null)", name="verified_at_matches_status"
        ),
        Index("ix_verifications_project_id_created_at", "project_id", "created_at"),
        Index("ix_verifications_token_hash", "token_hash"),
    )

    id: Mapped[str] = mapped_column(String(28), primary_key=True, default=new_verification_id)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    type: Mapped[str] = mapped_column(String(8), nullable=False)
    recipient: Mapped[str] = mapped_column(String(320), nullable=False)
    purpose: Mapped[str] = mapped_column(String(64), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(64), nullable=True)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=True)
    expires_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=False)
    attempts: Mapped[int] = mapped_column(nullable=False, default=0, server_default=text("0"))
    max_attempts: Mapped[int] = mapped_column(
        nullable=False, default=DEFAULT_OTP_MAX_ATTEMPTS,
        server_default=text(str(DEFAULT_OTP_MAX_ATTEMPTS)),
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=VERIFICATION_STATUS_PENDING,
        server_default=VERIFICATION_STATUS_PENDING,
    )
    resend_count: Mapped[int] = mapped_column(nullable=False, default=0, server_default=text("0"))
    last_sent_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=True)
    sender_slot_used: Mapped[str] = mapped_column(String(16), nullable=True)
    created_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    verified_at: Mapped["DateTime"] = mapped_column(DateTime(timezone=True), nullable=True)

    @validates("recipient")
    def _normalize_recipient(self, _key, value):
        return value.strip().lower() if isinstance(value, str) else value

    def __repr__(self):  # never include the recipient or a hash
        return f"<Verification {self.id} project={self.project_id} {self.type} {self.status}>"


class IdempotencyKey(db.Model):
    """One ``Idempotency-Key`` a customer sent to a send endpoint (Task 4.1.8).

    ``(project_id, key)`` is unique, so a key belongs to one project and two projects can use
    the same string. ``request_hash`` is the SHA-256 (lowercase 64-hex) of the normalised
    request, so the same key with a different body can be told apart without storing the
    body. ``verification_id`` is NULL while the first request is still being handled (the key
    is "claimed") and is set once the mail was accepted; a claim whose send failed is deleted,
    so the same key can be retried. ``created_at`` is when the key was claimed; a key older
    than 24 hours is treated as unused (``app/idempotency.py``).
    """

    __tablename__ = "idempotency_keys"
    __table_args__ = (
        UniqueConstraint("project_id", "key", name="uq_idempotency_keys_project_id_key"),
        CheckConstraint("key ~ '^[\\x21-\\x7e]{1,255}$'", name="key_format"),
        CheckConstraint("request_hash ~ '^[0-9a-f]{64}$'", name="request_hash_format"),
        Index("ix_idempotency_keys_created_at", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    key: Mapped[str] = mapped_column(String(255), nullable=False)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    verification_id: Mapped[str] = mapped_column(
        String(28), ForeignKey("verifications.id", ondelete="CASCADE"), nullable=True
    )
    created_at: Mapped["DateTime"] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    def __repr__(self):  # the key is the customer's own string: not shown
        return f"<IdempotencyKey {self.id} project={self.project_id}>"
