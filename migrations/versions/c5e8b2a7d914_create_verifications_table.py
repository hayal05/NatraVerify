"""create verifications table

Revision ID: c5e8b2a7d914
Revises: a7d3f9c25b18
Create Date: 2026-12-02 12:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'c5e8b2a7d914'
down_revision = 'a7d3f9c25b18'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('verifications',
    sa.Column('id', sa.String(length=28), nullable=False),
    sa.Column('project_id', sa.Integer(), nullable=False),
    sa.Column('type', sa.String(length=8), nullable=False),
    sa.Column('recipient', sa.String(length=320), nullable=False),
    sa.Column('purpose', sa.String(length=64), nullable=False),
    sa.Column('code_hash', sa.String(length=64), nullable=True),
    sa.Column('token_hash', sa.String(length=64), nullable=True),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('attempts', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('max_attempts', sa.Integer(), server_default=sa.text('5'), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='pending', nullable=False),
    sa.Column('resend_count', sa.Integer(), server_default=sa.text('0'), nullable=False),
    sa.Column('last_sent_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('sender_slot_used', sa.String(length=16), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint("id ~ '^ver_[a-z0-9]{24}$'", name=op.f('ck_verifications_id_format')),
    sa.CheckConstraint("type in ('otp', 'link')", name=op.f('ck_verifications_type_valid')),
    sa.CheckConstraint("status in ('pending', 'sent', 'verified', 'failed', 'expired', 'locked')", name=op.f('ck_verifications_status_valid')),
    sa.CheckConstraint("recipient = lower(recipient)", name=op.f('ck_verifications_recipient_lowercase')),
    sa.CheckConstraint("length(recipient) > 0", name=op.f('ck_verifications_recipient_not_empty')),
    sa.CheckConstraint("length(purpose) > 0", name=op.f('ck_verifications_purpose_not_empty')),
    sa.CheckConstraint("code_hash is null or code_hash ~ '^[0-9a-f]{64}$'", name=op.f('ck_verifications_code_hash_format')),
    sa.CheckConstraint("token_hash is null or token_hash ~ '^[0-9a-f]{64}$'", name=op.f('ck_verifications_token_hash_format')),
    sa.CheckConstraint("(type = 'otp' and token_hash is null) or (type = 'link' and code_hash is null)", name=op.f('ck_verifications_hash_matches_type')),
    sa.CheckConstraint("attempts >= 0", name=op.f('ck_verifications_attempts_not_negative')),
    sa.CheckConstraint("max_attempts >= 1", name=op.f('ck_verifications_max_attempts_positive')),
    sa.CheckConstraint("attempts <= max_attempts", name=op.f('ck_verifications_attempts_within_max')),
    sa.CheckConstraint("resend_count >= 0", name=op.f('ck_verifications_resend_count_not_negative')),
    sa.CheckConstraint("sender_slot_used is null or sender_slot_used in ('primary', 'backup')", name=op.f('ck_verifications_sender_slot_valid')),
    sa.CheckConstraint("(status = 'verified') = (verified_at is not null)", name=op.f('ck_verifications_verified_at_matches_status')),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_verifications_project_id_projects'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_verifications'))
    )
    op.create_index('ix_verifications_project_id_created_at', 'verifications', ['project_id', 'created_at'], unique=False)
    op.create_index('ix_verifications_token_hash', 'verifications', ['token_hash'], unique=False)


def downgrade():
    op.drop_index('ix_verifications_token_hash', table_name='verifications')
    op.drop_index('ix_verifications_project_id_created_at', table_name='verifications')
    op.drop_table('verifications')
