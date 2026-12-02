"""create email_senders table

Revision ID: f6c2a9b1d845
Revises: e4a1c8d2f7b3
Create Date: 2026-12-02 10:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'f6c2a9b1d845'
down_revision = 'e4a1c8d2f7b3'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('email_senders',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('project_id', sa.Integer(), nullable=False),
    sa.Column('slot', sa.String(length=16), nullable=False),
    sa.Column('gmail_address', sa.String(length=320), nullable=False),
    sa.Column('encrypted_refresh_token', sa.Text(), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='connected', nullable=False),
    sa.Column('last_tested_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_error', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("slot in ('primary', 'backup')", name=op.f('ck_email_senders_slot_valid')),
    sa.CheckConstraint("status in ('connected', 'needs_reconnect', 'error')", name=op.f('ck_email_senders_status_valid')),
    sa.CheckConstraint("gmail_address = lower(gmail_address)", name=op.f('ck_email_senders_gmail_address_lowercase')),
    sa.CheckConstraint("length(gmail_address) > 0", name=op.f('ck_email_senders_gmail_address_not_empty')),
    sa.CheckConstraint("length(encrypted_refresh_token) > 0", name=op.f('ck_email_senders_encrypted_token_not_empty')),
    sa.ForeignKeyConstraint(['project_id'], ['projects.id'], name=op.f('fk_email_senders_project_id_projects'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_email_senders')),
    sa.UniqueConstraint('project_id', 'slot', name='uq_email_senders_project_slot')
    )
    op.create_index(op.f('ix_email_senders_project_id'), 'email_senders', ['project_id'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_email_senders_project_id'), table_name='email_senders')
    op.drop_table('email_senders')
