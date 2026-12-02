"""create system_senders table

Revision ID: a7d3f9c25b18
Revises: f6c2a9b1d845
Create Date: 2026-12-02 11:30:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'a7d3f9c25b18'
down_revision = 'f6c2a9b1d845'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('system_senders',
    sa.Column('id', sa.Integer(), autoincrement=False, nullable=False),
    sa.Column('gmail_address', sa.String(length=320), nullable=False),
    sa.Column('encrypted_refresh_token', sa.Text(), nullable=False),
    sa.Column('status', sa.String(length=16), server_default='connected', nullable=False),
    sa.Column('last_tested_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_error', sa.Text(), nullable=True),
    sa.Column('connected_by', sa.Integer(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.CheckConstraint("id = 1", name=op.f('ck_system_senders_single_row')),
    sa.CheckConstraint("status in ('connected', 'needs_reconnect', 'error')", name=op.f('ck_system_senders_status_valid')),
    sa.CheckConstraint("gmail_address = lower(gmail_address)", name=op.f('ck_system_senders_gmail_address_lowercase')),
    sa.CheckConstraint("length(gmail_address) > 0", name=op.f('ck_system_senders_gmail_address_not_empty')),
    sa.CheckConstraint("length(encrypted_refresh_token) > 0", name=op.f('ck_system_senders_encrypted_token_not_empty')),
    sa.ForeignKeyConstraint(['connected_by'], ['users.id'], name=op.f('fk_system_senders_connected_by_users'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_system_senders'))
    )
    op.create_index(op.f('ix_system_senders_connected_by'), 'system_senders', ['connected_by'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_system_senders_connected_by'), table_name='system_senders')
    op.drop_table('system_senders')
