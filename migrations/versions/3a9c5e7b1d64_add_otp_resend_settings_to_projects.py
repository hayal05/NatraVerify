"""add otp resend settings to projects

Revision ID: 3a9c5e7b1d64
Revises: d2b6f4a9c371
Create Date: 2026-12-02 14:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '3a9c5e7b1d64'
down_revision = 'd2b6f4a9c371'
branch_labels = None
depends_on = None


def upgrade():
    # Existing projects get the defaults through the server defaults.
    op.add_column('projects', sa.Column('otp_resend_cooldown_seconds', sa.Integer(), server_default=sa.text('60'), nullable=False))
    op.add_column('projects', sa.Column('otp_max_resends', sa.Integer(), server_default=sa.text('3'), nullable=False))
    op.create_check_constraint(op.f('ck_projects_otp_resend_cooldown_positive'), 'projects', 'otp_resend_cooldown_seconds > 0')
    op.create_check_constraint(op.f('ck_projects_otp_max_resends_not_negative'), 'projects', 'otp_max_resends >= 0')


def downgrade():
    op.drop_constraint(op.f('ck_projects_otp_max_resends_not_negative'), 'projects', type_='check')
    op.drop_constraint(op.f('ck_projects_otp_resend_cooldown_positive'), 'projects', type_='check')
    op.drop_column('projects', 'otp_max_resends')
    op.drop_column('projects', 'otp_resend_cooldown_seconds')
