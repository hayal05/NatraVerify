"""create projects table


Revision ID: 7c3a9e2f4b61
Revises: 5b8e1c4d7a20
Create Date: 2026-12-01 14:44:45.695615

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '7c3a9e2f4b61'
down_revision = '5b8e1c4d7a20'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('projects',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=100), nullable=False),
    sa.Column('description', sa.Text(), nullable=True),
    sa.Column('status', sa.String(length=16), server_default='active', nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('otp_expiry_minutes', sa.Integer(), server_default=sa.text('10'), nullable=False),
    sa.Column('otp_max_attempts', sa.Integer(), server_default=sa.text('5'), nullable=False),
    sa.Column('link_expiry_minutes', sa.Integer(), server_default=sa.text('60'), nullable=False),
    sa.CheckConstraint("status in ('active', 'disabled')", name=op.f('ck_projects_status_valid')),
    sa.CheckConstraint('link_expiry_minutes > 0', name=op.f('ck_projects_link_expiry_positive')),
    sa.CheckConstraint('otp_expiry_minutes > 0', name=op.f('ck_projects_otp_expiry_positive')),
    sa.CheckConstraint('otp_max_attempts > 0', name=op.f('ck_projects_otp_attempts_positive')),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_projects_user_id_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_projects'))
    )
    op.create_index(op.f('ix_projects_user_id'), 'projects', ['user_id'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_projects_user_id'), table_name='projects')
    op.drop_table('projects')
