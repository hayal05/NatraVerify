"""add redirect allowlist to projects

Revision ID: 8e2d5b7a1c46
Revises: 3a9c5e7b1d64
Create Date: 2026-12-02 16:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '8e2d5b7a1c46'
down_revision = '3a9c5e7b1d64'
branch_labels = None
depends_on = None


def upgrade():
    # Existing projects get the empty list (no redirect allowed) through the server default.
    # No check constraint: the rules (https, at most 10 lines, no duplicates) live in the
    # validators of Task 4.4.6.5 to 4.4.6.7.
    op.add_column('projects', sa.Column('redirect_allowlist', sa.Text(), server_default=sa.text("''"), nullable=False))


def downgrade():
    op.drop_column('projects', 'redirect_allowlist')
