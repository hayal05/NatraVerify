"""one active api key per project

Revision ID: b3e7d1f94a52
Revises: 9d4f6b2a8c13
Create Date: 2026-12-02 06:10:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'b3e7d1f94a52'
down_revision = '9d4f6b2a8c13'
branch_labels = None
depends_on = None


def upgrade():
    # Before 2.2.8 a project could end up with several active keys. Keep the
    # newest active key of each project and revoke the rest, so the index below
    # can be created. (A no-op on a database that has none.)
    op.execute(
        """
        UPDATE api_keys
        SET status = 'revoked', revoked_at = now()
        WHERE status = 'active'
          AND id NOT IN (
              SELECT max(id) FROM api_keys WHERE status = 'active' GROUP BY project_id
          )
        """
    )
    op.create_index(
        op.f('uq_api_keys_one_active_per_project'),
        'api_keys',
        ['project_id'],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
    )


def downgrade():
    op.drop_index(
        op.f('uq_api_keys_one_active_per_project'),
        table_name='api_keys',
        postgresql_where=sa.text("status = 'active'"),
    )
