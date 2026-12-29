"""a second step at sign-in

Revision ID: 0014
Revises: 0013
"""

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("second_step", sa.String(200), nullable=True))
    op.add_column("users", sa.Column("second_step_used", sa.BigInteger(), nullable=True))
    op.add_column("users", sa.Column("spare_codes", sa.JSON(), nullable=True))


def downgrade() -> None:
    for name in ("spare_codes", "second_step_used", "second_step"):
        op.drop_column("users", name)
