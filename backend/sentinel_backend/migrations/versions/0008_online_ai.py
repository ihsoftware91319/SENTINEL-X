"""the online AI, and which answers came from it

Revision ID: 0008
Revises: 0007
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "online_ai",
        sa.Column("id", sa.String(length=16), nullable=False),
        sa.Column("sealed_key", sa.Text(), nullable=False),
        sa.Column("last_ok_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("problem", sa.String(length=300), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_online_ai")),
    )
    op.add_column("analyst_answers", sa.Column("sent_to", sa.String(length=40), nullable=True))


def downgrade() -> None:
    op.drop_column("analyst_answers", "sent_to")
    op.drop_table("online_ai")
