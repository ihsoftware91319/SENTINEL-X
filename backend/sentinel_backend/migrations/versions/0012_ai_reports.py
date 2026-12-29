"""the AI analyst can write a report

Revision ID: 0012
Revises: 0011
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None

OLD = "subject IN ('question', 'event', 'incident')"
NEW = "subject IN ('question', 'event', 'incident', 'report')"


def _allow(subjects: str) -> None:
    """SQLite cannot alter a check, so there the table is rebuilt with its rows."""
    name = op.f("ck_analyst_answers_subject")
    if op.get_bind().dialect.name != "sqlite":
        op.drop_constraint(name, "analyst_answers", type_="check")
        op.create_check_constraint(name, "analyst_answers", subjects)
        return
    # The table as revision 0008 left it.
    table = sa.Table(
        "analyst_answers",
        sa.MetaData(),
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("asked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("asked_by", sa.String(64), nullable=False),
        sa.Column("subject", sa.String(16), nullable=False),
        sa.Column("subject_id", sa.Integer(), nullable=True),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("model", sa.String(200), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("problem", sa.String(500), nullable=True),
        sa.Column("records", sa.JSON(), nullable=False),
        sa.Column("gaps", sa.JSON(), nullable=False),
        sa.Column("left_out", sa.Integer(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sent_to", sa.String(40), nullable=True),
        sa.CheckConstraint(
            "state IN ('running', 'done', 'failed', 'stopped')",
            name=op.f("ck_analyst_answers_state"),
        ),
        sa.CheckConstraint(subjects, name=name),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_analyst_answers")),
    )
    with op.batch_alter_table("analyst_answers", recreate="always", copy_from=table):
        pass


def upgrade() -> None:
    _allow(NEW)


def downgrade() -> None:
    op.execute("DELETE FROM analyst_answers WHERE subject = 'report'")
    _allow(OLD)
