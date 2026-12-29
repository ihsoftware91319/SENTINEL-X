"""a computer can be cut off the internet

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

OLD = "kind IN ('block_address', 'block_port', 'block_program', 'firewall_on', 'unblock')"
NEW = OLD.replace("'unblock')", "'cut_internet', 'unblock')")


def _allow(kinds: str) -> None:
    """SQLite cannot alter a check, so there the table is rebuilt with its rows."""
    name = op.f("ck_approval_requests_kind")
    if op.get_bind().dialect.name != "sqlite":
        op.drop_constraint(name, "approval_requests", type_="check")
        op.create_check_constraint(name, "approval_requests", kinds)
        return
    # The table as revision 0005 left it.
    table = sa.Table(
        "approval_requests",
        sa.MetaData(),
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("device_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("target", sa.JSON(), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("origin", sa.String(8), nullable=False),
        sa.Column("reason", sa.String(300), nullable=True),
        sa.Column("event_id", sa.Integer(), nullable=True),
        sa.Column("undoes", sa.String(36), nullable=True),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by", sa.String(64), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result", sa.String(500), nullable=True),
        sa.CheckConstraint(kinds, name=name),
        sa.CheckConstraint(
            "state IN ('waiting', 'approved', 'sent', 'done', 'failed', 'declined', 'undone')",
            name=op.f("ck_approval_requests_state"),
        ),
        sa.CheckConstraint(
            "origin IN ('owner', 'policy')", name=op.f("ck_approval_requests_origin")
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"],
            name=op.f("fk_approval_requests_device_id_devices"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["event_id"], ["security_events.id"],
            name=op.f("fk_approval_requests_event_id_security_events"), ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["undoes"], ["approval_requests.id"],
            name=op.f("fk_approval_requests_undoes_approval_requests"), ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approval_requests")),
        sa.Index("ix_approval_requests_device_id_state", "device_id", "state"),
        sa.Index(op.f("ix_approval_requests_requested_at"), "requested_at"),
    )  # fmt: skip
    # Dropping the old table empties this column in the new one, because it refers to itself.
    bind = op.get_bind()
    pairs = bind.execute(
        sa.text("SELECT id, undoes FROM approval_requests WHERE undoes IS NOT NULL")
    ).all()
    with op.batch_alter_table("approval_requests", recreate="always", copy_from=table):
        pass
    for id, undoes in pairs:
        bind.execute(
            sa.text("UPDATE approval_requests SET undoes = :undoes WHERE id = :id"),
            {"id": id, "undoes": undoes},
        )


def upgrade() -> None:
    _allow(NEW)


def downgrade() -> None:
    op.execute("DELETE FROM approval_requests WHERE kind = 'cut_internet'")
    _allow(OLD)
