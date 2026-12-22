"""approval requests, policies, and firewall rules as a list agents can send

Revision ID: 0005
Revises: 0004
"""

from importlib import import_module

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

_previous = import_module("sentinel_backend.migrations.versions.0004_intel_and_incidents")
# The two tables have not changed since revision 0003, which knows how to rebuild them.
_allow = _previous._previous._allow
KINDS = _previous.KINDS.replace("'defender')", "'defender', 'firewall')")


def upgrade() -> None:
    _allow(KINDS)
    op.create_table(
        "security_policies",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_security_policies")),
    )
    op.create_table(
        "approval_requests",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("device_id", sa.String(length=36), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("target", sa.JSON(), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("origin", sa.String(length=8), nullable=False),
        sa.Column("reason", sa.String(length=300), nullable=True),
        sa.Column("event_id", sa.Integer(), nullable=True),
        sa.Column("undoes", sa.String(length=36), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by", sa.String(length=64), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "kind IN ('block_address', 'block_port', 'block_program', 'firewall_on', 'unblock')",
            name=op.f("ck_approval_requests_kind"),
        ),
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
    )  # fmt: skip
    op.create_index(
        "ix_approval_requests_device_id_state", "approval_requests", ["device_id", "state"]
    )
    op.create_index(
        op.f("ix_approval_requests_requested_at"), "approval_requests", ["requested_at"]
    )


def downgrade() -> None:
    op.drop_table("approval_requests")
    op.drop_table("security_policies")
    op.execute("DELETE FROM device_inventories WHERE kind = 'firewall'")
    _allow(_previous.KINDS)
