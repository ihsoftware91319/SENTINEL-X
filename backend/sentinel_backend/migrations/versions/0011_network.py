"""devices on the home network, and three more lists agents can send

Revision ID: 0011
Revises: 0010
"""

from importlib import import_module

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None

_firewall = import_module("sentinel_backend.migrations.versions.0005_approvals")
_privacy = import_module("sentinel_backend.migrations.versions.0009_privacy")
KINDS = _privacy.KINDS.replace("'privacy')", "'privacy', 'names', 'neighbors', 'hardware')")


def upgrade() -> None:
    _firewall._allow(KINDS)
    op.create_table(
        "home_devices",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("network", sa.String(200), nullable=False),
        sa.Column("mac", sa.String(17), nullable=False),
        sa.Column("address", sa.String(45), nullable=False),
        sa.Column("name", sa.String(200), nullable=True),
        sa.Column("label", sa.String(80), nullable=True),
        sa.Column("router", sa.Boolean(), nullable=False),
        sa.Column("made_up", sa.Boolean(), nullable=False),
        sa.Column("state", sa.String(8), nullable=False),
        sa.Column("first_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "state IN ('first', 'new', 'known')", name=op.f("ck_home_devices_state")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_home_devices")),
        sa.UniqueConstraint("network", "mac", name=op.f("uq_home_devices_network")),
    )


def downgrade() -> None:
    op.drop_table("home_devices")
    op.execute("DELETE FROM device_inventories WHERE kind IN ('names', 'neighbors', 'hardware')")
    op.execute("DELETE FROM device_changes WHERE kind IN ('names', 'neighbors', 'hardware')")
    _firewall._allow(_privacy.KINDS)
