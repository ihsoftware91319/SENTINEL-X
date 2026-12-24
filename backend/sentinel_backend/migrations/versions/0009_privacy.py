"""camera, microphone and location use as a list agents can send

Revision ID: 0009
Revises: 0008
"""

from importlib import import_module

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

_firewall = import_module("sentinel_backend.migrations.versions.0005_approvals")
KINDS = _firewall.KINDS.replace("'firewall')", "'firewall', 'privacy')")


def upgrade() -> None:
    # The two tables have not changed since revision 0003, which knows how to rebuild them.
    _firewall._allow(KINDS)


def downgrade() -> None:
    op.execute("DELETE FROM device_inventories WHERE kind = 'privacy'")
    op.execute("DELETE FROM device_changes WHERE kind = 'privacy'")
    _firewall._allow(_firewall.KINDS)
