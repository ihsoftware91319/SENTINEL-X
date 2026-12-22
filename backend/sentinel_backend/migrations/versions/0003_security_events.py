"""security events, and the security log as a list agents can send

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

OLD = "kind IN ('processes', 'connections', 'services', 'startup', 'software')"
NEW = "kind IN ('processes', 'connections', 'services', 'startup', 'software', 'security_log')"
EVIDENCE = "evidence IN ('REAL_OBSERVATION', 'EXTERNAL_INTEL', 'INFERRED', 'DEMO')"
STATUS = "status IN ('AVAILABLE', 'LIMITED', 'UNAVAILABLE', 'PERMISSION_REQUIRED', 'HARDWARE_REQUIRED', 'OS_RESTRICTED', 'FUTURE_COMPATIBLE', 'NOT_TESTED')"


def _tables(kinds: str) -> list[sa.Table]:
    """Both tables as revision 0002 made them, apart from the kinds they accept.

    Spelled out because whether SQLite checks are found by reflection depends on the version of
    SQLAlchemy, and a missed one would be lost or kept twice.
    """
    meta = sa.MetaData()
    utc = sa.DateTime(timezone=True)

    def device_id(table: str) -> sa.Column:
        name = op.f(f"fk_{table}_device_id_devices")
        return sa.Column(
            "device_id",
            sa.String(36),
            sa.ForeignKey("devices.id", name=name, ondelete="CASCADE"),
            nullable=False,
        )

    def check(table: str, name: str, sql: str) -> sa.CheckConstraint:
        return sa.CheckConstraint(sql, name=op.f(f"ck_{table}_{name}"))

    sa.Table("devices", meta, sa.Column("id", sa.String(36), primary_key=True))
    changes = sa.Table(
        "device_changes",
        meta,
        sa.Column(
            "id",
            sa.BigInteger().with_variant(sa.Integer(), "sqlite"),
            autoincrement=True,
            nullable=False,
        ),
        device_id("device_changes"),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("since", utc, nullable=False),
        sa.Column("at", utc, nullable=False),
        sa.Column("evidence", sa.String(24), nullable=False),
        sa.Column("change", sa.String(8), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("before", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("after", sa.JSON(none_as_null=True), nullable=True),
        check("device_changes", "change", "change IN ('added', 'removed', 'changed')"),
        check("device_changes", "evidence", EVIDENCE),
        check("device_changes", "kind", kinds),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_device_changes")),
    )
    sa.Index(op.f("ix_device_changes_at"), changes.c.at)
    sa.Index("ix_device_changes_device_id_id", changes.c.device_id, changes.c.id)
    inventories = sa.Table(
        "device_inventories",
        meta,
        device_id("device_inventories"),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("detail", sa.String(500), nullable=False),
        sa.Column("checked_at", utc, nullable=False),
        sa.Column("evidence", sa.String(24), nullable=False),
        sa.Column("collected_at", utc, nullable=True),
        sa.Column("scope", sa.String(16), nullable=True),
        sa.Column("truncated", sa.Boolean(), nullable=False),
        sa.Column("items", sa.JSON(), nullable=False),
        check("device_inventories", "evidence", EVIDENCE),
        check("device_inventories", "kind", kinds),
        check("device_inventories", "status", STATUS),
        sa.PrimaryKeyConstraint("device_id", "kind", name=op.f("pk_device_inventories")),
    )
    return [changes, inventories]


def _allow(kinds: str) -> None:
    """SQLite cannot alter a check, so there both tables are rebuilt with their rows."""
    sqlite = op.get_bind().dialect.name == "sqlite"
    for table in _tables(kinds):
        if sqlite:
            with op.batch_alter_table(table.name, recreate="always", copy_from=table):
                pass
        else:
            name = op.f(f"ck_{table.name}_kind")
            op.drop_constraint(name, table.name, type_="check")
            op.create_check_constraint(name, table.name, kinds)


def upgrade() -> None:
    _allow(NEW)
    op.create_table(
        "security_events",
        sa.Column(
            "id",
            sa.BigInteger().with_variant(sa.Integer(), "sqlite"),
            autoincrement=True,
            nullable=False,
        ),
        sa.Column("device_id", sa.String(length=36), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("rule", sa.String(length=48), nullable=False),
        sa.Column("level", sa.String(length=16), nullable=False),
        sa.Column("evidence", sa.String(length=24), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("facts", sa.JSON(), nullable=False),
        sa.Column("seen", sa.JSON(), nullable=False),
        sa.Column("first_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("noticed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "level IN ('malicious', 'suspicious', 'unusual')",
            name=op.f("ck_security_events_level"),
        ),
        sa.CheckConstraint(EVIDENCE, name=op.f("ck_security_events_evidence")),
        sa.CheckConstraint(
            "state IN ('open', 'expected', 'resolved')", name=op.f("ck_security_events_state")
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["devices.id"],
            name=op.f("fk_security_events_device_id_devices"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_security_events")),
        sa.UniqueConstraint("device_id", "fingerprint", name=op.f("uq_security_events_device_id")),
    )
    op.create_index(op.f("ix_security_events_last_at"), "security_events", ["last_at"])
    op.create_index(
        "ix_security_events_state_level_id", "security_events", ["state", "level", "id"]
    )


def downgrade() -> None:
    op.drop_table("security_events")
    op.execute("DELETE FROM device_inventories WHERE kind = 'security_log'")
    _allow(OLD)
