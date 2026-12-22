"""threat database answers, incidents, and Defender's detections as a list agents can send

Revision ID: 0004
Revises: 0003
"""

from importlib import import_module

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

# Revision 0003 already knows how to rebuild both tables, and they have not changed since.
_previous = import_module("sentinel_backend.migrations.versions.0003_security_events")
KINDS = "kind IN ('processes', 'connections', 'services', 'startup', 'software', 'security_log', 'defender')"


def _id() -> sa.Column:
    return sa.Column(
        "id",
        sa.BigInteger().with_variant(sa.Integer(), "sqlite"),
        autoincrement=True,
        nullable=False,
    )


def _foreign(table: str, column: str, target: str) -> sa.ForeignKeyConstraint:
    name = op.f(f"fk_{table}_{column}_{target}")
    return sa.ForeignKeyConstraint([column], [f"{target}.id"], name=name, ondelete="CASCADE")


def upgrade() -> None:
    _previous._allow(KINDS)
    op.add_column(
        "security_events", sa.Column("subjects", sa.JSON(), nullable=False, server_default="[]")
    )
    op.create_table(
        "incidents",
        _id(),
        sa.Column("device_id", sa.String(length=36), nullable=False),
        sa.Column("origin", sa.String(length=8), nullable=False),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("origin IN ('rule', 'owner')", name=op.f("ck_incidents_origin")),
        _foreign("incidents", "device_id", "devices"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incidents")),
    )
    op.create_index(op.f("ix_incidents_device_id"), "incidents", ["device_id"])
    op.create_table(
        "incident_events",
        sa.Column("event_id", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        _foreign("incident_events", "event_id", "security_events"),
        _foreign("incident_events", "incident_id", "incidents"),
        sa.PrimaryKeyConstraint("event_id", name=op.f("pk_incident_events")),
    )
    op.create_index(op.f("ix_incident_events_incident_id"), "incident_events", ["incident_id"])
    op.create_table(
        "incident_notes",
        _id(),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("author", sa.String(length=64), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        _foreign("incident_notes", "incident_id", "incidents"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incident_notes")),
    )
    op.create_index(op.f("ix_incident_notes_incident_id"), "incident_notes", ["incident_id"])
    op.create_table(
        "intel_services",
        sa.Column("id", sa.String(length=16), nullable=False),
        sa.Column("sealed_key", sa.Text(), nullable=False),
        sa.Column("every_address", sa.Boolean(), nullable=False),
        sa.Column("used_on", sa.String(length=10), nullable=False),
        sa.Column("used", sa.Integer(), nullable=False),
        sa.Column("last_ok_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("problem", sa.String(length=300), nullable=True),
        sa.Column("paused_until", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_intel_services")),
    )
    op.create_table(
        "intel_answers",
        sa.Column("address", sa.String(length=45), nullable=False),
        sa.Column("service", sa.String(length=16), nullable=False),
        sa.Column("verdict", sa.String(length=16), nullable=False),
        sa.Column("evidence", sa.String(length=24), nullable=False),
        sa.Column("summary", sa.String(length=500), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "verdict IN ('listed', 'mentioned', 'not_listed')",
            name=op.f("ck_intel_answers_verdict"),
        ),
        sa.CheckConstraint(_previous.EVIDENCE, name=op.f("ck_intel_answers_evidence")),
        _foreign("intel_answers", "service", "intel_services"),
        sa.PrimaryKeyConstraint("address", "service", name=op.f("pk_intel_answers")),
    )
    op.create_index(op.f("ix_intel_answers_checked_at"), "intel_answers", ["checked_at"])


def downgrade() -> None:
    for table in (
        "intel_answers", "intel_services", "incident_notes", "incident_events", "incidents",
    ):  # fmt: skip
        op.drop_table(table)
    op.drop_column("security_events", "subjects")
    op.execute("DELETE FROM device_inventories WHERE kind = 'defender'")
    _previous._allow(_previous.NEW)
