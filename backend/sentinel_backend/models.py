"""Database tables that exist today. Planned tables are described in docs/DATABASE_SCHEMA.md."""

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sentinel_core.kinds import EventState, EvidenceClass, InventoryKind, ThreatLevel
from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class CapabilityStatus(StrEnum):
    AVAILABLE = "AVAILABLE"
    LIMITED = "LIMITED"
    UNAVAILABLE = "UNAVAILABLE"
    PERMISSION_REQUIRED = "PERMISSION_REQUIRED"
    HARDWARE_REQUIRED = "HARDWARE_REQUIRED"
    OS_RESTRICTED = "OS_RESTRICTED"
    FUTURE_COMPATIBLE = "FUTURE_COMPATIBLE"
    NOT_TESTED = "NOT_TESTED"


class Platform(StrEnum):
    ANDROID = "android"
    WINDOWS = "windows"
    LINUX = "linux"


class Verdict(StrEnum):
    """What a threat database says about an address."""

    LISTED = "listed"
    # Mentioned, but not strongly enough to call it malicious.
    MENTIONED = "mentioned"
    NOT_LISTED = "not_listed"


class ActionKind(StrEnum):
    """Everything SENTINEL X can change on a computer. There is no free-form command.

    Nothing here can open a port, allow a program or turn protection off. UNBLOCK removes only a
    block that SENTINEL X itself added.
    """

    BLOCK_ADDRESS = "block_address"
    BLOCK_PORT = "block_port"
    BLOCK_PROGRAM = "block_program"
    FIREWALL_ON = "firewall_on"
    CUT_INTERNET = "cut_internet"
    UNBLOCK = "unblock"


class ApprovalState(StrEnum):
    WAITING = "waiting"
    APPROVED = "approved"
    # Handed to the computer, which has not answered yet.
    SENT = "sent"
    DONE = "done"
    FAILED = "failed"
    DECLINED = "declined"
    # It was done, and a later request took it back.
    UNDONE = "undone"


class AnswerState(StrEnum):
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    STOPPED = "stopped"


class UtcDateTime(TypeDecorator[datetime]):
    """SQLite drops timezones; this keeps every value timezone-aware UTC on both engines."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("naive datetime")
        return value.astimezone(UTC) if value else None

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )


def new_id() -> str:
    return str(uuid.uuid4())


def _in(column: str, enum: type[StrEnum]) -> str:
    return f"{column} IN ({', '.join(repr(m.value) for m in enum)})"


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("role IN ('owner', 'viewer')", name="role"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    # Notices up to this moment are no longer new to them.
    notices_seen_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    # The second step at sign-in: its secret (encrypted), the time step of the last code, so that
    # none works twice, and MACs of the spare codes that are left. None while it is off.
    second_step: Mapped[str | None] = mapped_column(String(200))
    second_step_used: Mapped[int | None] = mapped_column(BigInteger)
    spare_codes: Mapped[list[str] | None] = mapped_column(JSON)


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    last_seen_at: Mapped[datetime] = mapped_column(UtcDateTime)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    ip: Mapped[str] = mapped_column(String(64))
    user_agent: Mapped[str] = mapped_column(String(255))


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'revoked')", name="status"),
        CheckConstraint(_in("platform", Platform), name="platform"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    platform: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    manufacturer: Mapped[str | None] = mapped_column(String(120))
    model: Mapped[str | None] = mapped_column(String(120))
    os_version: Mapped[str | None] = mapped_column(String(120))
    agent_version: Mapped[str] = mapped_column(String(32))
    public_key: Mapped[str] = mapped_column(Text)
    key_fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    key_storage: Mapped[str] = mapped_column(String(32))
    enrolled_at: Mapped[datetime] = mapped_column(UtcDateTime)
    last_seen_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    capabilities_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class EnrollmentCode(Base):
    __tablename__ = "enrollment_codes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    code_mac: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime)
    used_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    device_id: Mapped[str | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))


class DeviceCapability(Base):
    __tablename__ = "device_capabilities"
    __table_args__ = (
        CheckConstraint(_in("status", CapabilityStatus), name="status"),
        CheckConstraint(_in("evidence", EvidenceClass), name="evidence"),
    )

    device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True
    )
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(24))
    evidence: Mapped[str] = mapped_column(String(24))
    detail: Mapped[str] = mapped_column(String(500))
    data: Mapped[dict[str, Any]] = mapped_column(JSON)
    checked_at: Mapped[datetime] = mapped_column(UtcDateTime)


class DeviceHeartbeat(Base):
    __tablename__ = "device_heartbeats"
    __table_args__ = (Index("ix_device_heartbeats_device_received", "device_id", "received_at"),)

    # SQLite only auto-increments INTEGER primary keys, PostgreSQL wants BIGINT.
    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    received_at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    evidence: Mapped[str] = mapped_column(String(24))
    # Null means the device could not measure it. The UI must show a gap, never zero.
    cpu_percent: Mapped[float | None]
    memory_percent: Mapped[float | None]
    memory_total_bytes: Mapped[int | None] = mapped_column(BigInteger)
    disk_percent: Mapped[float | None]
    disk_total_bytes: Mapped[int | None] = mapped_column(BigInteger)
    battery_percent: Mapped[float | None]
    battery_charging: Mapped[bool | None]
    net_sent_bytes: Mapped[int | None] = mapped_column(BigInteger)
    net_recv_bytes: Mapped[int | None] = mapped_column(BigInteger)
    uptime_seconds: Mapped[int | None] = mapped_column(BigInteger)


class DeviceInventory(Base):
    """The newest list of each kind. Older lists are not kept, only what changed between them."""

    __tablename__ = "device_inventories"
    __table_args__ = (
        CheckConstraint(_in("kind", InventoryKind), name="kind"),
        CheckConstraint(_in("status", CapabilityStatus), name="status"),
        CheckConstraint(_in("evidence", EvidenceClass), name="evidence"),
    )

    device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True
    )
    kind: Mapped[str] = mapped_column(String(16), primary_key=True)
    # The latest attempt. It can fail while an older list is still held.
    status: Mapped[str] = mapped_column(String(24))
    detail: Mapped[str] = mapped_column(String(500))
    checked_at: Mapped[datetime] = mapped_column(UtcDateTime)
    # The list itself. Null collected_at means no list was ever received.
    evidence: Mapped[str] = mapped_column(String(24))
    collected_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    scope: Mapped[str | None] = mapped_column(String(16))
    truncated: Mapped[bool]
    items: Mapped[list[dict[str, Any]]] = mapped_column(JSON)


class DeviceChange(Base):
    """A difference between two lists. `at` is when it was noticed, not when it happened."""

    __tablename__ = "device_changes"
    __table_args__ = (
        CheckConstraint(_in("kind", InventoryKind), name="kind"),
        CheckConstraint("change IN ('added', 'removed', 'changed')", name="change"),
        CheckConstraint(_in("evidence", EvidenceClass), name="evidence"),
        Index("ix_device_changes_device_id_id", "device_id", "id"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))
    # The change happened after this list and before `at`.
    since: Mapped[datetime] = mapped_column(UtcDateTime)
    at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    evidence: Mapped[str] = mapped_column(String(24))
    change: Mapped[str] = mapped_column(String(8))
    name: Mapped[str] = mapped_column(String(200))
    before: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    after: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))


class ConnectionSpan(Base):
    """A program was connected to an address from one list to another. An empty address marks a time
    in which lists arrived at all, so "nothing connected" can be told from "nothing known"."""

    __tablename__ = "connection_spans"
    __table_args__ = (Index("ix_connection_spans_device_id_last_at", "device_id", "last_at"),)

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    program: Mapped[str | None] = mapped_column(String(500))
    address: Mapped[str] = mapped_column(String(500))
    first_at: Mapped[datetime] = mapped_column(UtcDateTime)
    last_at: Mapped[datetime] = mapped_column(UtcDateTime)


class SecurityEvent(Base):
    """What a detection rule found. One row per distinct finding, however often it repeats."""

    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint(_in("level", ThreatLevel), name="level"),
        CheckConstraint(_in("evidence", EvidenceClass), name="evidence"),
        CheckConstraint(_in("state", EventState), name="state"),
        UniqueConstraint("device_id", "fingerprint"),
        Index("ix_security_events_state_level_id", "state", "level", "id"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(64))
    rule: Mapped[str] = mapped_column(String(48))
    level: Mapped[str] = mapped_column(String(16))
    evidence: Mapped[str] = mapped_column(String(24))
    title: Mapped[str] = mapped_column(String(300))
    reason: Mapped[str] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text)
    facts: Mapped[list[dict[str, str]]] = mapped_column(JSON)
    seen: Mapped[list[str]] = mapped_column(JSON)
    # What it is about, such as "address:192.0.2.1". Events that share one can form an incident.
    subjects: Mapped[list[str]] = mapped_column(JSON, server_default="[]")
    # When it happened, as far as the device could tell, and when the backend noticed.
    first_at: Mapped[datetime] = mapped_column(UtcDateTime)
    last_at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    noticed_at: Mapped[datetime] = mapped_column(UtcDateTime)
    state: Mapped[str] = mapped_column(String(16))
    reviewed_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class Incident(Base):
    """Related events on one device. It has no state of its own: it is open while an event is."""

    __tablename__ = "incidents"
    __table_args__ = (CheckConstraint("origin IN ('rule', 'owner')", name="origin"),)

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    # Whether shared subjects put the events together (an inference) or the owner did.
    origin: Mapped[str] = mapped_column(String(8))
    opened_at: Mapped[datetime] = mapped_column(UtcDateTime)


class IncidentEvent(Base):
    __tablename__ = "incident_events"

    # The key, because an event belongs to at most one incident.
    event_id: Mapped[int] = mapped_column(
        ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True, autoincrement=False
    )
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    at: Mapped[datetime] = mapped_column(UtcDateTime)
    author: Mapped[str] = mapped_column(String(64))
    text: Mapped[str] = mapped_column(Text)


class IntelService(Base):
    """A threat database the owner turned on. No row means nothing is ever sent to it."""

    __tablename__ = "intel_services"

    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    sealed_key: Mapped[str] = mapped_column(Text)
    # False: only addresses in security events. True: every public address in the lists.
    every_address: Mapped[bool]
    # Lookups since midnight UTC, which is when the services reset their limits.
    used_on: Mapped[str] = mapped_column(String(10))
    used: Mapped[int]
    last_ok_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    problem: Mapped[str | None] = mapped_column(String(300))
    paused_until: Mapped[datetime | None] = mapped_column(UtcDateTime)


class IntelAnswer(Base):
    """A cached answer. Also a record of contacted addresses, so it is kept only briefly."""

    __tablename__ = "intel_answers"
    __table_args__ = (
        CheckConstraint(_in("verdict", Verdict), name="verdict"),
        CheckConstraint(_in("evidence", EvidenceClass), name="evidence"),
    )

    address: Mapped[str] = mapped_column(String(45), primary_key=True)
    service: Mapped[str] = mapped_column(
        ForeignKey("intel_services.id", ondelete="CASCADE"), primary_key=True
    )
    verdict: Mapped[str] = mapped_column(String(16))
    evidence: Mapped[str] = mapped_column(String(24))
    summary: Mapped[str] = mapped_column(String(500))
    checked_at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)


class ApprovalRequest(Base):
    """A change to a computer. It happens only after the owner approves this exact change."""

    __tablename__ = "approval_requests"
    __table_args__ = (
        CheckConstraint(_in("kind", ActionKind), name="kind"),
        CheckConstraint(_in("state", ApprovalState), name="state"),
        CheckConstraint("origin IN ('owner', 'policy')", name="origin"),
        Index("ix_approval_requests_device_id_state", "device_id", "state"),
    )

    # Also part of the name of the Windows rule, so it must stay unique after a reinstall.
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    device_id: Mapped[str] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))
    target: Mapped[dict[str, Any]] = mapped_column(JSON)
    title: Mapped[str] = mapped_column(String(300))
    origin: Mapped[str] = mapped_column(String(8))
    reason: Mapped[str | None] = mapped_column(String(300))
    event_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_events.id", ondelete="SET NULL")
    )
    undoes: Mapped[str | None] = mapped_column(
        ForeignKey("approval_requests.id", ondelete="SET NULL")
    )
    state: Mapped[str] = mapped_column(String(16))
    requested_at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    # Until then it can be approved, and after approval, carried out.
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime)
    decided_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    decided_by: Mapped[str | None] = mapped_column(String(64))
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    # What the computer said about it.
    result: Mapped[str | None] = mapped_column(String(500))


class SecurityPolicy(Base):
    """The owner's choice for a policy. Without a row its default applies."""

    __tablename__ = "security_policies"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[bool]


class HomeDevice(Base):
    """A device that a computer saw on the home network. Kept only while the owner wants it."""

    __tablename__ = "home_devices"
    __table_args__ = (
        UniqueConstraint("network", "mac"),
        CheckConstraint("state IN ('first', 'new', 'known')", name="state"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    network: Mapped[str] = mapped_column(String(200))
    mac: Mapped[str] = mapped_column(String(17))
    address: Mapped[str] = mapped_column(String(45))
    # What the device calls itself, and what the owner calls it.
    name: Mapped[str | None] = mapped_column(String(200))
    label: Mapped[str | None] = mapped_column(String(80))
    router: Mapped[bool]
    # Phones make up a hardware address for each network.
    made_up: Mapped[bool]
    # "first" was there from the start, "known" was named by the owner.
    state: Mapped[str] = mapped_column(String(8))
    first_at: Mapped[datetime] = mapped_column(UtcDateTime)
    last_at: Mapped[datetime] = mapped_column(UtcDateTime)


class OnlineAI(Base):
    """The AI on the internet that the owner turned on. No row means nothing is ever sent to it."""

    __tablename__ = "online_ai"

    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    sealed_key: Mapped[str] = mapped_column(Text)
    last_ok_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    problem: Mapped[str | None] = mapped_column(String(300))


class AnalystAnswer(Base):
    """What the AI analyst said, with a copy of the records it was given.

    The copy is the evidence: the records themselves can change or expire.
    """

    __tablename__ = "analyst_answers"
    __table_args__ = (
        CheckConstraint(_in("state", AnswerState), name="state"),
        CheckConstraint("subject IN ('question', 'event', 'incident', 'report')", name="subject"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    asked_at: Mapped[datetime] = mapped_column(UtcDateTime)
    asked_by: Mapped[str] = mapped_column(String(64))
    subject: Mapped[str] = mapped_column(String(16))
    # The event, the incident, or how many days a report covers.
    subject_id: Mapped[int | None]
    # The question, or the title of the event or incident.
    title: Mapped[str] = mapped_column(String(500))
    model: Mapped[str] = mapped_column(String(200))
    # The company the records were sent to. Null when the model ran on this computer.
    sent_to: Mapped[str | None] = mapped_column(String(40))
    state: Mapped[str] = mapped_column(String(16))
    problem: Mapped[str | None] = mapped_column(String(500))
    records: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    gaps: Mapped[list[str]] = mapped_column(JSON)
    left_out: Mapped[int]
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    finished_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class RequestNonce(Base):
    __tablename__ = "request_nonces"

    device_id: Mapped[str] = mapped_column(
        ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True
    )
    nonce: Mapped[str] = mapped_column(String(64), primary_key=True)
    seen_at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    seq: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=False
    )
    at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    actor_type: Mapped[str] = mapped_column(String(16))  # user, device, system, anonymous
    actor_id: Mapped[str | None] = mapped_column(String(64))
    actor_label: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(64), index=True)
    outcome: Mapped[str] = mapped_column(String(16))  # success, denied
    target_id: Mapped[str | None] = mapped_column(String(64), index=True)
    detail: Mapped[dict[str, Any]] = mapped_column(JSON)
    ip: Mapped[str | None] = mapped_column(String(64))
    mac: Mapped[str] = mapped_column(String(64))


class AuditHead(Base):
    """One row holding the newest entry, so deleting the end of the log is detectable."""

    __tablename__ = "audit_head"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    seq: Mapped[int] = mapped_column(BigInteger)
    mac: Mapped[str] = mapped_column(String(64))
