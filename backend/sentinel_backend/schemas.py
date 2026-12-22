"""Request and response bodies."""

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from .models import CapabilityStatus, EvidenceClass, Platform

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
Username = Annotated[
    str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9_.-]{3,64}$")
]
NewPassword = Annotated[str, StringConstraints(min_length=12, max_length=256)]
Password = Annotated[str, StringConstraints(min_length=1, max_length=256)]
Short = Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)]
Percent = Annotated[float, Field(ge=0, le=100, allow_inf_nan=False)]
Count = Annotated[int, Field(ge=0, lt=2**63)]


class In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Health(Out):
    status: Literal["ok"] = "ok"
    version: str
    setup_required: bool


class SetupIn(In):
    setup_token: Annotated[str, StringConstraints(strip_whitespace=True, max_length=128)]
    username: Username
    password: NewPassword


class LoginIn(In):
    username: Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)]
    password: Password


class PasswordChangeIn(In):
    current_password: Password
    new_password: NewPassword


class ConfirmIn(In):
    """Critical actions repeat the password, so a stolen open session is not enough."""

    password: Password


class UserOut(Out):
    id: str
    username: str
    role: str


class SessionOut(Out):
    id: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip: str
    user_agent: str
    current: bool


class EnrollmentCodeOut(Out):
    id: str
    code: str
    expires_at: datetime


class EnrollmentCodeStatus(Out):
    state: Literal["waiting", "used", "expired"]
    device_id: str | None


class EnrollIn(In):
    code: Annotated[str, StringConstraints(max_length=32)]
    name: Name
    platform: Platform
    manufacturer: Short | None = None
    model: Short | None = None
    os_version: Short | None = None
    agent_version: Annotated[str, StringConstraints(max_length=32)]
    public_key: Annotated[str, StringConstraints(max_length=1000)]
    key_storage: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,32}$")]


class EnrollOut(Out):
    device_id: str
    heartbeat_interval_seconds: int


class HeartbeatIn(In):
    cpu_percent: Percent | None = None
    memory_percent: Percent | None = None
    memory_total_bytes: Count | None = None
    disk_percent: Percent | None = None
    disk_total_bytes: Count | None = None
    battery_percent: Percent | None = None
    battery_charging: bool | None = None
    net_sent_bytes: Count | None = None
    net_recv_bytes: Count | None = None
    uptime_seconds: Count | None = None


class HeartbeatOut(HeartbeatIn, Out):
    model_config = ConfigDict(from_attributes=True, extra="ignore")
    received_at: datetime
    evidence: EvidenceClass


class HeartbeatAck(Out):
    heartbeat_interval_seconds: int


class CapabilityIn(In):
    key: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_.]{1,64}$")]
    status: CapabilityStatus
    detail: Annotated[str, StringConstraints(max_length=500)]
    data: dict[str, Any] = {}


class CapabilityReportIn(In):
    os_version: Short | None = None
    agent_version: Annotated[str, StringConstraints(max_length=32)]
    capabilities: Annotated[list[CapabilityIn], Field(max_length=200)]

    @field_validator("capabilities")
    @classmethod
    def _unique(cls, v: list[CapabilityIn]) -> list[CapabilityIn]:
        if len({c.key for c in v}) != len(v):
            raise ValueError("duplicate capability key")
        return v


class CapabilityOut(Out):
    key: str
    status: CapabilityStatus
    evidence: EvidenceClass
    detail: str
    data: dict[str, Any]
    checked_at: datetime


class DeviceOut(Out):
    id: str
    name: str
    platform: Platform
    status: Literal["active", "revoked"]
    # online/delayed/offline are computed from the last signed request, not claimed by the device.
    presence: Literal["online", "delayed", "offline", "never", "revoked"]
    report_interval_seconds: int
    manufacturer: str | None
    model: str | None
    os_version: str | None
    agent_version: str
    key_fingerprint: str
    key_storage: str
    enrolled_at: datetime
    last_seen_at: datetime | None
    capabilities_at: datetime | None
    revoked_at: datetime | None
    latest: HeartbeatOut | None
    capabilities: list[CapabilityOut]


class DeviceRenameIn(In):
    name: Name


class AuditOut(Out):
    seq: int
    at: datetime
    actor_type: str
    actor_label: str
    action: str
    outcome: str
    target_id: str | None
    detail: dict[str, Any]
    ip: str | None


class AuditPage(Out):
    items: list[AuditOut]
    next_before: int | None


class AuditVerification(Out):
    ok: bool
    entries: int
    broken_at: int | None
    reason: str | None


class SystemOut(Out):
    version: str
    listen: str
    tls: bool
    tls_fingerprint: str | None
    database: str
    database_bytes: int | None
    data_dir: str
    heartbeat_interval_seconds: int
    heartbeat_retention_days: int
    session_idle_minutes: int
    session_absolute_hours: int
