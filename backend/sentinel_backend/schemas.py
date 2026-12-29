"""Request and response bodies."""

import re
from datetime import datetime
from typing import Annotated, Any, Generic, Literal, Self, TypeVar

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    StringConstraints,
    field_validator,
    model_validator,
)
from sentinel_core.report import EntryKind
from sentinel_core.rules import public_address

from .models import (
    ActionKind,
    AnswerState,
    CapabilityStatus,
    EventState,
    EvidenceClass,
    InventoryKind,
    Platform,
    ThreatLevel,
    Verdict,
)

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


Code = Annotated[str, StringConstraints(strip_whitespace=True, min_length=6, max_length=20)]


class LoginIn(In):
    username: Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)]
    password: Password
    # Only with the second step on: from the app, or a spare one.
    code: Code | None = None


class SecondStepOut(Out):
    enabled: bool
    spare_codes_left: int


class SecondStepStartOut(Out):
    """Not on yet. It is once a code from the app proves that the app has the secret."""

    secret: str
    link: str


class CodeIn(In):
    code: Code


class SpareCodesOut(Out):
    spare_codes: list[str]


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
    server_key: str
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
    # Whether to ask for approved changes.
    actions_waiting: bool
    server_key: str
    # Private lists the owner switched on. The agent reads no other private list.
    optional_lists: list[InventoryKind]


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


Key = Annotated[str, StringConstraints(min_length=1, max_length=700)]
Label = Annotated[str, StringConstraints(max_length=200)]
Line = Annotated[str, StringConstraints(max_length=500)]
Port = Annotated[int, Field(ge=0, le=65535)]


class Item(In):
    key: Key


class ProcessItem(Item):
    name: Label
    pid: Count
    path: Line | None
    user: Label | None
    started_at: datetime | None
    memory_bytes: Count | None


class ConnectionItem(Item):
    protocol: Literal["tcp", "udp"]
    local_address: Label
    local_port: Port
    remote_address: Label | None
    remote_port: Port | None
    state: Label | None
    pid: Count | None
    process: Label | None


class ServiceItem(Item):
    name: Label
    display_name: Label | None
    state: Label | None
    start_type: Label | None
    path: Line | None
    account: Label | None


class StartupItem(Item):
    name: Label
    source: Literal["run", "task"]
    location: Line | None
    command: Line | None
    user: Label | None
    # Null when Windows does not say.
    enabled: bool | None


class SoftwareItem(Item):
    name: Label
    version: Label | None
    publisher: Label | None


class SecurityLogItem(Item):
    """Events of one sort in the last 24 hours, counted together."""

    event: Literal[
        "signin", "signin_failed", "account_created", "account_locked", "admin_added", "log_cleared"
    ]
    # Null for a failed sign-in to an account that does not exist: people type passwords there.
    account: Label | None
    # Address of the other device. Null means this computer.
    source: Label | None
    method: Literal["console", "unlock", "network", "remote_desktop", "other"] | None
    count: Annotated[int, Field(ge=1, lt=2**31)]
    first_at: AwareDatetime
    last_at: AwareDatetime


class DefenderItem(Item):
    """Something Microsoft Defender detected in the last 30 days."""

    name: Label
    severity: Literal["low", "moderate", "high", "unknown"]
    # "found" when Defender does not say what became of it.
    outcome: Literal["stopped", "failed", "allowed", "found"]
    executed: bool | None
    # The first file, and how many there were.
    path: Line | None
    files: Count
    first_at: AwareDatetime
    last_at: AwareDatetime


class FirewallItem(Item):
    """One rule of Windows Defender Firewall."""

    name: Label
    direction: Literal["in", "out"]
    action: Literal["allow", "block"]
    enabled: bool
    # Null means the rule applies to any.
    program: Line | None
    service: Label | None
    protocol: Label | None
    local_ports: Label | None
    remote_ports: Label | None
    remote_addresses: Line | None
    profiles: Label
    group: Label | None
    # The approved change that made this rule. Null for every rule SENTINEL X did not make.
    action_id: Annotated[str, StringConstraints(pattern=r"^[0-9a-f-]{36}$")] | None


class PrivacyItem(Item):
    """A Windows privacy switch, or a program in Windows' record of who used what."""

    resource: Literal["camera", "microphone", "location"]
    entry: Literal["switch", "store", "desktop"]
    name: Label
    path: Line | None
    # Null when Windows has no answer of its own for this program.
    access: Literal["allowed", "denied", "ask"] | None
    last_start: AwareDatetime | None
    # Null while it is in use, and when Windows never learned of the end.
    last_stop: AwareDatetime | None
    in_use: bool
    # Null for programs that were in the record before the agent first read it.
    first_use_at: AwareDatetime | None


class NameItem(Item):
    """A name this computer looked up, as long as Windows remembers it."""

    name: Label
    exists: bool
    addresses: Line | None


class NeighborItem(Item):
    """A device that answered on the home network."""

    mac: Annotated[str, StringConstraints(pattern=r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")]
    address: IPvAnyAddress
    name: Label | None
    router: bool
    made_up: bool
    network: Annotated[str, StringConstraints(min_length=1, max_length=200)]


class HardwareItem(Item):
    group: Literal["processor", "memory", "graphics", "disk", "network", "system", "security"]
    name: Label
    value: Line
    # Null when it is neither.
    good: bool | None


KindT = TypeVar("KindT")
ItemT = TypeVar("ItemT", bound=Item)


class _InventoryIn(In, Generic[KindT, ItemT]):
    kind: KindT
    status: CapabilityStatus
    detail: Annotated[str, StringConstraints(max_length=500)]
    scope: Literal["admin", "user", "none"]
    truncated: bool
    items: Annotated[list[ItemT], Field(max_length=3000)]

    @property
    def collected(self) -> bool:
        return self.status in (CapabilityStatus.AVAILABLE, CapabilityStatus.LIMITED)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if not self.collected and self.items:
            raise ValueError("a failed list cannot have items")
        if len({i.key for i in self.items}) != len(self.items):
            raise ValueError("duplicate item key")
        return self


InventoryIn = Annotated[
    _InventoryIn[Literal[InventoryKind.PROCESSES], ProcessItem]
    | _InventoryIn[Literal[InventoryKind.CONNECTIONS], ConnectionItem]
    | _InventoryIn[Literal[InventoryKind.SERVICES], ServiceItem]
    | _InventoryIn[Literal[InventoryKind.STARTUP], StartupItem]
    | _InventoryIn[Literal[InventoryKind.SOFTWARE], SoftwareItem]
    | _InventoryIn[Literal[InventoryKind.SECURITY_LOG], SecurityLogItem]
    | _InventoryIn[Literal[InventoryKind.DEFENDER], DefenderItem]
    | _InventoryIn[Literal[InventoryKind.FIREWALL], FirewallItem]
    | _InventoryIn[Literal[InventoryKind.PRIVACY], PrivacyItem]
    | _InventoryIn[Literal[InventoryKind.NAMES], NameItem]
    | _InventoryIn[Literal[InventoryKind.NEIGHBORS], NeighborItem]
    | _InventoryIn[Literal[InventoryKind.HARDWARE], HardwareItem],
    Field(discriminator="kind"),
]


class InventoryOut(Out):
    kind: InventoryKind
    status: CapabilityStatus
    detail: str
    checked_at: datetime
    evidence: EvidenceClass
    collected_at: datetime | None
    truncated: bool
    items: list[dict[str, Any]]


class ChangeOut(Out):
    id: int
    kind: InventoryKind
    since: datetime
    at: datetime
    evidence: EvidenceClass
    change: Literal["added", "removed", "changed"]
    name: str
    before: dict[str, Any] | None
    after: dict[str, Any] | None


class ChangePage(Out):
    items: list[ChangeOut]
    next_before: int | None


class ConnectionSpanOut(Out):
    program: str | None
    address: str
    first_at: datetime
    last_at: datetime


class ConnectionHistoryOut(Out):
    # Times in which lists arrived. Outside of them nothing is known.
    read: list[tuple[datetime, datetime]]
    spans: list[ConnectionSpanOut]
    # More exist than are sent. The newest are kept.
    truncated: bool


class HistoryState(Out):
    enabled: bool
    entries: int
    oldest_at: datetime | None
    kept_days: int


class HistoryIn(In):
    enabled: bool


class Fact(Out):
    label: str
    value: str


class IntelAnswerOut(Out):
    service: str
    address: str
    verdict: Verdict
    evidence: EvidenceClass
    summary: str
    checked_at: datetime


Subject = Annotated[str, StringConstraints(pattern=r"^(file|address|account|app):", max_length=500)]


class FactIn(In):
    label: Annotated[str, StringConstraints(max_length=100)]
    value: Annotated[str, StringConstraints(max_length=2500)]


class FoundIn(In):
    """An event the computer found with the same rules and kept until it could report it."""

    fingerprint: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    # Not limited to rules known here, because the agent may be the newer one.
    rule: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_.]{1,48}$")]
    level: ThreatLevel
    evidence: Literal[EvidenceClass.REAL_OBSERVATION, EvidenceClass.INFERRED]
    title: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    reason: Annotated[str, StringConstraints(max_length=1000)]
    action: Annotated[str, StringConstraints(max_length=1000)]
    facts: Annotated[list[FactIn], Field(max_length=20)]
    seen: Annotated[list[Line], Field(max_length=20)]
    subjects: Annotated[
        list[
            Annotated[
                str, StringConstraints(pattern=r"^(file|address|account|app):", max_length=500)
            ]
        ],
        Field(max_length=20),
    ]
    first_at: AwareDatetime
    last_at: AwareDatetime
    noticed_at: AwareDatetime

    @field_validator("subjects")
    @classmethod
    def _addresses(cls, v: list[str]) -> list[str]:
        for s in v:
            kind, _, value = s.partition(":")
            if kind == "address" and public_address(value) != value:
                raise ValueError("not a public address")
        return v

    @model_validator(mode="after")
    def _plausible(self) -> Self:
        # The backend alone asks threat databases, so no computer can speak for them.
        if self.rule.startswith("intel."):
            raise ValueError("this rule runs only in the backend")
        if self.level == ThreatLevel.MALICIOUS and not self.rule.startswith("defender."):
            raise ValueError("rules about behaviour cannot say malicious")
        return self


class FoundReportIn(In):
    events: Annotated[list[FoundIn], Field(max_length=50)]


class SignedVerdicts(Out):
    """`payload` is JSON text: the owner's verdicts on this computer's events."""

    payload: str
    signature: str


class BlockAddress(In):
    kind: Literal[ActionKind.BLOCK_ADDRESS]
    address: Annotated[str, StringConstraints(strip_whitespace=True, max_length=60)]


class BlockPort(In):
    kind: Literal[ActionKind.BLOCK_PORT]
    port: Annotated[int, Field(ge=1, le=65535)]
    protocol: Literal["tcp", "udp"]


class BlockProgram(In):
    kind: Literal[ActionKind.BLOCK_PROGRAM]
    path: Annotated[str, StringConstraints(strip_whitespace=True, max_length=400)]

    @field_validator("path")
    @classmethod
    def _full_path(cls, v: str) -> str:
        # People paste paths the way "Copy as path" gives them.
        v = v.strip('"')
        plain = re.fullmatch(r"[A-Za-z]:\\[^\"*?<>|:%/\x00-\x1f]+\.exe", v, re.IGNORECASE)
        if not plain or any(part.strip(". ") == "" for part in v[3:].split("\\")):
            raise ValueError(r"give the full path of a program, such as C:\Games\game.exe")
        return v


class FirewallOn(In):
    kind: Literal[ActionKind.FIREWALL_ON]
    profile: Literal["Domain", "Private", "Public"]


class CutInternet(In):
    kind: Literal[ActionKind.CUT_INTERNET]


# UNBLOCK is missing on purpose: it exists only as the undo of an earlier block.
Change = Annotated[
    BlockAddress | BlockPort | BlockProgram | FirewallOn | CutInternet,
    Field(discriminator="kind"),
]


class ActionIn(In):
    device_id: Annotated[str, StringConstraints(max_length=36)]
    change: Change
    # The event that led to it, if any.
    event_id: int | None = None


class ActionOut(Out):
    id: str
    device_id: str
    kind: ActionKind
    target: dict[str, Any]
    title: str
    # What will be different, and what could stop working.
    effects: list[str]
    origin: Literal["owner", "policy"]
    reason: str | None
    # As stored, plus two that follow from the time: expired was never carried out, and
    # unconfirmed was handed over without an answer.
    state: Literal[
        "waiting", "approved", "sent", "done", "failed", "declined", "undone",
        "expired", "unconfirmed",
    ]  # fmt: skip
    requested_at: datetime
    expires_at: datetime
    decided_at: datetime | None
    decided_by: str | None
    finished_at: datetime | None
    result: str | None
    # Whether the newest list of Windows' own rules contains it. Null when that is not known.
    present: bool | None
    can_undo: bool


class ActionsOut(Out):
    waiting: list[ActionOut]
    blocks: list[ActionOut]
    history: list[ActionOut]


class SignedAction(Out):
    id: str
    # The exact text that is signed, so both sides check the same bytes.
    payload: str
    signature: str


class ActionResultIn(In):
    ok: bool
    detail: Annotated[str, StringConstraints(max_length=500)]


class PolicyOut(Out):
    id: str
    name: str
    about: str
    enabled: bool
    # True when it makes changes by itself, so that turning it on takes the password.
    automatic: bool


class PolicyIn(In):
    enabled: bool
    password: Password | None = None


class LeakIn(In):
    """The first 5 of 40 characters of a password's SHA-1 fingerprint, made in the browser."""

    prefix: Annotated[str, StringConstraints(pattern=r"^[0-9A-F]{5}$")]


class LeakOut(Out):
    """Every leaked fingerprint with that beginning: the rest of it, and how often it leaked."""

    found: dict[str, int]


class ChangeOffer(Out):
    """A change the owner could ask for because of an event."""

    title: str
    change: Change


class EventOut(Out):
    id: int
    device_id: str
    rule: str
    level: ThreatLevel
    evidence: EvidenceClass
    title: str
    reason: str
    action: str
    facts: list[Fact]
    seen: list[str]
    first_at: datetime
    last_at: datetime
    noticed_at: datetime
    state: EventState
    reviewed_at: datetime | None
    incident_id: int | None
    # What threat databases say about the addresses in this event, if they were asked.
    intel: list[IntelAnswerOut]
    offers: list[ChangeOffer]


class EventPage(Out):
    items: list[EventOut]
    next_before: int | None


class EventReviewIn(In):
    state: EventState


class RuleOut(Out):
    id: str
    name: str
    kinds: list[InventoryKind]


class CoverageOut(Out):
    """Whether the rules had anything to read. No events means little without this."""

    device_id: str
    kind: InventoryKind
    # Null means the device never sent this list.
    status: CapabilityStatus | None
    detail: str | None
    collected_at: datetime | None


class NoteOut(Out):
    id: int
    at: datetime
    author: str
    text: str


class IncidentOut(Out):
    id: int
    device_id: str
    origin: Literal["rule", "owner"]
    opened_at: datetime
    # Open while any of its events is.
    open: bool
    title: str
    level: ThreatLevel
    # What the events have in common, such as "file:\\users\\public\\x.exe".
    shared: list[str]
    events: list[EventOut]
    notes: list[NoteOut]


class IncidentPage(Out):
    items: list[IncidentOut]
    next_before: int | None


class IncidentCloseIn(In):
    state: Literal[EventState.EXPECTED, EventState.RESOLVED]


class NoteIn(In):
    text: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


class IntelServiceOut(Out):
    id: str
    name: str
    about: str
    key_url: str
    enabled: bool
    every_address: bool
    used_today: int
    daily_limit: int
    last_ok_at: datetime | None
    problem: str | None
    paused_until: datetime | None


class IntelServiceIn(In):
    # Printable characters only, because it is sent as an HTTP header. Omit it to keep the old one.
    key: (
        Annotated[
            str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9_.=+/-]{16,256}$")
        ]
        | None
    ) = None
    every_address: bool = False


class IntelCheckIn(In):
    address: Annotated[str, StringConstraints(strip_whitespace=True, max_length=60)]


class IntelCheckOut(Out):
    answers: list[IntelAnswerOut]
    problems: list[str]


class DetectionOut(Out):
    open: dict[ThreatLevel, int]
    open_incidents: int
    rules: list[RuleOut]
    coverage: list[CoverageOut]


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


class AskIn(In):
    subject: Literal["question", "event", "incident", "report"]
    # For a report, how many days it covers.
    subject_id: Annotated[int, Field(ge=1, lt=2**31)] | None = None
    question: (
        Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]
        | None
    ) = None
    model: Annotated[str, StringConstraints(min_length=1, max_length=200)] | None = None

    @model_validator(mode="after")
    def _matching(self) -> Self:
        wants_id = self.subject != "question"
        if (self.subject_id is not None) != wants_id or (self.question is not None) == wants_id:
            raise ValueError("send a question, or the id of an event or incident")
        if self.subject == "report" and self.subject_id not in (7, 30):
            raise ValueError("a report covers 7 or 30 days")
        return self


class RecordOut(Out):
    """One record as the AI got it."""

    id: str
    kind: Literal["event", "intel", "device", "change", "item", "incident", "note", "count",
                  "history"]  # fmt: skip
    text: str
    # Null for a note, which is the owner's own word.
    evidence: EvidenceClass | None
    device_id: str | None
    at: datetime | None
    level: ThreatLevel | None
    # It contains words that look like an order to an AI.
    odd: bool


class StatementOut(Out):
    text: str
    evidence: list[str]


class StepOut(Out):
    id: str
    text: str
    href: str | None
    evidence: list[str]


class ResultOut(Out):
    summary: StatementOut | None
    statements: list[StatementOut]
    unknown: list[str]
    steps: list[StepOut]
    # Statements that were left out because the records did not support them.
    dropped: int


class AnswerOut(Out):
    id: int
    asked_at: datetime
    asked_by: str
    subject: Literal["question", "event", "incident", "report"]
    subject_id: int | None
    title: str
    model: str
    # The company the records were sent to. Null when the model ran on this computer.
    sent_to: str | None
    state: AnswerState
    # The model has read the records and writes now.
    writing: bool
    problem: str | None
    records: list[RecordOut]
    gaps: list[str]
    left_out: int
    result: ResultOut | None
    finished_at: datetime | None


class ModelOut(Out):
    name: str
    size_bytes: int


class OnlineIn(In):
    # Printable characters only, because it is sent as an HTTP header.
    key: Annotated[
        str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9_.=+/-]{16,256}$")
    ]


class OnlineOut(Out):
    """The AI on the internet. Its key is never part of this, not even in part."""

    name: str
    model: str
    key_url: str
    enabled: bool
    last_ok_at: datetime | None
    problem: str | None


class PreviewOut(Out):
    """What one question would send. Nothing has been sent yet."""

    token: str
    sent_to: str
    model: str
    title: str
    # As they would be sent, with private names already replaced.
    records: list[RecordOut]
    # The question as it would be sent.
    question: str | None
    replaced: int
    left_out: int
    # The whole request, byte for byte. Only the key is added, as a header.
    body: str
    expires_at: datetime


class AnalystOut(Out):
    state: Literal["ready", "no_model", "not_running"]
    problem: str | None
    models: list[ModelOut]
    default_model: str | None
    remote_models: int
    suggested: str
    smaller: str
    minutes: int
    online: OnlineOut


class TimelineEntry(Out):
    """One recorded thing. The id says which record it is, such as event-12 or audit-40."""

    id: str
    kind: EntryKind
    at: datetime
    # Only for changes: it happened after this and no later than `at`.
    since: datetime | None = None
    # Only for findings: seen again until then.
    until: datetime | None = None
    title: str
    detail: str
    device_id: str | None = None
    level: ThreatLevel | None = None
    # Null for what SENTINEL X wrote about itself in its audit log.
    evidence: EvidenceClass | None = None
    event_id: int | None = None
    state: EventState | None = None


class SilenceOut(Out):
    device_id: str
    start: datetime
    end: datetime


class TimelineOut(Out):
    start: datetime
    end: datetime
    # Newest first.
    entries: list[TimelineEntry]
    truncated: bool
    silences: list[SilenceOut]
    # Reports are kept for some days only. Before this, nobody knows whether a device was silent.
    silences_from: datetime


class SearchIn(In):
    text: Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=200)]


class SearchHit(Out):
    kind: Literal["found", "note", "item", "changed", "connected", "decided", "log"]
    # Of the record it comes from. For a note, the incident.
    id: str
    title: str
    detail: str
    at: datetime | None
    device_id: str | None = None
    level: ThreatLevel | None = None
    evidence: EvidenceClass | None = None
    # Which list it is in, for things and changes.
    list: InventoryKind | None = None
    # How many records look the same.
    count: int = 1


class SearchGroup(Out):
    kind: Literal["found", "note", "item", "changed", "connected", "decided", "log"]
    total: int
    # The newest ones.
    hits: list[SearchHit]


class SearchOut(Out):
    groups: list[SearchGroup]
    # More is recorded than was looked at.
    truncated: bool


class Notice(Out):
    id: str
    kind: Literal["found", "decision", "failed", "silent", "sign_in", "arrived"]
    at: datetime
    title: str
    detail: str
    device_id: str | None = None
    level: ThreatLevel | None = None
    event_id: int | None = None
    new: bool = False


class NoticesOut(Out):
    items: list[Notice]
    new: int
    # Send this back to say that you have seen them.
    as_of: datetime


class SeenIn(In):
    as_of: AwareDatetime


class DiagnosticCheck(Out):
    name: str
    state: Literal["ok", "warn", "bad", "unknown"]
    text: str
    # What to do, if something is wrong.
    advice: str = ""


class DeviceDiagnostics(Out):
    device_id: str
    checks: list[DiagnosticCheck]


class DiagnosticsOut(Out):
    at: datetime
    server: list[DiagnosticCheck]
    devices: list[DeviceDiagnostics]


class PeriodIn(In):
    start: AwareDatetime
    end: AwareDatetime
    device_id: Annotated[str, Field(max_length=36)] | None = None

    @model_validator(mode="after")
    def _in_order(self) -> Self:
        if self.end <= self.start:
            raise ValueError("The end must be after the start")
        return self


class ReportIn(In):
    days: Literal[1, 7, 30, 90]
    device_id: Annotated[str, Field(max_length=36)] | None = None


class ReportOut(Out):
    html: str


class SavedFileOut(Out):
    """A file for the owner. Only its fingerprint is kept, in the audit log."""

    name: str
    content: str
    sha256: str


class FileCheckIn(In):
    sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class FileCheckOut(Out):
    known: bool
    kind: Literal["report", "evidence"] | None = None
    made_at: datetime | None = None
    start: datetime | None = None
    end: datetime | None = None
    # False when the audit log itself was tampered with. Then its word counts for nothing.
    log_intact: bool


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
    # Where phones connect, and the certificate they must see there. Null when that is off.
    phone_address: str | None
    phone_fingerprint: str | None
    # Why phones cannot connect although they should.
    phone_problem: str | None
    database: str
    database_bytes: int | None
    data_dir: str
    heartbeat_interval_seconds: int
    heartbeat_retention_days: int
    change_retention_days: int
    event_retention_days: int
    session_idle_minutes: int
    session_absolute_hours: int


# --- Network -------------------------------------------------------------------------------


class TrafficHour(Out):
    at: datetime
    received: int
    sent: int


class TrafficOut(Out):
    since: datetime
    # False means no report in this period had the counters.
    measured: bool
    restarts: int
    # Moved while no report came, so it is not known in which hour.
    unplaced_received: int
    unplaced_sent: int
    hours: list[TrafficHour]


class OptionIn(In):
    enabled: bool


class OptionsOut(Out):
    names: bool
    neighbors: bool


class HomeDeviceIn(In):
    label: Name


class HomeDeviceOut(Out):
    id: int
    network: str
    mac: str
    address: str
    name: str | None
    label: str | None
    router: bool
    made_up: bool
    state: Literal["first", "new", "known"]
    first_at: datetime
    last_at: datetime


class HomeNetworkOut(Out):
    items: list[HomeDeviceOut]


# --- Vault ---------------------------------------------------------------------------------


class VaultCreateIn(In):
    password: NewPassword


class VaultUnlockIn(In):
    password: Password


class VaultPasswordIn(In):
    # The vault password, or the recovery code.
    secret: Password
    recovery: bool = False
    new_password: NewPassword


class VaultCodeOut(Out):
    """Shown once. It is stored nowhere."""

    recovery_code: str


class VaultItemOut(Out):
    id: str
    # Null when the description is damaged.
    name: str | None
    size: int | None
    added_at: datetime | None
    damaged: bool


class VaultOut(Out):
    state: Literal["none", "locked", "open"]
    folder: str
    max_bytes: int
    # Only while it is open.
    items: list[VaultItemOut] = []
    locks_at: datetime | None = None
