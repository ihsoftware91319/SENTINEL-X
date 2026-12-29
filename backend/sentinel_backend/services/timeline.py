"""Everything that was recorded in a period, in the order it happened.

Four sources are read: the findings of the rules, the differences between the lists of a computer,
the audit log, and the times at which reports arrived. Nothing is stored for this, and nothing is
made up: a time in which a device was silent, or of which nothing is kept, is passed on as that.
"""

import json
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from sentinel_core import report as paper
from sentinel_core.kinds import InventoryKind, ThreatLevel
from sentinel_core.report import EntryKind
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__
from ..config import Settings
from ..models import (
    ApprovalRequest,
    AuditLog,
    ConnectionSpan,
    Device,
    DeviceChange,
    DeviceHeartbeat,
    DeviceInventory,
    EventState,
    Incident,
    IncidentEvent,
    IncidentNote,
    Platform,
    SecurityEvent,
)
from ..schemas import DeviceOut, SilenceOut, TimelineEntry, TimelineOut
from . import detection, devices, evidence, inventory
from .history import READ

MAX_ENTRIES = 3000
MAX_SPANS = 20_000
MAX_WAITING = 60
# Shorter gaps are ordinary: one lost report, or a computer that was busy.
SHORTEST_SILENCE = timedelta(minutes=5)

# --- Words ---------------------------------------------------------------------------------

_THING = {
    InventoryKind.SERVICES: "Service", InventoryKind.SOFTWARE: "Program",
    InventoryKind.STARTUP: "Startup entry",
}  # fmt: skip
_FIELD = {
    "start_type": "Starts", "path": "Command", "account": "Account", "command": "Command",
    "user": "Account", "enabled": "Switched on", "version": "Version", "publisher": "Publisher",
    "access": "Access", "name": "Name",
}  # fmt: skip


def _said(value: Any) -> str:
    return {True: "yes", False: "no"}[value] if isinstance(value, bool) else str(value)


def describe_change(c: DeviceChange) -> tuple[str, str]:
    item = c.after or c.before or {}
    thing = _THING.get(c.kind, c.kind)
    if c.kind == InventoryKind.STARTUP and item.get("source") == "task":
        thing = "Scheduled task"
    if c.kind == InventoryKind.PRIVACY:
        thing = f"{str(item.get('resource', 'privacy')).capitalize()} access"
    title = f"{thing} {c.change}: {item.get('display_name') or c.name}"
    if c.before and c.after:
        said = [
            f"{_FIELD.get(f, f)} was {_said(a)}, now {_said(b)}"
            for f in inventory.WATCHED.get(c.kind, ())
            # Null means unreadable, which is not a change.
            if (a := c.before.get(f)) is not None and (b := c.after.get(f)) is not None and a != b
        ]
        return title, ". ".join(said)
    return title, str(item.get("command") or item.get("path") or item.get("publisher") or "")


_VERDICT = {
    EventState.EXPECTED: "Marked as expected", EventState.RESOLVED: "Marked as dealt with",
    EventState.OPEN: "Moved back to review",
}  # fmt: skip
_DECIDED = {
    "action.requested": "Asked for a change", "action.approved": "Approved a change",
    "action.declined": "Declined a change", "action.done": "Changed the firewall",
    "action.failed": "Could not make a change", "incident.started": "Started an incident",
    "incident.closed": "Closed an incident", "incident.reopened": "Reopened an incident",
    "incident.noted": "Added a note to an incident", "intel.turned_on": "Turned on a database",
    "intel.turned_off": "Turned off a database", "analyst.online_on": "Turned on the online AI",
    "analyst.online_off": "Turned off the online AI",
}  # fmt: skip
_SYSTEM = {
    "auth.setup": "The owner account was created", "auth.login": "Sign-in to the dashboard",
    "auth.password_changed": "The dashboard password was changed",
    "auth.password_reset_locally": "The dashboard password was reset on the computer itself",
    "auth.session_ended": "A session of the dashboard was ended",
    "device.enroll": "A device was enrolled", "device.revoked": "A device was revoked",
    "device.deleted": "A device and its data were deleted",
    "home.device_known": "A device on the home network was named",
    "history.deleted": "The connection history was deleted",
    "vault.created": "The vault was made", "vault.opened": "The vault was opened",
    "vault.locked": "The vault was locked", "vault.file_added": "A file was put into the vault",
    "vault.file_taken": "A file was taken out of the vault",
    "vault.file_deleted": "A file in the vault was deleted",
    "vault.password_changed": "The vault password was changed",
    "vault.recovered": "The vault was opened with its recovery code and got a new password",
    "vault.set_aside": "The vault was set aside to start a new one",
    "report.saved": "A security report was saved", "evidence.saved": "An evidence file was saved",
}  # fmt: skip
_READS = [
    *_DECIDED, *_SYSTEM, "event.reviewed", "policy.changed", "history.switched", "list.switched",
    "device.renamed",
]  # fmt: skip


def describe_audit(e: AuditLog) -> tuple[EntryKind, str, str]:
    d, denied = e.detail, e.outcome == "denied"
    if e.action == "event.reviewed":
        return EntryKind.DECIDED, f"{_VERDICT.get(d.get('to'), 'Reviewed')}: {d.get('title')}", ""
    if e.action == "policy.changed":
        word = "on" if d.get("enabled") else "off"
        return EntryKind.DECIDED, f"Turned {word} a policy: {d.get('name')}", ""
    if e.action == "history.switched":
        word = "on" if d.get("enabled") else "off"
        return EntryKind.SYSTEM, f"The connection history was turned {word}", ""
    if e.action == "list.switched":
        word = "on" if d.get("enabled") else "off"
        what = (
            "The list of names looked up" if d.get("list") == "names"
            else "Looking for devices on the home network"
        )  # fmt: skip
        return EntryKind.SYSTEM, f"{what} was turned {word}", ""
    if e.action == "device.renamed":
        return EntryKind.SYSTEM, f"{d.get('from')} was renamed to {d.get('to')}", ""
    if e.action in _DECIDED:
        about = d.get("title") or d.get("name")
        title = _DECIDED[e.action] + (f": {about}" if about else "")
        return EntryKind.DECIDED, title, str(d.get("reason") or "")
    title = _SYSTEM[e.action]
    if denied:
        title = {
            "auth.login": "A sign-in to the dashboard failed",
            "vault.opened": "The vault stayed shut, because the password or code was wrong",
            "device.enroll": "A device was refused, because its code was not accepted",
        }.get(e.action, f"{title} (refused)")
    elif about := (e.actor_label if e.action == "device.enroll" else d.get("name")):
        title += f": {about}"
    return EntryKind.SYSTEM, title, f"By {e.actor_label}" + (f" from {e.ip}" if e.ip else "")


# --- Reading -------------------------------------------------------------------------------


def _devices(db: Session, only: str | None) -> dict[str, Device]:
    """Revoked ones too: what they reported before is still a record."""
    query = select(Device).order_by(Device.enrolled_at)
    return {d.id: d for d in db.scalars(query.where(Device.id == only) if only else query)}


def _audit(db: Session, start: datetime, end: datetime, only: str | None) -> list[AuditLog]:
    query = select(AuditLog).where(
        AuditLog.at >= start, AuditLog.at <= end, AuditLog.action.in_(_READS)
    )
    if only:
        query = query.where(AuditLog.target_id == only)
    return list(db.scalars(query.order_by(AuditLog.seq.desc()).limit(MAX_ENTRIES + 1)))


def silences(
    db: Session, found: Iterable[Device], start: datetime, end: datetime, settings: Settings
) -> list[SilenceOut]:
    """Times without a single report. Why, is not known: a computer that is off looks the same."""
    out = []
    kept = end - timedelta(days=settings.heartbeat_retention_days)
    for d in found:
        limit = timedelta(seconds=settings.report_interval(d.platform) * 3)
        limit = max(limit, SHORTEST_SILENCE)
        last = max(start, kept, d.enrolled_at)
        until = min(end, d.revoked_at) if d.revoked_at else end
        times = db.scalars(
            select(DeviceHeartbeat.received_at)
            .where(
                DeviceHeartbeat.device_id == d.id, DeviceHeartbeat.received_at >= last,
                DeviceHeartbeat.received_at <= until,
            )
            .order_by(DeviceHeartbeat.received_at)
        )  # fmt: skip
        for at in (*times, until):
            if at - last > limit:
                out.append(SilenceOut(device_id=d.id, start=last, end=at))
            last = max(last, at)
    return sorted(out, key=lambda s: s.start)


def read(
    db: Session, settings: Settings, start: datetime, end: datetime, now: datetime,
    only: str | None = None,
) -> TimelineOut:  # fmt: skip
    found = _devices(db, only)
    entries = []
    events = db.scalars(
        select(SecurityEvent)
        .where(
            SecurityEvent.device_id.in_(found), SecurityEvent.first_at >= start,
            SecurityEvent.first_at <= end,
        )
        .order_by(SecurityEvent.first_at.desc())
        .limit(MAX_ENTRIES + 1)
    ).all()  # fmt: skip
    for e in events:
        entries.append(
            TimelineEntry(
                id=f"event-{e.id}", kind=EntryKind.FOUND, at=e.first_at, title=e.title,
                detail=e.reason, device_id=e.device_id, level=e.level, evidence=e.evidence,
                until=e.last_at if e.last_at - e.first_at >= timedelta(minutes=1) else None,
                event_id=e.id, state=e.state,
            )
        )  # fmt: skip
    changes = db.scalars(
        select(DeviceChange)
        .where(DeviceChange.device_id.in_(found), DeviceChange.at >= start, DeviceChange.at <= end)
        .order_by(DeviceChange.at.desc(), DeviceChange.id.desc())
        .limit(MAX_ENTRIES + 1)
    ).all()
    for c in changes:
        title, detail = describe_change(c)
        entries.append(
            TimelineEntry(
                id=f"change-{c.id}", kind=EntryKind.CHANGED, at=c.at, since=c.since, title=title,
                detail=detail, device_id=c.device_id, evidence=c.evidence,
            )
        )  # fmt: skip
    for a in _audit(db, start, end, only):
        kind, title, detail = describe_audit(a)
        entries.append(
            TimelineEntry(
                id=f"audit-{a.seq}", kind=kind, at=a.at, title=title, detail=detail,
                device_id=a.target_id if a.target_id in found else None,
            )
        )  # fmt: skip
    entries.sort(key=lambda e: (e.at, e.id), reverse=True)
    cut = len(entries) > MAX_ENTRIES
    active = [d for d in found.values() if d.status == "active"]
    return TimelineOut(
        start=start, end=end, entries=entries[:MAX_ENTRIES], truncated=cut,
        silences=silences(db, active, start, min(end, now), settings),
        silences_from=now - timedelta(days=settings.heartbeat_retention_days),
    )  # fmt: skip


# --- The report ----------------------------------------------------------------------------


def _data(d: DeviceOut, key: str) -> dict[str, Any]:
    return next((c.data for c in d.capabilities if c.key == key), {})


_PRESENCE = {
    "online": ("Yes", "ok"), "delayed": ("Late", "warn"), "offline": ("No", "unknown"),
    "never": ("Never yet", "unknown"),
}  # fmt: skip


def _node(d: DeviceOut) -> paper.Node:
    said, state = _PRESENCE[d.presence]
    if d.last_seen_at and d.presence == "offline":
        said = f"Last on {paper.moment(d.last_seen_at)}"
    lines = [paper.Line("Reporting", said, state)]
    if d.platform == Platform.WINDOWS:
        lines += paper.protection(_data(d, "defender.status"), _data(d, "firewall.read"))
        watch = _data(d, "files.watch")
        if isinstance(watch.get("on"), bool):
            lines.append(paper.flag("Folders watched for ransomware", watch["on"], "On", "Off"))
    elif d.platform == Platform.ANDROID:
        phone = _data(d, "security.config")
        debugging = phone.get("usb_debugging")
        lines += [
            paper.flag("Screen lock", phone.get("screen_lock"), "Set", "Not set", "bad"),
            paper.flag(
                "Storage", phone.get("storage_encrypted"), "Encrypted", "Not encrypted", "bad"
            ),
            paper.flag(
                "USB debugging", not debugging if isinstance(debugging, bool) else None, "Off", "On"
            ),
        ]
        if isinstance(patch := phone.get("security_patch"), str):
            lines.append(paper.Line("Security patch", patch[:20], "unknown"))
    return paper.Node(d.name, d.os_version or d.platform, lines)


def _uses(
    db: Session, names: dict[str, str], start: datetime, end: datetime
) -> list[tuple[str, str, datetime]]:
    out = []
    for row in db.scalars(
        select(DeviceInventory).where(
            DeviceInventory.device_id.in_(names), DeviceInventory.kind == InventoryKind.PRIVACY
        )
    ):
        for i in row.items:
            at = datetime.fromisoformat(i["last_start"]) if i.get("last_start") else None
            if at and start <= at <= end:
                name = names[row.device_id]
                out.append((f"used the {i['resource']} of {name}", str(i["name"]), at))
    return out


def write(
    db: Session, settings: Settings, start: datetime, end: datetime, only: str | None = None
) -> str:
    """The report of a period that ends now, as one HTML file."""
    told = read(db, settings, start, end, end, only)
    every = _devices(db, None)
    active = [d for d in every.values() if d.status == "active" and only in (None, d.id)]
    described = devices.describe(db, active, settings)
    names = {d.id: d.name for d in every.values()}
    order = list(ThreatLevel)
    waiting = db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.device_id.in_([d.id for d in active]),
            SecurityEvent.state == EventState.OPEN,
        )
    ).all()
    waiting = sorted(waiting, key=lambda e: (order.index(ThreatLevel(e.level)), -e.id))
    limits = [
        "A change is seen when two lists of a computer differ. One that was made and undone in "
        "between is not in here.",
        "A finding stands at the time when it was first seen, even if it is still there.",
    ]
    if told.truncated:
        limits.insert(0, f"More than {MAX_ENTRIES} things were recorded. The oldest are missing.")
    if len(waiting) > MAX_WAITING:
        limits.insert(
            0, f"{len(waiting) - MAX_WAITING} more findings wait for you in the Threat Center."
        )
    limits += [
        f"{d.name} was added on {paper.moment(d.enrolled_at)}. Nothing is known from before."
        for d in active if d.enrolled_at > start
    ]  # fmt: skip
    if any(d.platform == Platform.ANDROID for d in active):
        limits.append("A phone sends its findings, but no list of what changed on it.")
    checked = db.scalar(
        select(DeviceInventory.device_id)
        .where(
            DeviceInventory.device_id.in_([d.id for d in active]),
            DeviceInventory.collected_at.is_not(None),
        )
        .limit(1)
    ) or any("checked_at" in _data(d, "guard.local") for d in described)
    return paper.render(
        paper.Report(
            start=start, end=end, made_by=f"the SENTINEL X dashboard {__version__}",
            nodes=[_node(d) for d in described],
            waiting=[
                paper.Waiting(
                    title=e.title, level=e.level, evidence=e.evidence, device=names[e.device_id],
                    first_at=e.first_at, last_at=e.last_at, reason=e.reason, action=e.action,
                    facts=[(f["label"], f["value"]) for f in e.facts],
                )
                for e in waiting[:MAX_WAITING]
            ],
            entries=[
                paper.Entry(
                    at=e.at, kind=e.kind, title=e.title, detail=e.detail, level=e.level,
                    device=names.get(e.device_id or "", ""), evidence=e.evidence, since=e.since,
                )
                for e in told.entries
            ],
            uses=_uses(db, {d.id: d.name for d in active}, start, end),
            silences=[
                paper.Silence(names[s.device_id], s.start, s.end) for s in told.silences
            ],
            silences_from=told.silences_from, gaps=evidence.gaps(db, described), limits=limits,
            checked=bool(checked),
        )
    )  # fmt: skip


# --- The evidence file ---------------------------------------------------------------------


def _row(row: Any) -> dict[str, Any]:
    return {
        c.key: v.isoformat() if isinstance(v := getattr(row, c.key), datetime) else v
        for c in row.__table__.columns
    }


def bundle(
    db: Session, settings: Settings, start: datetime, end: datetime, now: datetime,
    only: str | None = None,
) -> str:  # fmt: skip
    """The records of a period as they are stored, without a word of interpretation."""
    told = read(db, settings, start, end, now, only)
    found = _devices(db, only)

    def rows(model: Any, *where: Any) -> list[dict[str, Any]]:
        query = select(model).where(model.device_id.in_(found), *where)
        return [_row(r) for r in db.scalars(query.order_by(model.id))]

    events = db.scalars(
        select(SecurityEvent)
        .where(
            SecurityEvent.device_id.in_(found), SecurityEvent.first_at <= end,
            SecurityEvent.last_at >= start,
        )
        .order_by(SecurityEvent.id)
    ).all()  # fmt: skip
    described = detection.describe(db, list(events))
    ids = {e.incident_id for e in described if e.incident_id}
    members = defaultdict(list)
    for m in db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id.in_(ids))):
        members[m.incident_id].append(m.event_id)
    notes = defaultdict(list)
    for n in db.scalars(select(IncidentNote).where(IncidentNote.incident_id.in_(ids))):
        notes[n.incident_id].append(_row(n))
    spans = db.scalars(
        select(ConnectionSpan)
        .where(
            ConnectionSpan.device_id.in_(found), ConnectionSpan.first_at <= end,
            ConnectionSpan.last_at >= start,
        )
        .order_by(ConnectionSpan.last_at.desc())
        .limit(MAX_SPANS + 1)
    ).all()  # fmt: skip
    log = select(AuditLog).where(AuditLog.at >= start, AuditLog.at <= end)
    if only:
        log = log.where(AuditLog.target_id == only)
    hidden = {"public_key", "owner_id"}
    body = {
        "format": "sentinel-x-evidence", "version": 1, "made_at": now.isoformat(),
        "made_by": f"SENTINEL X {__version__}", "from": start.isoformat(), "to": end.isoformat(),
        "about": [
            "All times are UTC. Times of findings come from the device, all others from the "
            "computer that runs the dashboard.",
            f"Connections are kept for {settings.connection_retention_days} days, reports for "
            f"{settings.heartbeat_retention_days} days, and the rest for "
            f"{settings.event_retention_days} days. What is older is missing here.",
            "A silent device is not proof of anything. It may have been switched off.",
        ],
        "devices": [
            {k: v for k, v in _row(d).items() if k not in hidden} for d in found.values()
        ],
        "events": [e.model_dump(mode="json", exclude={"offers"}) for e in described],
        "incidents": [
            {**_row(i), "events": members[i.id], "notes": notes[i.id]}
            for i in db.scalars(select(Incident).where(Incident.id.in_(ids)).order_by(Incident.id))
        ],
        "changes": rows(DeviceChange, DeviceChange.at >= start, DeviceChange.at <= end),
        "firewall_requests": rows(
            ApprovalRequest, ApprovalRequest.requested_at >= start,
            ApprovalRequest.requested_at <= end,
        ),
        "connections": [_row(s) for s in reversed(spans[:MAX_SPANS]) if s.address != READ],
        "connections_read": [_row(s) for s in reversed(spans[:MAX_SPANS]) if s.address == READ],
        "connections_truncated": len(spans) > MAX_SPANS,
        "silences": [s.model_dump(mode="json") for s in told.silences],
        "audit_log": [_row(a) for a in db.scalars(log.order_by(AuditLog.seq))],
    }  # fmt: skip
    return json.dumps(body, indent=1, ensure_ascii=False) + "\n"
