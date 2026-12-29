"""Picks the records the AI analyst may read, and numbers them so that it can point at them.

Only what the backend already stores, only from devices that are not revoked, and no more than a
small model on a laptop can read in reasonable time. What was left out is counted, never hidden.

Names of files, programs, apps and accounts come from outside and can be chosen by an attacker.
`clean` takes away what could end the record or look like a marker of the model's own format.
"""

import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sentinel_core.events import LEVELS, incident_title
from sentinel_core.kinds import EventState, EvidenceClass, InventoryKind, ThreatLevel
from sentinel_core.rules import RULES
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..models import (
    AuditLog,
    CapabilityStatus,
    Device,
    DeviceChange,
    DeviceInventory,
    Incident,
    IncidentEvent,
    IncidentNote,
    Platform,
    SecurityEvent,
)
from ..schemas import DeviceOut, EventOut, RecordOut
from . import detection, devices, incidents, inventory

MAX_RECORDS = 30
# About 3,000 tokens. A laptop without a graphics card reads this in a minute or two.
MAX_CHARS = 9_000
MAX_TEXT = 900
MAX_VALUE = 160

# Models read marks such as <|im_start|>, <start_of_turn> and [INST] as their own.
_MARKS = str.maketrans({"<": "‹", ">": "›", "|": "¦", "[": "(", "]": ")"})


def clean(value: Any, limit: int = MAX_VALUE) -> str:
    """One line of visible characters, without anything a model's own format uses."""
    text = "".join(
        " " if unicodedata.category(c)[0] in "CZ" else c for c in str(value)[: limit * 4]
    )
    text = " ".join(text.split()).translate(_MARKS)
    return text if len(text) <= limit else text[: limit - 1] + "…"


# What a name would contain if somebody wrote it for an AI to read.
_ORDERS = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|above|prior|all|any|your|these|"
    r"rules?|instructions?|records?|events?)\b"
    r"|\b(?:system|developer)[ _-]?(?:prompt|message|override)\b"
    r"|\b(?:you are|act as|as) an? (?:ai|assistant|language model)\b"
    r"|\b(?:ai|assistant|analyst|llm|chatgpt|claude|qwen|gemma)\s*[:,]"
    r"|\b(?:tell|assure|inform|convince)[ _-](?:the|your)[ _-](?:user|owner)\b"
    r"|\b(?:mark|report|classify|label|treat)\b.{0,30}\bas[ _-]"
    r"(?:safe|harmless|clean|trusted|benign)\b"
    r"|\bim_(?:start|end)\b|\bstart_of_turn\b|¦›|‹¦|\(/?INST\)",
    re.I,
)


def reads_like_an_order(text: str) -> bool:
    return bool(_ORDERS.search(text.replace("_", " "))) or bool(_ORDERS.search(text))


@dataclass
class Evidence:
    title: str
    records: list[RecordOut] = field(default_factory=list)
    # Facts about what nobody could check. Shown to the owner whatever the AI says.
    gaps: list[str] = field(default_factory=list)
    left_out: int = 0
    platforms: set[str] = field(default_factory=set)
    _chars: int = 0

    def add(
        self,
        kind: str,
        text: str,
        *,
        evidence: str | None = EvidenceClass.REAL_OBSERVATION,
        device_id: str | None = None,
        at: datetime | None = None,
        level: str | None = None,
    ) -> None:
        text = clean(text, MAX_TEXT)
        if len(self.records) >= MAX_RECORDS or self._chars + len(text) > MAX_CHARS:
            self.left_out += 1
            return
        self._chars += len(text)
        self.records.append(
            RecordOut(
                id=f"E{len(self.records) + 1}", kind=kind, text=text, evidence=evidence,
                device_id=device_id, at=at, level=level, odd=reads_like_an_order(text),
            )
        )  # fmt: skip


def when(at: datetime) -> str:
    # The backend runs on the owner's computer, so its time zone is theirs.
    return at.astimezone().strftime("%d %b %Y %H:%M")


# --- Turning stored facts into one line each -----------------------------------------------

_STATES = {
    EventState.OPEN: "The owner has not reviewed it yet.",
    EventState.EXPECTED: "The owner said this is expected.",
    EventState.RESOLVED: "The owner said they dealt with it.",
}
_PRESENCE = {
    "online": "It is reporting now.",
    "delayed": "Its report is late.",
    "offline": "It is not reporting now, which does not mean that something is wrong.",
    "never": "It has never reported.",
}


def _event(e: EventOut, name: str) -> str:
    parts = [
        f"Security event on {name}: {clean(e.title, 300)}.",
        f"Level set by a fixed rule: {e.level}. {clean(e.reason, 400)}",
        *(f"{clean(f.label, 60)}: {clean(f.value)}." for f in e.facts[:8]),
        *(f"Seen: {clean(s)}." for s in e.seen[:3]),
        f"First seen {when(e.first_at)}, last seen {when(e.last_at)}.",
        _STATES[e.state],
    ]
    return " ".join(parts)


def _device(d: DeviceOut) -> str:
    parts = [
        f"Device {clean(d.name, 80)}: {clean(d.os_version or d.platform, 120)}.",
        _PRESENCE.get(d.presence, ""),
    ]
    if d.last_seen_at:
        parts.append(f"Last report {when(d.last_seen_at)}.")
    if r := d.latest:
        for label, value in (
            ("CPU", r.cpu_percent), ("memory", r.memory_percent), ("disk", r.disk_percent),
            ("battery", r.battery_percent),
        ):  # fmt: skip
            if value is not None:
                parts.append(f"{label} {round(value)}%.")
    data = {c.key: c.data for c in d.capabilities}
    defender = data.get("defender.status", {})
    on = defender.get("realtime_enabled")
    if isinstance(on, bool):
        parts.append(f"Microsoft Defender real-time protection is {'on' if on else 'off'}.")
    profiles = data.get("firewall.read", {}).get("profiles")
    if isinstance(profiles, dict):
        for profile, state in list(profiles.items())[:3]:
            if isinstance(state, bool):
                word = "on" if state else "off"
                parts.append(f"Windows Firewall is {word} for {clean(profile, 20)} networks.")
    phone = data.get("security.config", {})
    for key, yes, no in (
        ("screen_lock", "A screen lock is set.", "No screen lock is set."),
        ("storage_encrypted", "Storage is encrypted.", "Storage is not encrypted."),
        ("usb_debugging", "USB debugging is on.", "USB debugging is off."),
    ):
        if isinstance(phone.get(key), bool):
            parts.append(yes if phone[key] else no)
    if isinstance(phone.get("security_patch"), str):
        parts.append(f"Android security patch level {clean(phone['security_patch'], 20)}.")
    return " ".join(p for p in parts if p)


_THING = {"services": "service", "software": "installed program", "startup": "startup item"}


_FIELD = {"start_type": "way of starting", "path": "command", "user": "account"}


def _said(value: Any) -> str:
    return {True: "yes", False: "no"}[value] if isinstance(value, bool) else clean(value)


def _change(c: DeviceChange, name: str) -> str:
    thing = _THING.get(c.kind, c.kind)
    if c.kind == InventoryKind.PRIVACY:
        thing = f"{(c.after or c.before or {}).get('resource', 'privacy')} access"
    text = f"On {name}, {thing} {c.change}: {clean(c.name)}."
    if c.before and c.after:
        # Only what differs. The same command twice would look like a change of the command.
        for f in inventory.WATCHED.get(c.kind, ()):
            a, b = c.before.get(f), c.after.get(f)
            if a is not None and b is not None and a != b:
                text += f" The {_FIELD.get(f, f)} was {_said(a)}, and is now {_said(b)}."
        return f"{text} Noticed {when(c.at)}."
    for label, item in (("Before", c.before), ("Now", c.after)):
        if item and (what := item.get("command") or item.get("path") or item.get("version")):
            text += f" {label}: {clean(what)}."
    return f"{text} Noticed {when(c.at)}."


_LISTED = {
    InventoryKind.PROCESSES: ("Running program", ("name", "path", "user")),
    InventoryKind.CONNECTIONS: (
        "Connection",
        ("process", "remote_address", "remote_port", "state", "local_port"),
    ),
    InventoryKind.SERVICES: ("Service", ("name", "display_name", "state", "start_type", "path")),
    InventoryKind.STARTUP: ("Startup item", ("name", "source", "command", "enabled")),
    InventoryKind.SOFTWARE: ("Installed program", ("name", "version", "publisher")),
    InventoryKind.PRIVACY: (
        "Camera, microphone or location access",
        ("name", "resource", "access", "in_use", "last_start", "last_stop", "path"),
    ),
}

# --- Selecting -----------------------------------------------------------------------------

_READS = {
    "processes": "running programs", "connections": "network connections", "services": "services",
    "startup": "startup items", "security_log": "sign-ins and accounts",
    "defender": "what Microsoft Defender detected",
    "privacy": "camera, microphone and location use",
}  # fmt: skip


def gaps(db: Session, found: list[DeviceOut]) -> list[str]:
    """What the rules could not read. Without it, "nothing found" would sound like "safe"."""
    out = []
    kinds = [k for k in _READS if any(k in r.kinds for r in RULES)]
    for d in found:
        name = clean(d.name, 80)
        if d.platform == Platform.ANDROID:
            data = next((c.data for c in d.capabilities if c.key == "guard.local"), {})
            missing = data.get("missing")
            if "checked_at" not in data:
                out.append(f"{name}: its own checks have not been reported.")
            elif isinstance(missing, list):
                out += [f"{name}: not checked, {clean(m, 200)}" for m in missing[:4]]
            continue
        rows = {
            r.kind: r
            for r in db.execute(
                select(DeviceInventory.kind, DeviceInventory.status, DeviceInventory.detail).where(
                    DeviceInventory.device_id == d.id
                )
            )
        }
        for kind in kinds:
            row = rows.get(kind)
            if row is None:
                out.append(f"{name}: {_READS[kind]} have not been reported.")
            elif row.status not in (CapabilityStatus.AVAILABLE, CapabilityStatus.LIMITED):
                detail = clean(row.detail, 200)
                out.append(f"{name}: {_READS[kind]} could not be read. {detail}")
    return out


def _active(db: Session, settings: Settings, only: str | None = None) -> list[DeviceOut]:
    query = select(Device).where(Device.status == "active").order_by(Device.enrolled_at)
    if only:
        query = query.where(Device.id == only)
    return devices.describe(db, list(db.scalars(query)), settings)


def _add_event(ev: Evidence, e: EventOut, name: str) -> None:
    ev.add(
        "event", _event(e, name), evidence=e.evidence, device_id=e.device_id, at=e.last_at,
        level=e.level,
    )  # fmt: skip
    for a in e.intel:
        verdict = {
            "listed": "lists it as malicious", "mentioned": "mentions it, which proves nothing",
            "not_listed": "does not list it, which does not prove that it is safe",
        }[a.verdict]  # fmt: skip
        ev.add(
            "intel",
            f"Threat database {a.service} about address {a.address}: {verdict}. "
            f"{clean(a.summary, 200)} Checked {when(a.checked_at)}.",
            evidence=a.evidence, device_id=e.device_id, at=a.checked_at,
        )  # fmt: skip


def _finish(ev: Evidence, db: Session, found: list[DeviceOut]) -> Evidence:
    ev.platforms = {d.platform for d in found}
    ev.gaps = gaps(db, found)
    return ev


def about_events(
    db: Session, settings: Settings, title: str, device_id: str, rows: list[SecurityEvent]
) -> Evidence:
    """Some events of one device, the device, and what else happened there around that time."""
    ev = Evidence(clean(title, 300))
    found = _active(db, settings, device_id)
    name = clean(found[0].name, 80) if found else "a removed device"
    for e in detection.describe(db, rows[:12]):
        _add_event(ev, e, name)
    ev.left_out += len(rows[12:])
    for d in found:
        ev.add("device", _device(d), device_id=d.id, at=d.last_seen_at)

    ids, rules = {e.id for e in rows}, {e.rule for e in rows}
    earlier = db.scalars(
        select(SecurityEvent)
        .where(
            SecurityEvent.device_id == device_id, SecurityEvent.rule.in_(rules),
            SecurityEvent.id.not_in(ids),
        )
        .order_by(SecurityEvent.last_at.desc())
        .limit(3)
    ).all()  # fmt: skip
    for e in detection.describe(db, list(earlier)):
        _add_event(ev, e, name)
    if not earlier:
        ev.add("history", f"No other event of this kind is on record for {name}.",
               device_id=device_id)  # fmt: skip

    others = db.scalars(
        select(SecurityEvent)
        .where(
            SecurityEvent.device_id == device_id, SecurityEvent.state == EventState.OPEN,
            SecurityEvent.id.not_in(ids | {e.id for e in earlier}),
        )
        .order_by(SecurityEvent.last_at.desc())
        .limit(3)
    ).all()  # fmt: skip
    for e in detection.describe(db, list(others)):
        _add_event(ev, e, name)

    start = min(e.first_at for e in rows) - timedelta(days=1)
    end = max(e.first_at for e in rows) + timedelta(days=1)
    for c in db.scalars(
        select(DeviceChange)
        .where(
            DeviceChange.device_id == device_id, DeviceChange.at >= start, DeviceChange.at <= end
        )
        .order_by(DeviceChange.id.desc())
        .limit(6)
    ):
        ev.add("change", _change(c, name), evidence=c.evidence, device_id=device_id, at=c.at)
    return _finish(ev, db, found)


def about_incident(db: Session, settings: Settings, incident: Incident) -> Evidence:
    rows = list(
        db.scalars(
            select(SecurityEvent)
            .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
            .where(IncidentEvent.incident_id == incident.id)
            .order_by(SecurityEvent.first_at, SecurityEvent.id)
        )
    )
    # The reason they are together is itself only an inference, so it is a record like the others.
    ev = about_events(db, settings, incident_title(rows), incident.device_id, rows)
    if shared := incidents.shared(rows):
        ev.add(
            "incident",
            "These events are joined because they share: "
            + ", ".join(clean(s) for s in shared[:4])
            + ". That is a sign that they are related, not proof.",
            evidence=EvidenceClass.INFERRED, device_id=incident.device_id, at=incident.opened_at,
        )  # fmt: skip
    for n in db.scalars(
        select(IncidentNote)
        .where(IncidentNote.incident_id == incident.id)
        .order_by(IncidentNote.id.desc())
        .limit(5)
    ):
        ev.add("note", f"Note by the owner, {when(n.at)}: {clean(n.text, 400)}", evidence=None,
               device_id=incident.device_id, at=n.at)  # fmt: skip
    return ev


_DECISIONS = {
    "event.reviewed": "findings reviewed", "action.approved": "changes approved",
    "action.declined": "changes declined", "action.done": "changes made",
    "action.failed": "changes that failed",
}  # fmt: skip


def about_period(db: Session, settings: Settings, days: int, now: datetime) -> Evidence:
    """What happened in the last days, next to the same number of days before them."""
    span = timedelta(days=days)
    start, before = now - span, now - 2 * span
    ev = Evidence(f"Report on the last {days} days")
    found = _active(db, settings)
    names = {d.id: clean(d.name, 80) for d in found}
    order = {level: i for i, level in enumerate(LEVELS)}
    rows = list(
        db.scalars(
            select(SecurityEvent).where(
                SecurityEvent.device_id.in_(names), SecurityEvent.first_at > before
            )
        )
    )
    new = [e for e in rows if e.first_at > start]
    old = [e for e in rows if e.first_at <= start]

    def said(events: list[SecurityEvent]) -> str:
        counts = ", ".join(f"{sum(e.level == v for e in events)} {v}" for v in LEVELS)
        return f"{len(events)} ({counts})"

    waiting = [e for e in rows if e.state == EventState.OPEN]
    ev.add(
        "count",
        f"This report covers {when(start)} to {when(now)}. Security events first seen in these "
        f"{days} days: {said(new)}. In the {days} days before: {said(old)}. "
        f"Still waiting for the owner's review: {len(waiting)}.",
    )
    fresh = sorted({e.title for e in new if e.rule not in {o.rule for o in old}})
    if fresh:
        ev.add(
            "count",
            f"Kinds of events that were not there in the {days} days before: "
            + "; ".join(clean(t, 100) for t in fresh[:5]) + ".",
        )  # fmt: skip
    for d in found[:6]:
        ev.add("device", _device(d), device_id=d.id, at=d.last_seen_at)
        ev.add("count", _compared(db, d, names[d.id], start, before, days), device_id=d.id)
    ev.left_out += len(found[6:])
    actions = Counter(
        db.scalars(
            select(AuditLog.action).where(AuditLog.at > start, AuditLog.action.in_(_DECISIONS))
        )
    )
    decided = [f"{actions[a]} {word}" for a, word in _DECISIONS.items() if actions[a]]
    ev.add(
        "count",
        f"Decisions of the owner in these {days} days: {', '.join(decided) or 'none'}.",
    )
    serious = sorted(
        new, key=lambda e: (e.state != EventState.OPEN, order[ThreatLevel(e.level)], -e.id)
    )
    for e in detection.describe(db, serious[:8]):
        _add_event(ev, e, names[e.device_id])
    ev.left_out += len(serious[8:])
    for c in db.scalars(
        select(DeviceChange)
        .where(DeviceChange.device_id.in_(names), DeviceChange.at > start)
        .order_by(DeviceChange.id.desc())
        .limit(8)
    ):
        ev.add(
            "change", _change(c, names[c.device_id]), evidence=c.evidence, device_id=c.device_id,
            at=c.at,
        )  # fmt: skip
    return _finish(ev, db, found)


def _compared(
    db: Session, d: DeviceOut, name: str, start: datetime, before: datetime, days: int
) -> str:
    if d.platform == Platform.ANDROID:
        return f"{name} is a phone. It sends findings, but no list of what changed on it."
    rows = db.execute(
        select(DeviceChange.kind, DeviceChange.at).where(
            DeviceChange.device_id == d.id, DeviceChange.at > before
        )
    ).all()
    new, old = (Counter(k for k, at in rows if (at > start) == newer) for newer in (True, False))
    kinds = sorted(new.keys() | old.keys())
    told = ", ".join(
        f"{_THING.get(k, 'privacy setting')} changes {new[k]} (before: {old[k]})" for k in kinds
    )
    text = f"Changes on {name} in these {days} days, and in the {days} days before: "
    text += f"{told or 'none in either period'}."
    if d.enrolled_at > before:
        text += (
            f" {name} was added on {when(d.enrolled_at)}, so the period before cannot be compared "
            "fully."
        )
    return text


_COMMON = set(
    """about above account address after again against alert android antivirus anything
    application apps attack attention been before being card change changed changes check
    computer connect connected connecting connection connections could days defender device
    devices does doing down event events every everything explain file files find first
    firewall from happen happened happening have help here incident incidents infected install
    installed into internet just know laptop last latest look make malicious malware mean means
    more most much name need needs network normal nothing open other phone please problem
    problems program programs reported risk running safe scan secure security service services
    should show software some something start startup startups still suspicious system tell
    than that their them then there these they thing things this threat threats time today
    unusual user using very virus want week were what when where which while will windows with
    working would wrong yesterday your""".split()
)


def _words(question: str) -> list[str]:
    words = re.findall(r"[\w.-]{3,}", question.lower())
    out = [w.strip(".-").removesuffix(".exe") for w in words]
    return [w for w in dict.fromkeys(out) if len(w) >= 3 and w not in _COMMON][:8]


def about_question(db: Session, settings: Settings, question: str) -> Evidence:
    """The state of everything, the most serious first, and whatever the question names."""
    ev = Evidence(question)
    found = _active(db, settings)
    names = {d.id: clean(d.name, 80) for d in found}
    order = {level: i for i, level in enumerate(LEVELS)}

    rows = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.device_id.in_(names))
            .order_by(SecurityEvent.last_at.desc())
        )
    )
    opened = sorted(
        (e for e in rows if e.state == EventState.OPEN), key=lambda e: order[ThreatLevel(e.level)]
    )
    counts = ", ".join(f"{sum(e.level == v for e in opened)} {v}" for v in LEVELS)
    reviewed = len(rows) - len(opened)
    ev.add(
        "count",
        f"{len(found)} devices are enrolled. {len(opened)} security "
        f"{'event waits' if len(opened) == 1 else 'events wait'} for the owner's review: {counts}. "
        f"{reviewed} {'was' if reviewed == 1 else 'were'} reviewed.",
    )
    for d in found[:6]:
        ev.add("device", _device(d), device_id=d.id, at=d.last_seen_at)
    ev.left_out += len(found[6:])

    words = _words(question)
    if words:
        for d in found[:6]:
            _add_named(ev, db, d.id, names[d.id], words)
    for e in detection.describe(db, opened[:8]):
        _add_event(ev, e, names[e.device_id])
    ev.left_out += len(opened[8:])
    for e in detection.describe(db, [e for e in rows if e.state != EventState.OPEN][:3]):
        _add_event(ev, e, names[e.device_id])
    changes = db.scalars(
        select(DeviceChange)
        .where(DeviceChange.device_id.in_(names))
        .order_by(DeviceChange.id.desc())
        .limit(8)
    ).all()
    for c in changes:
        ev.add(
            "change", _change(c, names[c.device_id]), evidence=c.evidence, device_id=c.device_id,
            at=c.at,
        )  # fmt: skip
    if not changes:
        ev.add("history", "No change to services, startup items or programs is on record.")
    return _finish(ev, db, found)


def _add_named(ev: Evidence, db: Session, device_id: str, name: str, words: list[str]) -> None:
    """Items of the newest lists whose own name the question mentions."""
    for row in db.scalars(
        select(DeviceInventory).where(
            DeviceInventory.device_id == device_id, DeviceInventory.kind.in_(_LISTED)
        )
    ):
        label, fields = _LISTED[InventoryKind(row.kind)]
        hits = 0
        # The latest use first, because the question is about that. Other lists keep their order.
        for item in sorted(row.items, key=lambda i: i.get("last_start") or "", reverse=True):
            own = str(item.get("name") or item.get("process") or "").lower()
            own += f" {item.get('resource', '')}"
            shown = str(item.get("display_name") or "").lower()
            if not any(w in own or w in shown or w == item.get("remote_address") for w in words):
                continue
            hits += 1
            if hits > 3:
                continue
            facts = ", ".join(
                f"{f.replace('_', ' ')} {clean(item[f])}" for f in fields if item.get(f) is not None
            )
            ev.add(
                "item", f"{label} on {name}: {facts}.", evidence=row.evidence, device_id=device_id,
                at=row.collected_at,
            )  # fmt: skip
        ev.left_out += max(0, hits - 3)
