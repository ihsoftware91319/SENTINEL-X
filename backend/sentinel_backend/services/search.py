"""Finds words in everything that is stored here. Only reads, and nothing leaves this computer."""

from collections.abc import Iterable, Iterator
from typing import Any

from sentinel_core.kinds import InventoryKind
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import (
    ApprovalRequest,
    AuditLog,
    ConnectionSpan,
    Device,
    DeviceChange,
    DeviceInventory,
    IncidentNote,
    SecurityEvent,
)
from ..models import IncidentEvent as Member
from ..schemas import SearchGroup, SearchHit, SearchOut
from . import timeline
from .history import READ

# So that a search stays quick, however much was recorded. The answer says when this cut it short.
MOST_ROWS = 5000
SHOWN = 20

LISTS = {
    InventoryKind.PROCESSES: "Running program", InventoryKind.CONNECTIONS: "Connection",
    InventoryKind.SERVICES: "Service", InventoryKind.STARTUP: "Starts with the computer",
    InventoryKind.SOFTWARE: "Installed program", InventoryKind.SECURITY_LOG: "Sign-ins",
    InventoryKind.DEFENDER: "Found by Microsoft Defender", InventoryKind.FIREWALL: "Firewall rule",
    InventoryKind.PRIVACY: "Privacy record", InventoryKind.NAMES: "Name looked up",
    InventoryKind.NEIGHBORS: "On the home network", InventoryKind.HARDWARE: "Hardware",
}  # fmt: skip


def _text(*values: Any) -> str:
    """Everything in these values as one line, to look for words in."""
    out: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, dict):
            for v in value.values():
                add(v)
        elif isinstance(value, list | tuple):
            for v in value:
                add(v)
        elif value is not None and not isinstance(value, bool):
            out.append(str(value))

    add(values)
    return " ".join(out).casefold()


class _Search:
    def __init__(self, db: Session, words: list[str], devices: dict[str, Device]) -> None:
        self.db, self.words, self.devices = db, words, devices
        self.cut = False

    def holds(self, *values: Any) -> bool:
        text = _text(*values)
        return all(w in text for w in self.words)

    def rows(self, query: Any) -> Iterator[Any]:
        for n, row in enumerate(self.db.scalars(query.limit(MOST_ROWS + 1))):
            if n == MOST_ROWS:
                self.cut = True
                return
            yield row

    def found(self) -> Iterable[SearchHit]:
        for e in self.rows(select(SecurityEvent).order_by(SecurityEvent.id.desc())):
            if self.holds(e.title, e.reason, e.facts, e.seen):
                yield SearchHit(
                    kind="found", id=str(e.id), title=e.title, detail=e.reason, at=e.last_at,
                    device_id=e.device_id, level=e.level, evidence=e.evidence,
                )  # fmt: skip

    def notes(self) -> Iterable[SearchHit]:
        for n in self.rows(select(IncidentNote).order_by(IncidentNote.id.desc())):
            if self.holds(n.text):
                device = self.db.scalar(
                    select(SecurityEvent.device_id)
                    .join(Member, Member.event_id == SecurityEvent.id)
                    .where(Member.incident_id == n.incident_id)
                    .limit(1)
                )
                yield SearchHit(
                    kind="note", id=str(n.incident_id), title=n.text[:200],
                    detail=f"Your note on incident {n.incident_id}", at=n.at, device_id=device,
                )  # fmt: skip

    def items(self) -> Iterable[SearchHit]:
        """The newest lists. The same program many times over is one hit."""
        once: dict[tuple[str, str, str], SearchHit] = {}
        for row in self.db.scalars(select(DeviceInventory)):
            label = LISTS.get(InventoryKind(row.kind), row.kind)
            for i in row.items:
                if not self.holds({k: v for k, v in i.items() if k != "key"}):
                    continue
                title = str(
                    i.get("display_name") or i.get("name") or i.get("process") or i.get("key")
                )
                key = (row.device_id, row.kind, title.casefold())
                if key in once:
                    once[key].count += 1
                    continue
                more = (
                    i.get("path") or i.get("exe") or i.get("command") or i.get("remote_address")
                    or i.get("publisher") or ""
                )  # fmt: skip
                once[key] = SearchHit(
                    kind="item", id=f"{row.device_id}-{row.kind}-{len(once)}", title=title[:300],
                    detail=f"{label}. {more}".strip()[:500], at=row.collected_at,
                    device_id=row.device_id, evidence=row.evidence, list=row.kind,
                )  # fmt: skip
        return once.values()

    def changes(self) -> Iterable[SearchHit]:
        for c in self.rows(select(DeviceChange).order_by(DeviceChange.id.desc())):
            if self.holds(c.name, c.before, c.after):
                title, detail = timeline.describe_change(c)
                yield SearchHit(
                    kind="changed", id=str(c.id), title=title, detail=detail, at=c.at,
                    device_id=c.device_id, evidence=c.evidence, list=c.kind,
                )  # fmt: skip

    def connections(self) -> Iterable[SearchHit]:
        """Past ones. What is connected now is in the lists."""
        once: dict[tuple[str, str | None, str], SearchHit] = {}
        for s in self.rows(
            select(ConnectionSpan)
            .where(ConnectionSpan.address != READ)
            .order_by(ConnectionSpan.last_at.desc())
        ):
            if not self.holds(s.program, s.address):
                continue
            key = (s.device_id, s.program, s.address)
            if key in once:
                once[key].count += 1
                continue
            once[key] = SearchHit(
                kind="connected", id=str(s.id), at=s.last_at, device_id=s.device_id,
                title=f"{s.program or 'An unknown program'} was connected to {s.address}",
                detail="From the connection history", evidence="REAL_OBSERVATION",
            )  # fmt: skip
        return once.values()

    def decisions(self) -> Iterable[SearchHit]:
        query = select(ApprovalRequest).order_by(ApprovalRequest.requested_at.desc())
        for a in self.rows(query):
            if self.holds(a.title, a.target, a.reason, a.result):
                yield SearchHit(
                    kind="decided", id=a.id, title=a.title, detail=a.result or a.reason or "",
                    at=a.requested_at, device_id=a.device_id,
                )  # fmt: skip

    def log(self) -> Iterable[SearchHit]:
        for e in self.rows(select(AuditLog).order_by(AuditLog.seq.desc())):
            words = e.action.replace(".", " ").replace("_", " ")
            if self.holds(words, e.actor_label, e.detail, e.ip):
                yield SearchHit(
                    kind="log", id=str(e.seq), title=words.capitalize(), at=e.at,
                    detail=f"By {e.actor_label}" + (f" from {e.ip}" if e.ip else ""),
                    device_id=e.target_id if e.target_id in self.devices else None,
                )  # fmt: skip


def search(db: Session, text: str) -> SearchOut:
    words = text.casefold().split()
    s = _Search(db, words, {d.id: d for d in db.scalars(select(Device))})
    groups = []
    for source in (s.found, s.notes, s.items, s.changes, s.connections, s.decisions, s.log):
        hits = list(source())
        if hits:
            groups.append(SearchGroup(kind=hits[0].kind, total=len(hits), hits=hits[:SHOWN]))
    return SearchOut(groups=groups, truncated=s.cut)
