"""Puts events of one device together when they are about the same file, address or account."""

from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime

from sentinel_core.events import join
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import (
    EventState,
    Incident,
    IncidentEvent,
    SecurityEvent,
)


def addresses(subjects: Iterable[str]) -> list[str]:
    return [s.removeprefix("address:") for s in subjects if s.startswith("address:")]


def shared(events: list[SecurityEvent]) -> list[str]:
    """What at least two of these events have in common, which is why they are together."""
    count: dict[str, int] = defaultdict(int)
    for e in events:
        for s in e.subjects:
            count[s] += 1
    return sorted(s for s, n in count.items() if n > 1)


def group(db: Session, device_id: str, now: datetime) -> bool:
    """Create incidents from related open events, or extend them. True when one changed."""
    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.device_id == device_id, SecurityEvent.state == EventState.OPEN)
            .order_by(SecurityEvent.id)
        )
    )
    member = {
        m.event_id: m.incident_id
        for m in db.scalars(
            select(IncidentEvent)
            .join(Incident)
            .where(Incident.device_id == device_id)
        )
    }  # fmt: skip
    changes = join(events, member)
    for incident_id, new in changes:
        incident_id = incident_id or start(db, device_id, "rule", now).id
        db.add_all(IncidentEvent(event_id=e.id, incident_id=incident_id) for e in new)
    db.flush()
    return bool(changes)


def start(db: Session, device_id: str, origin: str, now: datetime) -> Incident:
    incident = Incident(device_id=device_id, origin=origin, opened_at=now)
    db.add(incident)
    db.flush()
    return incident


def purge_empty():  # noqa: ANN201
    """Incidents whose events have all expired."""
    return delete(Incident).where(
        ~select(IncidentEvent.event_id)
        .where(IncidentEvent.incident_id == Incident.id)
        .correlate(Incident)
        .exists()
    )
