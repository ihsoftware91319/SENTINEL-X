"""Puts events of one device together when they are about the same file, address or account.

Happening at the same time is not used. All findings of a first report arrive together, so time
would tie unrelated things to each other.
"""

from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..models import (
    EventState,
    Incident,
    IncidentEvent,
    SecurityEvent,
    ThreatLevel,
)

LEVELS = list(ThreatLevel)  # The most serious first.


def addresses(subjects: Iterable[str]) -> list[str]:
    return [s.removeprefix("address:") for s in subjects if s.startswith("address:")]


def shared(events: list[SecurityEvent]) -> list[str]:
    """What at least two of these events have in common, which is why they are together."""
    count: dict[str, int] = defaultdict(int)
    for e in events:
        for s in e.subjects:
            count[s] += 1
    return sorted(s for s, n in count.items() if n > 1)


def _connected(events: list[SecurityEvent]) -> list[list[SecurityEvent]]:
    """Groups in which every event shares a subject with at least one other."""
    by_subject: dict[str, list[SecurityEvent]] = defaultdict(list)
    for e in events:
        for s in e.subjects:
            by_subject[s].append(e)
    groups, done = [], set()
    for start in events:
        if start.id in done:
            continue
        done.add(start.id)
        group, waiting = [], [start]
        while waiting:
            e = waiting.pop()
            group.append(e)
            for s in e.subjects:
                for other in by_subject.pop(s, []):
                    if other.id not in done:
                        done.add(other.id)
                        waiting.append(other)
        groups.append(group)
    return groups


def group(db: Session, device_id: str, now: datetime) -> bool:
    """Create incidents from related open events, or extend them. True when one changed.

    Merely unusual events do not make an incident by themselves, however many there are.
    """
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
    changed = False
    for related in _connected(events):
        new = [e for e in related if e.id not in member]
        if not new or len(related) < 2 or all(e.level == ThreatLevel.UNUSUAL for e in related):
            continue
        existing = [member[e.id] for e in related if e.id in member]
        incident_id = min(existing) if existing else start(db, device_id, "rule", now).id
        db.add_all(IncidentEvent(event_id=e.id, incident_id=incident_id) for e in new)
        changed = True
    db.flush()
    return changed


def start(db: Session, device_id: str, origin: str, now: datetime) -> Incident:
    incident = Incident(device_id=device_id, origin=origin, opened_at=now)
    db.add(incident)
    db.flush()
    return incident


def title(events: list[SecurityEvent]) -> str:
    """The most serious event names the incident, and the oldest of those if there are several."""
    lead = min(events, key=lambda e: (LEVELS.index(ThreatLevel(e.level)), e.id))
    others = len(events) - 1
    if not others:
        return lead.title
    return f"{lead.title}, and {others} related {'event' if others == 1 else 'events'}"


def purge_empty():  # noqa: ANN201
    """Incidents whose events have all expired."""
    return delete(Incident).where(
        ~select(IncidentEvent.event_id)
        .where(IncidentEvent.incident_id == Incident.id)
        .correlate(Incident)
        .exists()
    )
