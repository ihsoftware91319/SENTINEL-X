"""Runs the rules on a list that just arrived and keeps their findings as security events."""

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sentinel_core.events import MAX_OPEN_PER_DEVICE, Found, gather, merge
from sentinel_core.rules import Lists
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import (
    DeviceInventory,
    EventState,
    IncidentEvent,
    InventoryKind,
    SecurityEvent,
)
from ..schemas import EventOut
from . import incidents, intel

log = logging.getLogger("sentinel.detection")

MAX_VERDICTS = 5000


@dataclass(frozen=True)
class Result:
    # Something new needs a look.
    news: bool = False
    # Public addresses in what was found, whether new or not.
    addresses: frozenset[str] = frozenset()


def run(
    db: Session,
    device_id: str,
    kind: str,
    items: list[dict[str, Any]],
    now: datetime,
    only: str | None = None,
) -> Result:
    """Record findings in the caller's transaction. `only` limits it to one rule."""
    processes: list[dict[str, Any]] = []
    if kind == InventoryKind.CONNECTIONS:
        row = db.get(DeviceInventory, (device_id, InventoryKind.PROCESSES))
        processes = row.items if row else []

    lists = Lists(items, processes, intel.listed(db, items, now))
    return record(db, device_id, gather(kind, lists, only), now)


def record(
    db: Session,
    device_id: str,
    found: Mapping[str, Found],
    now: datetime,
    noticed: Mapping[str, datetime] | None = None,
) -> Result:
    """Keep findings by fingerprint, whether the backend or the computer itself noticed them.

    `noticed` says when the computer did. The same finding from both is one event.
    """
    if not found:
        return Result()

    known = {
        e.fingerprint: e
        for e in db.scalars(select(SecurityEvent).where(SecurityEvent.device_id == device_id))
        if e.fingerprint in found
    }
    room = MAX_OPEN_PER_DEVICE - (
        db.scalar(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.device_id == device_id, SecurityEvent.state == EventState.OPEN)
        )
        or 0
    )
    news = False
    for key, entry in found.items():
        f = entry.finding
        # The device's clock can be wrong, but nothing it reports happened after now.
        last_at = min(f.last_at or now, now)
        first_at = min(f.first_at or now, last_at)
        event = known.get(key)
        if event is None:
            if room <= 0:
                log.warning(
                    "device %s has too many open events; %s not recorded", device_id, entry.rule
                )
                continue
            room -= 1
            news = True
            event = SecurityEvent(
                device_id=device_id, fingerprint=key, rule=entry.rule, state=EventState.OPEN,
                first_at=first_at, last_at=last_at, seen=[], subjects=[],
                noticed_at=min((noticed or {}).get(key, now), now),
            )  # fmt: skip
            db.add(event)
        elif event.rule != entry.rule:
            continue  # A computer may not rewrite an event of another rule.
        elif event.state == EventState.RESOLVED and event.reviewed_at:
            # Dealt with, yet it happened again after that. "Expected" stays quiet instead.
            if last_at > event.reviewed_at:
                event.state, event.reviewed_at = EventState.OPEN, None
                news = True
        # What a computer kept while it was offline can be older than what is known here.
        if last_at >= event.last_at:
            event.level, event.evidence, event.title = f.level, f.evidence, f.title[:300]
            event.reason, event.action = f.reason, f.action
            event.facts = [{"label": a, "value": b} for a, b in f.facts]
        event.first_at = min(event.first_at, first_at)
        event.last_at = max(event.last_at, last_at)
        event.seen = merge(event.seen, entry.seen)
        event.subjects = merge(event.subjects, entry.subjects)
    db.flush()
    # Not only for new events: a known one may now share an address with another.
    news = incidents.group(db, device_id, now) or news
    subjects = {s for f in found.values() for s in f.subjects}
    return Result(news, frozenset(incidents.addresses(subjects)))


def verdicts(db: Session, device_id: str) -> dict[str, tuple[str, str]]:
    """The owner's verdicts, so that the computer can stay quiet about the same things by itself.

    Whatever is missing here is open.
    """
    rows = db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.device_id == device_id, SecurityEvent.state != EventState.OPEN)
        .order_by(SecurityEvent.reviewed_at.desc())
        .limit(MAX_VERDICTS)
    )
    return {e.fingerprint: (e.state, e.reviewed_at.isoformat()) for e in rows if e.reviewed_at}


def describe(db: Session, events: list[SecurityEvent]) -> list[EventOut]:
    """Events with what threat databases say about their addresses, and their incident."""
    from . import actions  # Not at the top: it needs the state, which needs this module's users.

    answers = intel.answers(db, {a for e in events for a in incidents.addresses(e.subjects)})
    member = {
        m.event_id: m.incident_id
        for m in db.scalars(
            select(IncidentEvent).where(IncidentEvent.event_id.in_([e.id for e in events]))
        )
    }
    return [
        EventOut.model_validate(
            {
                **{c.key: getattr(e, c.key) for c in SecurityEvent.__table__.columns},
                "incident_id": member.get(e.id),
                "intel": [a for s in incidents.addresses(e.subjects) for a in answers.get(s, [])],
                "offers": actions.offers(e),
            }
        )
        for e in events
    ]
