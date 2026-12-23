"""Remembers which program was connected to which address, and when. For the time slider only.

It keeps the least that the slider needs: the program's name, the address and the time. No port, no
path, no account and nothing of what was sent. It stays in this database, ends after a few days, and
the owner can turn it off or delete it in Settings.
"""

import ipaddress
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from ..models import ConnectionSpan, SecurityPolicy
from ..schemas import ConnectionHistoryOut, HistoryState

# The switch is stored next to the policies, but it is not one of them: it changes no computer.
SWITCH = "connection_history"
# Lists arrive every minute or so. After a longer silence nothing is known, so nothing is joined.
LONGEST_GAP = timedelta(minutes=5)
# This address marks a time in which lists arrived, whether or not anything was connected.
READ = ""
MAX_SPANS = 20_000


def enabled(db: Session) -> bool:
    row = db.get(SecurityPolicy, SWITCH)
    return row.enabled if row else True


def _outside(address: Any) -> bool:
    try:
        ip = ipaddress.ip_address(str(address).split("%")[0])
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not (ip.is_loopback or ip.is_unspecified)


def record(db: Session, device_id: str, items: list[dict[str, Any]], now: datetime) -> None:
    """Adds one list of connections. What is still connected gets longer instead of a new row."""
    if not enabled(db):
        return
    seen = {(i["process"], i["remote_address"]) for i in items if _outside(i["remote_address"])}
    seen.add((None, READ))
    of_device = ConnectionSpan.device_id == device_id
    previous = db.scalar(
        select(func.max(ConnectionSpan.last_at)).where(
            of_device, ConnectionSpan.address == READ, ConnectionSpan.last_at >= now - LONGEST_GAP
        )
    )
    going_on = (
        {
            (s.program, s.address): s
            for s in db.scalars(
                select(ConnectionSpan).where(of_device, ConnectionSpan.last_at == previous)
            )
        }
        if previous
        else {}
    )
    for key in seen:
        if span := going_on.get(key):
            span.last_at = now
        else:
            db.add(
                ConnectionSpan(
                    device_id=device_id, program=key[0], address=key[1], first_at=now, last_at=now
                )
            )


def read(db: Session, device_id: str, since: datetime) -> ConnectionHistoryOut:
    rows = db.scalars(
        select(ConnectionSpan)
        .where(ConnectionSpan.device_id == device_id, ConnectionSpan.last_at >= since)
        .order_by(ConnectionSpan.last_at.desc(), ConnectionSpan.id.desc())
        .limit(MAX_SPANS + 1)
    ).all()
    kept = rows[:MAX_SPANS]
    return ConnectionHistoryOut(
        read=[(s.first_at, s.last_at) for s in reversed(kept) if s.address == READ],
        spans=[s for s in reversed(kept) if s.address != READ],
        truncated=len(rows) > MAX_SPANS,
    )


def state(db: Session, days: int) -> HistoryState:
    entries, oldest = db.execute(
        select(func.count(), func.min(ConnectionSpan.first_at)).where(
            ConnectionSpan.address != READ
        )
    ).one()
    return HistoryState(enabled=enabled(db), entries=entries, oldest_at=oldest, kept_days=days)


def purge(db: Session, now: datetime, days: int) -> int:
    limit = now - timedelta(days=days)
    removed = db.execute(delete(ConnectionSpan).where(ConnectionSpan.last_at < limit)).rowcount
    # A connection that never closed must not tell more than the limit allows either.
    db.execute(update(ConnectionSpan).where(ConnectionSpan.first_at < limit).values(first_at=limit))
    return removed


def forget(db: Session) -> int:
    """Deletes all of it. Returns how many connections that were."""
    count = db.scalar(select(func.count()).where(ConnectionSpan.address != READ)) or 0
    db.execute(delete(ConnectionSpan))
    return count
