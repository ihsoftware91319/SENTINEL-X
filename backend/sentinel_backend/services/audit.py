"""Append-only audit log. Each entry's MAC covers the previous MAC, forming a chain."""

import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AuditHead, AuditLog
from ..security import ServerKey, utcnow

GENESIS = "0" * 64


@dataclass(frozen=True)
class Actor:
    type: str
    id: str | None
    label: str
    ip: str | None = None


SYSTEM = Actor("system", None, "SENTINEL X")


def _entry_mac(key: ServerKey, prev_mac: str, e: AuditLog) -> str:
    message = json.dumps(
        [
            prev_mac, e.seq, e.at.isoformat(), e.actor_type, e.actor_id, e.actor_label,
            e.action, e.outcome, e.target_id, e.detail, e.ip,
        ],
        sort_keys=True, separators=(",", ":"),
    )  # fmt: skip
    return key.mac("audit", message.encode())


def record(
    db: Session,
    key: ServerKey,
    actor: Actor,
    action: str,
    *,
    outcome: str = "success",
    target_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Append in the caller's transaction, so an action and its audit entry commit together."""
    head = db.scalar(select(AuditHead).where(AuditHead.id == 1).with_for_update())
    if head is None:
        head = AuditHead(id=1, seq=0, mac=GENESIS)
        db.add(head)
    entry = AuditLog(
        seq=head.seq + 1,
        at=utcnow(),
        actor_type=actor.type,
        actor_id=actor.id,
        actor_label=actor.label[:120],
        action=action,
        outcome=outcome,
        target_id=target_id,
        detail=detail or {},
        ip=actor.ip,
    )
    entry.mac = _entry_mac(key, head.mac, entry)
    db.add(entry)
    head.seq, head.mac = entry.seq, entry.mac
    db.flush()


@dataclass(frozen=True)
class Verification:
    ok: bool
    entries: int
    broken_at: int | None = None
    reason: str | None = None


def verify(db: Session, key: ServerKey) -> Verification:
    prev, count = GENESIS, 0
    for entry in db.scalars(
        select(AuditLog).order_by(AuditLog.seq).execution_options(yield_per=500)
    ):
        count += 1
        if entry.seq != count:
            return Verification(False, count, count, "An entry is missing from the log")
        if entry.mac != _entry_mac(key, prev, entry):
            return Verification(False, count, entry.seq, "An entry was altered after writing")
        prev = entry.mac
    head = db.get(AuditHead, 1)
    head_seq, head_mac = (head.seq, head.mac) if head else (0, GENESIS)
    if (head_seq, head_mac) != (count, prev):
        return Verification(False, count, count + 1, "Entries were removed from the end of the log")
    return Verification(True, count)
