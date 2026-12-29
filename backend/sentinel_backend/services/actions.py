"""Requests to change a computer: asking, approving, handing over and recording the answer."""

import json
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from sentinel_core.rules import public_address
from sqlalchemy import and_, delete, select
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..models import (
    ActionKind,
    ApprovalRequest,
    ApprovalState,
    Device,
    DeviceCapability,
    DeviceInventory,
    EventState,
    InventoryKind,
    SecurityEvent,
    ThreatLevel,
)
from ..schemas import ActionOut, ChangeOffer, SignedAction
from . import audit, incidents, policy
from .audit import SYSTEM, Actor

if TYPE_CHECKING:
    from ..state import AppState

# How long a request can wait for a decision, and an approval for its computer. An old approval
# must not surprise anyone when a computer comes back after a week.
WAIT = timedelta(days=7)
CARRY_OUT = timedelta(hours=1)
MAX_WAITING = 50
MAX_SUGGESTED = 10
# Cutting a computer off because of something older would come too late to help.
FRESH = timedelta(days=1)

S = ApprovalState


def state_of(row: ApprovalRequest, now: datetime) -> str:
    if now >= row.expires_at:
        if row.state in (S.WAITING, S.APPROVED):
            return "expired"
        if row.state == S.SENT:
            return "unconfirmed"
    return row.state


def _present(db: Session, row: ApprovalRequest, now: datetime) -> bool | None:
    """Whether Windows still has the rules of this block, according to its newest list."""
    if row.kind not in policy.BLOCKS or state_of(row, now) not in ("done", "unconfirmed"):
        return None
    listed = db.get(DeviceInventory, (row.device_id, InventoryKind.FIREWALL))
    since = row.finished_at or row.expires_at
    if listed is None or listed.collected_at is None or listed.collected_at < since:
        return None
    mine = [i for i in listed.items if i["action_id"] == row.id]
    if not mine and listed.truncated:
        return None
    return bool(mine) and all(i["enabled"] and i["action"] == "block" for i in mine)


def _can_undo(row: ApprovalRequest, now: datetime) -> bool:
    return row.kind in policy.BLOCKS and state_of(row, now) in ("done", "unconfirmed")


def describe(db: Session, row: ApprovalRequest, now: datetime) -> ActionOut:
    return ActionOut.model_validate(
        {
            **{c.key: getattr(row, c.key) for c in ApprovalRequest.__table__.columns},
            "state": state_of(row, now),
            "effects": policy.effects(row.kind, row.target),
            "present": _present(db, row, now),
            "can_undo": _can_undo(row, now),
        }
    )


def _record(
    db: Session, state: "AppState", actor: Actor, action: str, row: ApprovalRequest, **detail: Any
) -> None:
    audit.record(
        db, state.key, actor, action, target_id=row.device_id,
        detail={"request": row.id, "title": row.title, **detail},
    )  # fmt: skip


def _same(db: Session, device_id: str, kind: str, target: dict[str, Any]) -> list[ApprovalRequest]:
    rows = db.scalars(
        select(ApprovalRequest).where(
            ApprovalRequest.device_id == device_id, ApprovalRequest.kind == kind
        )
    )
    # Compared here, because databases disagree on comparing JSON. Paths ignore case on Windows.
    wanted = json.dumps(target, sort_keys=True).lower()
    return [r for r in rows if json.dumps(r.target, sort_keys=True).lower() == wanted]


def _waiting(db: Session, device_id: str, now: datetime) -> int:
    rows = db.scalars(
        select(ApprovalRequest).where(
            ApprovalRequest.device_id == device_id,
            ApprovalRequest.state == S.WAITING,
            ApprovalRequest.expires_at > now,
        )
    )
    return len(rows.all())


def request(
    db: Session,
    state: "AppState",
    device: Device,
    kind: str,
    target: dict[str, Any],
    now: datetime,
    *,
    actor: Actor,
    reason: str | None = None,
    event_id: int | None = None,
    undoes: str | None = None,
) -> ApprovalRequest:
    """Write down a change that is allowed but not yet approved. Raises ApiError if refused."""
    if kind == ActionKind.BLOCK_ADDRESS:
        target = {"address": public_address(target["address"]) or target["address"]}
    if why := policy.refusal(db, device, kind, target, state.settings.port):
        raise ApiError(409, "not_allowed", why)
    for other in _same(db, device.id, kind, target):
        current = state_of(other, now)
        if current in (S.WAITING, S.APPROVED, S.SENT):
            raise ApiError(
                409, "already_requested", "This change is already under way. See Automation Center."
            )
        if (
            kind in policy.BLOCKS
            and current == S.DONE
            and _present(db, other, now) is not False
        ):  # fmt: skip
            raise ApiError(409, "already_blocked", "This is already blocked.")
    if _waiting(db, device.id, now) >= MAX_WAITING:
        raise ApiError(409, "too_many_requests", "Decide on the waiting requests first.")
    row = ApprovalRequest(
        device_id=device.id, kind=kind, target=target, title=policy.title(kind, target)[:300],
        origin="policy" if actor is SYSTEM else "owner", reason=reason[:300] if reason else None,
        event_id=event_id, undoes=undoes, state=S.WAITING, requested_at=now, expires_at=now + WAIT,
    )  # fmt: skip
    db.add(row)
    db.flush()
    _record(db, state, actor, "action.requested", row)
    return row


def undo(
    db: Session, state: "AppState", row: ApprovalRequest, now: datetime, actor: Actor
) -> ApprovalRequest:
    if not _can_undo(row, now):
        raise ApiError(409, "cannot_undo", "There is nothing to undo.")
    target = {"action": row.id, "title": row.title}
    device = db.get_one(Device, row.device_id)
    return request(
        db, state, device, ActionKind.UNBLOCK, target, now, actor=actor, undoes=row.id
    )  # fmt: skip


def decide(
    db: Session, state: "AppState", row: ApprovalRequest, approve: bool, now: datetime, actor: Actor
) -> None:
    if state_of(row, now) != S.WAITING:
        raise ApiError(409, "already_decided", "This request is no longer waiting for a decision.")
    if approve:
        device = db.get_one(Device, row.device_id)
        if why := policy.refusal(db, device, row.kind, row.target, state.settings.port):
            raise ApiError(409, "not_allowed", why)
        row.expires_at = now + CARRY_OUT
    row.state = S.APPROVED if approve else S.DECLINED
    row.decided_at, row.decided_by = now, actor.label
    db.flush()
    _record(db, state, actor, "action.approved" if approve else "action.declined", row)


def _due(device_id: str, now: datetime):  # noqa: ANN202
    # SENT as well: the answer may have been lost, and carrying it out twice changes nothing.
    return select(ApprovalRequest).where(
        ApprovalRequest.device_id == device_id,
        ApprovalRequest.state.in_((S.APPROVED, S.SENT)),
        ApprovalRequest.expires_at > now,
    )


def due(db: Session, device_id: str, now: datetime) -> bool:
    return db.scalar(_due(device_id, now).limit(1)) is not None


def hand_over(db: Session, state: "AppState", device_id: str, now: datetime) -> list[SignedAction]:
    """Approved changes for one computer, each signed for that computer and its time limit."""
    device = db.get_one(Device, device_id)
    out = []
    for row in db.scalars(_due(device_id, now).order_by(ApprovalRequest.decided_at)):
        if why := policy.refusal(db, device, row.kind, row.target, state.settings.port):
            row.state, row.finished_at, row.result = S.FAILED, now, why
            _record(db, state, SYSTEM, "action.failed", row, reason=why)
            continue
        row.state = S.SENT
        payload = json.dumps(
            {
                "purpose": "SENTINELX-ACTION-V1", "device": device_id, "id": row.id,
                "kind": row.kind, "target": row.target, "expires": int(row.expires_at.timestamp()),
            }
        )  # fmt: skip
        out.append(
            SignedAction(id=row.id, payload=payload, signature=state.key.sign(payload.encode()))
        )
    db.flush()
    return out


def finish(
    db: Session, state: "AppState", row: ApprovalRequest, ok: bool, detail: str, now: datetime,
    actor: Actor,
) -> None:  # fmt: skip
    """Record what the computer answered, also when the answer comes late."""
    if row.state in (S.DONE, S.FAILED, S.UNDONE):
        return  # The same answer, sent twice.
    if row.state != S.SENT:
        raise ApiError(409, "not_sent", "This change was not handed to the device.")
    row.state, row.finished_at, row.result = S.DONE if ok else S.FAILED, now, detail
    if ok and row.undoes and (original := db.get(ApprovalRequest, row.undoes)):
        original.state = S.UNDONE
    db.flush()
    _record(db, state, actor, "action.done" if ok else "action.failed", row, reason=detail)


def _suggest(
    db: Session, state: "AppState", device: Device, kind: str, target: dict[str, Any],
    now: datetime, reason: str, event_id: int | None = None,
) -> bool:  # fmt: skip
    """Prepare a request unless the owner has already seen this one."""
    seen = _same(db, device.id, kind, target)
    if kind == ActionKind.FIREWALL_ON:
        seen = [r for r in seen if r.state != S.DONE]  # Someone turned it off again.
    if kind == ActionKind.CUT_INTERNET:  # Each attack is a new reason.
        over = ("undone", "declined", "expired", "failed")
        seen = [r for r in seen if r.event_id == event_id or state_of(r, now) not in over]
    if seen or _waiting(db, device.id, now) >= MAX_SUGGESTED:
        return False
    if policy.refusal(db, device, kind, target, state.settings.port):
        return False
    row = request(
        db, state, device, kind, target, now, actor=SYSTEM, reason=reason, event_id=event_id
    )  # fmt: skip
    if kind == ActionKind.BLOCK_ADDRESS and policy.enabled(db, policy.AUTO_ADDRESS):
        if _automatic(db, device.id, now) < policy.MAX_AUTOMATIC:
            decide(db, state, row, True, now, SYSTEM)
    return True


def _automatic(db: Session, device_id: str, now: datetime) -> int:
    """How many changes a policy approved for one computer in the last 24 hours."""
    rows = db.scalars(
        select(ApprovalRequest.id).where(
            ApprovalRequest.device_id == device_id,
            ApprovalRequest.decided_by == SYSTEM.label,
            ApprovalRequest.decided_at > now - timedelta(days=1),
        )
    )
    return len(rows.all())


def _open(db: Session, device_id: str, rule: str) -> list[SecurityEvent]:
    found = db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.device_id == device_id,
            SecurityEvent.state == EventState.OPEN,
            SecurityEvent.rule == rule,
        )
    )
    return list(found.all())


def _ports(event: SecurityEvent) -> list[dict[str, Any]]:
    ports = {int(s.rpartition(":")[2]) for s in event.seen}
    return [
        {"kind": ActionKind.BLOCK_PORT, "port": p, "protocol": "tcp"} for p in sorted(ports)
    ]  # fmt: skip


def suggest(db: Session, state: "AppState", device_id: str, now: datetime) -> bool:
    """Apply the optional policies to what is known about one computer. Changes nothing on it."""
    device = db.get(Device, device_id)
    if device is None:
        return False
    news = False
    if policy.enabled(db, policy.SUGGEST_FIREWALL):
        found = db.get(DeviceCapability, (device_id, "firewall.read"))
        profiles = found.data.get("profiles") if found else None
        for name in ("Domain", "Private", "Public"):
            if isinstance(profiles, dict) and profiles.get(name) is False:
                reason = f"Windows reported that the firewall is off for {name} networks."
                target = {"profile": name}
                news |= _suggest(db, state, device, ActionKind.FIREWALL_ON, target, now, reason)
    if policy.enabled(db, policy.SUGGEST_CUT):
        for e in _open(db, device_id, "files.scrambled"):
            # The attack drill of the owner. The event itself still says what to do if it was not.
            if e.last_at > now - FRESH and not e.title.startswith("Drill: "):
                news |= _suggest(
                    db, state, device, ActionKind.CUT_INTERNET, {}, now, e.title, e.id
                )  # fmt: skip
    if policy.enabled(db, policy.SUGGEST_PORT):
        for e in _open(db, device_id, "network.open_service"):
            for change in _ports(e):
                kind, target = change["kind"], {k: v for k, v in change.items() if k != "kind"}
                news |= _suggest(db, state, device, kind, target, now, e.title, e.id)
    if policy.enabled(db, policy.SUGGEST_ADDRESS) or policy.enabled(db, policy.AUTO_ADDRESS):
        for e in _open(db, device_id, "intel.listed"):
            if e.level != ThreatLevel.MALICIOUS:
                continue
            for a in incidents.addresses(e.subjects):
                target = {"address": a}
                news |= _suggest(
                    db, state, device, ActionKind.BLOCK_ADDRESS, target, now, e.title, e.id
                )  # fmt: skip
    return news


def offers(event: SecurityEvent) -> list[ChangeOffer]:
    """Changes that would answer an event."""
    changes: list[dict[str, Any]] = [
        {"kind": ActionKind.BLOCK_ADDRESS, "address": a}
        for a in incidents.addresses(event.subjects)[:5]
    ]
    if event.rule == "network.open_service":
        changes += _ports(event)
    if event.rule == "files.scrambled":
        changes.append({"kind": ActionKind.CUT_INTERNET})
    return [
        ChangeOffer.model_validate({"title": policy.title(c["kind"], c), "change": c})
        for c in changes
    ]


def purge(before: datetime):  # noqa: ANN201
    """Old requests, except blocks that may still be in force: those must stay undoable."""
    in_force = and_(
        ApprovalRequest.kind.in_(policy.BLOCKS), ApprovalRequest.state.in_((S.DONE, S.SENT))
    )
    return delete(ApprovalRequest).where(ApprovalRequest.requested_at < before, ~in_force)
