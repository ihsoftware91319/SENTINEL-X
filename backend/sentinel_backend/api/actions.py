"""Changes to computers. The owner asks, reads what will happen, and approves with the password."""

from fastapi import APIRouter
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..models import ApprovalRequest, Device, SecurityEvent, SecurityPolicy
from ..schemas import ActionIn, ActionOut, ActionsOut, ConfirmIn, PolicyIn, PolicyOut
from ..security import utcnow
from ..services import actions, audit, policy
from .deps import CurrentUser, Owner, State, confirm_password

router = APIRouter(tags=["actions"])

HISTORY = 50


def _find(db: Session, action_id: str) -> ApprovalRequest:
    row = db.get(ApprovalRequest, action_id)
    if row is None:
        raise ApiError(404, "not_found", "That request no longer exists.")
    return row


@router.get("/actions")
def list_actions(_: CurrentUser, state: State) -> ActionsOut:
    """Newest first: what waits or is under way, blocks in force, and the last 50 others."""
    now = utcnow()
    out = ActionsOut(waiting=[], blocks=[], history=[])
    with state.db.read() as db:
        rows = db.scalars(
            select(ApprovalRequest)
            .join(Device, Device.id == ApprovalRequest.device_id)
            .where(Device.status == "active")
            .order_by(ApprovalRequest.requested_at.desc(), ApprovalRequest.id)
        )
        for row in rows.all():
            current = actions.state_of(row, now)
            if current in ("waiting", "approved", "sent"):
                out.waiting.append(actions.describe(db, row, now))
            elif row.kind in policy.BLOCKS and current in ("done", "unconfirmed"):
                out.blocks.append(actions.describe(db, row, now))
            elif len(out.history) < HISTORY:
                out.history.append(actions.describe(db, row, now))
    return out


@router.post("/actions", status_code=201)
def create(data: ActionIn, user: Owner, state: State) -> ActionOut:
    """Ask for a change. Nothing happens on the computer until it is approved."""
    now = utcnow()
    with state.db.write() as db:
        device = db.get(Device, data.device_id)
        if device is None:
            raise ApiError(404, "not_found", "That device is not enrolled.")
        event = db.get(SecurityEvent, data.event_id) if data.event_id else None
        if data.event_id and (event is None or event.device_id != device.id):
            raise ApiError(404, "not_found", "That event no longer exists.")
        target = data.change.model_dump(mode="json", exclude={"kind"})
        row = actions.request(
            db, state, device, data.change.kind, target, now, actor=user.actor,
            reason=event.title if event else None, event_id=event.id if event else None,
        )  # fmt: skip
        result = actions.describe(db, row, now)
    state.hub.publish("actions")
    return result


@router.post("/actions/{action_id}/approve")
def approve(action_id: str, data: ConfirmIn, user: Owner, state: State) -> ActionOut:
    """Let the computer carry out this one change within the next hour."""
    confirm_password(state, user, data.password)
    return _decide(action_id, True, user, state)


@router.post("/actions/{action_id}/decline")
def decline(action_id: str, user: Owner, state: State) -> ActionOut:
    return _decide(action_id, False, user, state)


def _decide(action_id: str, yes: bool, user: Owner, state: State) -> ActionOut:
    now = utcnow()
    with state.db.write() as db:
        row = _find(db, action_id)
        actions.decide(db, state, row, yes, now, user.actor)
        result = actions.describe(db, row, now)
    state.hub.publish("actions")
    return result


@router.post("/actions/{action_id}/undo", status_code=201)
def undo(action_id: str, user: Owner, state: State) -> ActionOut:
    """Ask to take a block back. This is a change too, so it needs its own approval."""
    now = utcnow()
    with state.db.write() as db:
        row = actions.undo(db, state, _find(db, action_id), now, user.actor)
        result = actions.describe(db, row, now)
    state.hub.publish("actions")
    return result


def _policy(id: str, enabled: bool) -> PolicyOut:
    p = policy.POLICIES[id]
    return PolicyOut(
        id=id, name=p.name, about=p.about, enabled=enabled, automatic=p.automatic
    )  # fmt: skip


@router.get("/policies")
def list_policies(_: CurrentUser, state: State) -> list[PolicyOut]:
    with state.db.read() as db:
        return [_policy(id, policy.enabled(db, id)) for id in policy.POLICIES]


@router.put("/policies/{policy_id}")
def set_policy(policy_id: str, data: PolicyIn, user: Owner, state: State) -> PolicyOut:
    p = policy.POLICIES.get(policy_id)
    if p is None:
        raise ApiError(404, "not_found", "No such policy.")
    if p.automatic and data.enabled:
        # From here on it approves changes, so it takes what every approval takes.
        if data.password is None:
            raise ApiError(422, "password_needed", "Enter your password to turn this on.")
        confirm_password(state, user, data.password)
    with state.db.write() as db:
        db.merge(SecurityPolicy(id=policy_id, enabled=data.enabled))
        audit.record(
            db, state.key, user.actor, "policy.changed", target_id=policy_id,
            detail={"name": p.name, "enabled": data.enabled},
        )  # fmt: skip
    state.hub.publish("actions")
    return _policy(policy_id, data.enabled)
