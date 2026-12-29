"""Endpoints called by device agents. Every request is signed by the device's own key."""

import json
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sentinel_core.events import Found
from sentinel_core.kinds import InventoryKind
from sentinel_core.rules import Finding
from sqlalchemy import delete, select, update

from ..errors import ApiError, too_many
from ..models import (
    ApprovalRequest,
    Device,
    DeviceCapability,
    DeviceHeartbeat,
    EnrollmentCode,
    EvidenceClass,
)
from ..schemas import (
    ActionResultIn,
    CapabilityReportIn,
    EnrollIn,
    EnrollOut,
    FoundReportIn,
    HeartbeatAck,
    HeartbeatIn,
    InventoryIn,
    SignedAction,
    SignedVerdicts,
)
from ..security import key_fingerprint, load_device_key, normalize_code, utcnow, verify_signature
from ..services import actions, audit, detection, home, intel, inventory
from ..services.audit import Actor
from .deps import CurrentDevice, Signed, State, client_ip

router = APIRouter(prefix="/agent", tags=["agent"])


def _limit(request: Request, state: State) -> None:
    if wait := state.enroll_limit.hit(client_ip(request)):
        raise too_many(wait)


@router.post("/enroll", status_code=201)
def enroll(
    data: EnrollIn,
    request: Request,
    state: State,
    signed: Signed,
    _: Annotated[None, Depends(_limit)],
) -> EnrollOut:
    """Exchange a one-time code for a device identity.

    The request is signed with the new key, which proves the caller holds the private half.
    """
    try:
        key = load_device_key(data.public_key)
    except ValueError as exc:
        raise ApiError(422, "bad_key", str(exc)) from exc
    if signed.device_id != "enroll" or not verify_signature(key, signed.signature, signed.message):
        raise ApiError(401, "bad_signature", "The request signature is not valid.")

    ip = client_ip(request)
    now = utcnow()
    fingerprint = key_fingerprint(key)
    error: ApiError | None = None
    device_id = ""
    with state.db.write() as db:
        code = db.scalar(
            select(EnrollmentCode)
            .where(
                EnrollmentCode.code_mac
                == state.key.mac("enroll", normalize_code(data.code).encode())
            )
            .with_for_update()
        )
        if code is None or code.used_at or now >= code.expires_at:
            error = ApiError(403, "bad_code", "That enrollment code is wrong, used or expired.")
        elif db.scalar(select(Device.id).where(Device.key_fingerprint == fingerprint)):
            error = ApiError(409, "key_in_use", "This device key is already enrolled.")
        if error or code is None:
            audit.record(
                db, state.key, Actor("anonymous", None, "Unknown device", ip), "device.enroll",
                outcome="denied",
                detail={"reason": error.code if error else "bad_code", "platform": data.platform},
            )  # fmt: skip
        else:
            device = Device(
                owner_id=code.created_by, status="active", enrolled_at=now, last_seen_at=now,
                key_fingerprint=fingerprint,
                **data.model_dump(exclude={"code"}),
            )  # fmt: skip
            db.add(device)
            db.flush()
            code.used_at, code.device_id = now, device.id
            device_id = device.id
            audit.record(
                db, state.key, Actor("device", device.id, device.name, ip), "device.enroll",
                target_id=device.id,
                detail={"platform": data.platform, "key_fingerprint": fingerprint},
            )  # fmt: skip
    state.hub.publish("audit" if error else "devices")
    if error:
        raise error
    return EnrollOut(
        device_id=device_id,
        server_key=state.key.public,
        heartbeat_interval_seconds=state.settings.report_interval(data.platform),
    )


@router.post("/heartbeat")
def heartbeat(data: HeartbeatIn, device: CurrentDevice, state: State) -> HeartbeatAck:
    now = utcnow()
    with state.db.write() as db:
        db.add(
            DeviceHeartbeat(
                device_id=device.id,
                received_at=now,
                evidence=EvidenceClass.REAL_OBSERVATION,
                **data.model_dump(),
            )
        )
        db.execute(update(Device).where(Device.id == device.id).values(last_seen_at=now))
        platform = db.get_one(Device, device.id).platform
        waiting = actions.due(db, device.id, now)
        optional = home.wanted(db)
    state.hub.publish("devices")
    return HeartbeatAck(
        heartbeat_interval_seconds=state.settings.report_interval(platform),
        actions_waiting=waiting,
        server_key=state.key.public,
        optional_lists=optional,
    )


@router.post("/actions")
def collect_actions(device: CurrentDevice, state: State) -> list[SignedAction]:
    """Changes the owner approved for this device. Offered again until it answers."""
    with state.db.write() as db:
        result = actions.hand_over(db, state, device.id, utcnow())
    state.hub.publish("actions")
    return result


@router.post("/actions/{action_id}/result", status_code=204)
def action_result(
    action_id: str, data: ActionResultIn, device: CurrentDevice, state: State
) -> None:
    with state.db.write() as db:
        row = db.get(ApprovalRequest, action_id)
        if row is None or row.device_id != device.id:
            raise ApiError(404, "not_found", "No such request for this device.")
        actions.finish(db, state, row, data.ok, data.detail, utcnow(), device)
    state.hub.publish("actions")


@router.put("/capabilities", status_code=204)
def capabilities(data: CapabilityReportIn, device: CurrentDevice, state: State) -> None:
    """Replace this device's capability report. Status changes are audited."""
    now = utcnow()
    with state.db.write() as db:
        row = db.get_one(Device, device.id)
        before = {
            c.key: c.status
            for c in db.scalars(
                select(DeviceCapability).where(DeviceCapability.device_id == device.id)
            )
        }
        db.execute(delete(DeviceCapability).where(DeviceCapability.device_id == device.id))
        db.expunge_all()
        db.add_all(
            DeviceCapability(
                device_id=device.id,
                evidence=EvidenceClass.REAL_OBSERVATION,
                checked_at=now,
                **c.model_dump(),
            )
            for c in data.capabilities
        )
        db.execute(
            update(Device)
            .where(Device.id == device.id)
            .values(
                capabilities_at=now,
                last_seen_at=now,
                agent_version=data.agent_version,
                os_version=data.os_version or row.os_version,
            )
        )
        after = {c.key: c.status.value for c in data.capabilities}
        changed = {
            k: {"from": before.get(k), "to": after.get(k)}
            for k in sorted(before.keys() | after.keys())
            if before.get(k) != after.get(k)
        }
        if not before:
            audit.record(
                db, state.key, device, "device.capabilities_reported", target_id=device.id,
                detail={"count": len(after)},
            )  # fmt: skip
        elif changed:
            audit.record(
                db, state.key, device, "device.capabilities_changed", target_id=device.id,
                detail={"changes": changed},
            )  # fmt: skip
        db.flush()
        suggested = actions.suggest(db, state, device.id, now)
    state.hub.publish("devices")
    if suggested:
        state.hub.publish("actions")


@router.put("/inventory", status_code=204)
def put_inventory(data: InventoryIn, device: CurrentDevice, state: State) -> None:
    """Replace one list and record what changed since the previous one."""
    now = utcnow()
    with state.db.write() as db:
        if data.kind in home.OPTIONAL and data.kind not in home.wanted(db):
            return  # Switched off while the list was on its way.
        result = inventory.store(db, device.id, data, now)
        if data.kind == InventoryKind.NEIGHBORS:
            home.record(db, [i.model_dump(mode="json") for i in data.items], now)
        db.execute(update(Device).where(Device.id == device.id).values(last_seen_at=now))
        suggested = actions.suggest(db, state, device.id, now)
    state.hub.publish("inventory")
    if suggested:
        state.hub.publish("actions")
    if result.news:
        state.hub.publish("events")
    if data.collected:
        items = [i.model_dump(mode="json") for i in data.items]
        intel.enqueue(state, device.id, data.kind, items, result.addresses)


@router.post("/events")
def put_events(data: FoundReportIn, device: CurrentDevice, state: State) -> SignedVerdicts:
    """Events the computer found by itself, perhaps while this backend was off.

    They join what the backend found in the lists: same fingerprint, same event. The answer holds
    the owner's verdicts. Verdicts travel only this way, so a computer cannot silence an event here.
    """
    now = utcnow()
    found = {
        e.fingerprint: Found(
            e.rule,
            Finding(
                e.level, EvidenceClass(e.evidence), e.title, e.reason, e.action,
                [(f.label, f.value) for f in e.facts], (), first_at=e.first_at, last_at=e.last_at,
            ),
            e.seen, e.subjects,
        )
        for e in data.events
    }  # fmt: skip
    with state.db.write() as db:
        noticed = {e.fingerprint: e.noticed_at for e in data.events}
        result = detection.record(db, device.id, found, now, noticed)
        suggested = actions.suggest(db, state, device.id, now)
        verdicts = detection.verdicts(db, device.id)
    if result.news:
        state.hub.publish("events")
    if suggested:
        state.hub.publish("actions")
    intel.enqueue_found(state, device.id, result.addresses)
    payload = json.dumps(
        {
            "purpose": "SENTINELX-VERDICTS-V1", "device": device.id,
            "issued": now.isoformat(), "verdicts": verdicts,
        }
    )  # fmt: skip
    return SignedVerdicts(payload=payload, signature=state.key.sign(payload.encode()))
