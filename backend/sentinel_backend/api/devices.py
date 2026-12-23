from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import delete, select

from ..errors import ApiError
from ..models import (
    Device,
    DeviceChange,
    DeviceHeartbeat,
    DeviceInventory,
    EnrollmentCode,
    InventoryKind,
    RequestNonce,
    SecurityPolicy,
)
from ..schemas import (
    ChangeOut,
    ChangePage,
    ConfirmIn,
    ConnectionHistoryOut,
    DeviceOut,
    DeviceRenameIn,
    EnrollmentCodeOut,
    EnrollmentCodeStatus,
    HeartbeatOut,
    HistoryIn,
    HistoryState,
    InventoryOut,
)
from ..security import new_enrollment_code, normalize_code, utcnow
from ..services import analyst, audit, history
from ..services.devices import describe
from .deps import CurrentUser, Owner, State, confirm_password

router = APIRouter(tags=["devices"])


def _get(db, device_id: str) -> Device:  # noqa: ANN001
    device = db.get(Device, device_id)
    if device is None:
        raise ApiError(404, "not_found", "That device is not enrolled.")
    return device


@router.post("/enrollment/codes", status_code=201)
def create_code(user: Owner, state: State) -> EnrollmentCodeOut:
    """Issue a single-use code. Any earlier unused code stops working."""
    code = new_enrollment_code()
    now = utcnow()
    with state.db.write() as db:
        db.execute(delete(EnrollmentCode).where(EnrollmentCode.used_at.is_(None)))
        row = EnrollmentCode(
            code_mac=state.key.mac("enroll", normalize_code(code).encode()),
            created_by=user.user_id,
            created_at=now,
            expires_at=now + timedelta(minutes=state.settings.enrollment_code_minutes),
        )
        db.add(row)
        db.flush()
        audit.record(db, state.key, user.actor, "enrollment.code_created", target_id=row.id)
    return EnrollmentCodeOut(id=row.id, code=code, expires_at=row.expires_at)


@router.get("/enrollment/codes/{code_id}")
def code_status(code_id: str, _: Owner, state: State) -> EnrollmentCodeStatus:
    with state.db.read() as db:
        row = db.get(EnrollmentCode, code_id)
    if row is None:
        return EnrollmentCodeStatus(state="expired", device_id=None)
    if row.used_at:
        return EnrollmentCodeStatus(state="used", device_id=row.device_id)
    expired = utcnow() >= row.expires_at
    return EnrollmentCodeStatus(state="expired" if expired else "waiting", device_id=None)


@router.get("/devices")
def list_devices(_: CurrentUser, state: State) -> list[DeviceOut]:
    with state.db.read() as db:
        rows = list(db.scalars(select(Device).order_by(Device.enrolled_at)))
        return describe(db, rows, state.settings)


@router.get("/devices/{device_id}")
def get_device(device_id: str, _: CurrentUser, state: State) -> DeviceOut:
    with state.db.read() as db:
        return describe(db, [_get(db, device_id)], state.settings)[0]


@router.get("/devices/{device_id}/heartbeats")
def heartbeats(
    device_id: str,
    _: CurrentUser,
    state: State,
    minutes: Annotated[int, Query(ge=5, le=1440)] = 60,
) -> list[HeartbeatOut]:
    """Raw readings, oldest first. Missing readings are absent, not interpolated."""
    with state.db.read() as db:
        _get(db, device_id)
        rows = db.scalars(
            select(DeviceHeartbeat)
            .where(
                DeviceHeartbeat.device_id == device_id,
                DeviceHeartbeat.received_at >= utcnow() - timedelta(minutes=minutes),
            )
            .order_by(DeviceHeartbeat.received_at)
        ).all()
        return [HeartbeatOut.model_validate(r) for r in rows]


@router.get("/devices/{device_id}/inventory/{kind}")
def get_inventory(
    device_id: str, kind: InventoryKind, _: CurrentUser, state: State
) -> InventoryOut | None:
    """The newest list of one kind, or null when the device never reported one."""
    with state.db.read() as db:
        _get(db, device_id)
        row = db.get(DeviceInventory, (device_id, kind))
        return InventoryOut.model_validate(row) if row else None


@router.get("/devices/{device_id}/changes")
def list_changes(
    device_id: str,
    _: CurrentUser,
    state: State,
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ChangePage:
    """Changes to services, startup items and software, newest first."""
    query = select(DeviceChange).where(DeviceChange.device_id == device_id)
    if before:
        query = query.where(DeviceChange.id < before)
    with state.db.read() as db:
        _get(db, device_id)
        rows = db.scalars(query.order_by(DeviceChange.id.desc()).limit(limit + 1)).all()
        items = [ChangeOut.model_validate(r) for r in rows[:limit]]
    return ChangePage(items=items, next_before=items[-1].id if len(rows) > limit else None)


@router.patch("/devices/{device_id}")
def rename(device_id: str, data: DeviceRenameIn, user: Owner, state: State) -> DeviceOut:
    with state.db.write() as db:
        device = _get(db, device_id)
        before, device.name = device.name, data.name
        audit.record(
            db, state.key, user.actor, "device.renamed", target_id=device.id,
            detail={"from": before, "to": data.name},
        )  # fmt: skip
        db.flush()
        result = describe(db, [device], state.settings)[0]
    state.hub.publish("devices")
    return result


@router.get("/devices/{device_id}/connection-history")
def connection_history(
    device_id: str,
    _: CurrentUser,
    state: State,
    minutes: Annotated[int, Query(ge=5, le=43_200)] = 1440,
) -> ConnectionHistoryOut:
    """Which program was connected to which address, and from when to when."""
    with state.db.read() as db:
        _get(db, device_id)
        return history.read(db, device_id, utcnow() - timedelta(minutes=minutes))


@router.get("/connection-history")
def history_state(_: CurrentUser, state: State) -> HistoryState:
    with state.db.read() as db:
        return history.state(db, state.settings.connection_retention_days)


@router.put("/connection-history")
def switch_history(data: HistoryIn, user: Owner, state: State) -> HistoryState:
    """Off stops recording. What was recorded stays until it is deleted or too old."""
    with state.db.write() as db:
        db.merge(SecurityPolicy(id=history.SWITCH, enabled=data.enabled))
        audit.record(
            db, state.key, user.actor, "history.switched", detail={"enabled": data.enabled}
        )
        return history.state(db, state.settings.connection_retention_days)


@router.delete("/connection-history")
def delete_history(user: Owner, state: State) -> HistoryState:
    with state.db.write() as db:
        entries = history.forget(db)
        audit.record(db, state.key, user.actor, "history.deleted", detail={"entries": entries})
        result = history.state(db, state.settings.connection_retention_days)
    state.hub.publish("inventory")
    return result


@router.post("/devices/{device_id}/revoke", status_code=204)
def revoke(device_id: str, data: ConfirmIn, user: Owner, state: State) -> None:
    """Permanently refuse this device's key. Its history is kept until the device is deleted."""
    confirm_password(state, user, data.password)
    with state.db.write() as db:
        device = _get(db, device_id)
        if device.status == "revoked":
            raise ApiError(409, "already_revoked", "This device is already revoked.")
        device.status, device.revoked_at = "revoked", utcnow()
        db.execute(delete(RequestNonce).where(RequestNonce.device_id == device_id))
        audit.record(
            db, state.key, user.actor, "device.revoked", target_id=device.id,
            detail={"name": device.name, "key_fingerprint": device.key_fingerprint},
        )  # fmt: skip
    state.hub.publish("devices")


@router.post("/devices/{device_id}/delete", status_code=204)
def delete_device(device_id: str, data: ConfirmIn, user: Owner, state: State) -> None:
    """Erase a revoked device and all its telemetry. Audit entries remain."""
    confirm_password(state, user, data.password)
    with state.db.write() as db:
        device = _get(db, device_id)
        if device.status != "revoked":
            raise ApiError(409, "not_revoked", "Revoke the device before deleting its data.")
        audit.record(
            db, state.key, user.actor, "device.deleted", target_id=device.id,
            detail={"name": device.name, "key_fingerprint": device.key_fingerprint},
        )  # fmt: skip
        db.delete(device)
        analyst.forget_device(db, device_id)
    state.hub.publish("devices")
