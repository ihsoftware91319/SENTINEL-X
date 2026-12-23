"""Threat databases: turning them on with your own key, and checking one address by hand."""

from fastapi import APIRouter
from sentinel_core.rules import public_address
from sqlalchemy import select

from ..errors import ApiError
from ..models import IntelService
from ..schemas import IntelCheckIn, IntelCheckOut, IntelServiceIn, IntelServiceOut
from ..security import utcnow
from ..services import audit, intel
from .deps import CurrentUser, Owner, State

router = APIRouter(prefix="/intel", tags=["intel"])


def _service(service_id: str) -> intel.Service:
    if service_id not in intel.SERVICES:
        raise ApiError(404, "not_found", "No such threat database.")
    return intel.SERVICES[service_id]


def _describe(s: intel.Service, row: IntelService | None) -> IntelServiceOut:
    # The key itself is never sent back, not even in part.
    return IntelServiceOut(
        id=s.id, name=s.name, about=s.about, key_url=s.key_url, daily_limit=s.daily,
        enabled=row is not None,
        every_address=bool(row and row.every_address),
        used_today=intel.used_today(row) if row else 0,
        last_ok_at=row.last_ok_at if row else None,
        problem=row.problem if row else None,
        paused_until=row.paused_until if row else None,
    )  # fmt: skip


@router.get("")
def services(_: CurrentUser, state: State) -> list[IntelServiceOut]:
    with state.db.read() as db:
        rows = {r.id: r for r in db.scalars(select(IntelService))}
    return [_describe(s, rows.get(s.id)) for s in intel.SERVICES.values()]


@router.put("/{service_id}")
def turn_on(service_id: str, data: IntelServiceIn, user: Owner, state: State) -> IntelServiceOut:
    """Save a key after trying it, or change which addresses are sent."""
    service = _service(service_id)
    if data.key:
        try:
            intel.ask(state, service, data.key, intel.PROBE)
        except intel.Refused as exc:
            raise ApiError(422, "key_not_saved", f"{exc.message} The key was not saved.") from exc
    with state.db.write() as db:
        row = db.get(IntelService, service_id)
        if row is None:
            if not data.key:
                raise ApiError(422, "key_needed", "Enter your key first.")
            row = IntelService(id=service_id, used_on="", used=0, sealed_key="")
            db.add(row)
        if data.key:
            row.sealed_key = state.key.seal(f"intel:{service_id}", data.key)
            row.used_on, row.used = utcnow().date().isoformat(), intel.used_today(row) + 1
            row.last_ok_at, row.problem, row.paused_until = utcnow(), None, None
        row.every_address = data.every_address
        db.flush()
        audit.record(
            db, state.key, user.actor, "intel.turned_on", target_id=service_id,
            detail={
                "name": service.name, "every_address": data.every_address,
                "new_key": data.key is not None,
            },
        )  # fmt: skip
        result = _describe(service, row)
    state.hub.publish("intel")
    return result


@router.delete("/{service_id}", status_code=204)
def turn_off(service_id: str, user: Owner, state: State) -> None:
    """Delete the key and every answer from this service."""
    service = _service(service_id)
    with state.db.write() as db:
        row = db.get(IntelService, service_id)
        if row is None:
            return
        db.delete(row)
        audit.record(
            db, state.key, user.actor, "intel.turned_off", target_id=service_id,
            detail={"name": service.name},
        )  # fmt: skip
    state.hub.publish("intel")


@router.post("/check")
def check(data: IntelCheckIn, _: Owner, state: State) -> IntelCheckOut:
    address = public_address(data.address)
    if address is None:
        raise ApiError(
            422, "not_public", "Enter an internet address, such as 8.8.8.8. Private ones stay here."
        )
    answers, problems = intel.check(state, address)
    return IntelCheckOut(answers=answers, problems=problems)
