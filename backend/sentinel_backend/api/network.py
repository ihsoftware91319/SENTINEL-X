"""The network of a computer: data used, names it looked up, and who else is at home."""

from datetime import timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Query
from sentinel_core.kinds import InventoryKind
from sqlalchemy import select

from ..errors import ApiError
from ..models import Device, HomeDevice
from ..schemas import HomeDeviceIn, HomeDeviceOut, HomeNetworkOut, OptionIn, OptionsOut, TrafficOut
from ..security import utcnow
from ..services import audit, home, traffic
from .deps import CurrentUser, Owner, State

router = APIRouter(tags=["network"])


@router.get("/devices/{device_id}/traffic")
def device_traffic(
    device_id: str, _: CurrentUser, state: State, days: Annotated[int, Query(ge=1, le=7)] = 1
) -> TrafficOut:
    with state.db.read() as db:
        device = db.get(Device, device_id)
        if device is None:
            raise ApiError(404, "not_found", "That device is not enrolled.")
        since = utcnow() - timedelta(days=days)
        return traffic.read(db, device, since, state.settings.report_interval(device.platform))


@router.get("/network/options")
def options(_: CurrentUser, state: State) -> OptionsOut:
    with state.db.read() as db:
        on = home.wanted(db)
    return OptionsOut(names=InventoryKind.NAMES in on, neighbors=InventoryKind.NEIGHBORS in on)


@router.put("/network/options/{kind}")
def set_option(
    kind: Literal[InventoryKind.NAMES, InventoryKind.NEIGHBORS],
    data: OptionIn, user: Owner, state: State,
) -> OptionsOut:  # fmt: skip
    """Turn a private list on or off. Off also deletes what it brought."""
    with state.db.write() as db:
        home.switch(db, kind, data.enabled)
        audit.record(
            db, state.key, user.actor, "list.switched",
            detail={"list": kind, "enabled": data.enabled},
        )  # fmt: skip
    state.hub.publish("inventory")
    return options(user, state)


@router.get("/network/home")
def home_devices(_: CurrentUser, state: State) -> HomeNetworkOut:
    with state.db.read() as db:
        rows = db.scalars(
            select(HomeDevice).order_by(HomeDevice.router.desc(), HomeDevice.first_at.desc())
        ).all()
        return HomeNetworkOut(items=[HomeDeviceOut.model_validate(r) for r in rows])


@router.patch("/network/home/{home_id}")
def name_device(home_id: int, data: HomeDeviceIn, user: Owner, state: State) -> HomeDeviceOut:
    """Say whose it is. That ends the notice about it and changes nothing on the network."""
    with state.db.write() as db:
        row = db.get(HomeDevice, home_id)
        if row is None:
            raise ApiError(404, "not_found", "That device is no longer listed.")
        row.label, row.state = data.label, "known"
        # Without the name: who is at home is nobody's business, not even in a log.
        audit.record(db, state.key, user.actor, "home.device_known")
        result = HomeDeviceOut.model_validate(row)
    state.hub.publish("inventory")
    return result
