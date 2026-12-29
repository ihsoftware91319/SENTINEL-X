"""Asks whether a password leaked. Nothing about it is written down, not even that it was asked."""

from fastapi import APIRouter

from ..errors import ApiError
from ..schemas import LeakIn, LeakOut
from ..services import leaks
from .deps import CurrentUser, State

router = APIRouter(prefix="/leaks", tags=["leaks"])


@router.post("/passwords")
def passwords(data: LeakIn, user: CurrentUser, state: State) -> LeakOut:
    if wait := state.leaks_limit.hit(user.user_id):
        raise ApiError(429, "too_many", f"Wait {wait} seconds before the next check.")
    return LeakOut(found=leaks.look_up(state, data.prefix))
