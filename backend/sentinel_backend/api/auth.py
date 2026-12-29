import hmac
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import delete, func, select

from .. import __version__
from ..errors import ApiError, too_many
from ..models import User, UserSession
from ..schemas import (
    CodeIn,
    ConfirmIn,
    Health,
    LoginIn,
    PasswordChangeIn,
    SecondStepOut,
    SecondStepStartOut,
    SessionOut,
    SetupIn,
    SpareCodesOut,
    UserOut,
)  # fmt: skip
from ..security import hash_password, hash_token, new_token, utcnow, verify_password
from ..services import audit, second_step
from ..services.audit import Actor
from ..state import AppState
from .deps import COOKIE, CurrentUser, State, check_csrf, client_ip, confirm_password

router = APIRouter()
Csrf = Annotated[None, Depends(check_csrf)]


@router.get("/health", tags=["system"])
def health(state: State) -> Health:
    return Health(version=__version__, setup_required=state.setup_token is not None)


def _open_session(
    db,
    state: AppState,
    user: User,
    request: Request,
    response: Response,  # noqa: ANN001
) -> None:
    now = utcnow()
    token = new_token()
    lifetime = timedelta(hours=state.settings.session_absolute_hours)
    db.add(
        UserSession(
            user_id=user.id,
            token_hash=hash_token(token),
            created_at=now,
            last_seen_at=now,
            expires_at=now + lifetime,
            ip=client_ip(request),
            user_agent=request.headers.get("user-agent", "")[:255],
        )
    )
    response.set_cookie(
        COOKIE,
        token,
        max_age=int(lifetime.total_seconds()),
        httponly=True,
        samesite="strict",
        secure=state.settings.tls_enabled,
        path="/api",
    )


@router.post("/auth/setup", tags=["auth"], status_code=201)
def setup(data: SetupIn, request: Request, response: Response, state: State, _: Csrf) -> UserOut:
    """Create the owner account. Works once, with the token printed on the backend console."""
    ip = client_ip(request)
    if wait := state.login_ip_limit.hit(ip):
        raise too_many(wait)
    expected = state.setup_token
    if expected is None:
        raise ApiError(409, "already_set_up", "This installation already has an owner.")
    if not hmac.compare_digest(expected.encode(), data.setup_token.encode()):
        raise ApiError(403, "wrong_setup_token", "That setup token is not correct.")
    password_hash = hash_password(data.password)
    with state.db.write() as db:
        if db.scalar(select(func.count()).select_from(User)):
            raise ApiError(409, "already_set_up", "This installation already has an owner.")
        user = User(
            username=data.username, password_hash=password_hash, role="owner", created_at=utcnow()
        )
        db.add(user)
        db.flush()
        _open_session(db, state, user, request, response)
        audit.record(
            db, state.key, Actor("user", user.id, user.username, ip), "auth.setup",
            target_id=user.id,
        )  # fmt: skip
        result = UserOut.model_validate(user)
    state.setup_token = None
    return result


@router.post("/auth/login", tags=["auth"])
def login(data: LoginIn, request: Request, response: Response, state: State, _: Csrf) -> UserOut:
    ip = client_ip(request)
    name = data.username.lower()
    # Keyed by account and address together, so a stranger cannot lock the owner out.
    key = f"{name}|{ip}"
    wait = state.login_limit.hit(key) or state.login_ip_limit.hit(ip)
    if wait:
        raise too_many(wait)
    with state.db.read() as db:
        user = db.scalar(select(User).where(func.lower(User.username) == name))
    right = verify_password(user.password_hash if user else None, data.password)
    if right and user and user.second_step and data.code is None:
        # Said only after the right password, so a stranger does not learn that there is one.
        raise ApiError(401, "code_needed", "Enter the code from your authenticator app.")
    ok, detail = right, {}
    with state.db.write() as db:
        if right and user and user.second_step:
            user = db.get_one(User, user.id)
            kind = second_step.accept(state.key, user, data.code or "", utcnow())
            ok = kind is not None
            detail = {"second_step": kind} if ok else {"wrong_code": True}
        if ok and user:
            _open_session(db, state, user, request, response)
            actor = Actor("user", user.id, user.username, ip)
            audit.record(db, state.key, actor, "auth.login", detail=detail)
        else:
            # The typed name is not logged: people paste passwords into the wrong box.
            audit.record(
                db, state.key, Actor("anonymous", None, "Unknown", ip), "auth.login",
                outcome="denied", detail={"known_account": user is not None, **detail},
            )  # fmt: skip
    state.hub.publish("audit")
    if right and not ok:
        raise ApiError(
            401, "wrong_code", "That code is not correct, or it was used before. Wait for the next."
        )
    if not ok or user is None:
        raise ApiError(401, "bad_credentials", "Username or password is not correct.")
    state.login_limit.reset(key)
    return UserOut.model_validate(user)


@router.get("/auth/second-step", tags=["auth"])
def second_step_state(user: CurrentUser, state: State) -> SecondStepOut:
    with state.db.read() as db:
        row = db.get_one(User, user.user_id)
        return SecondStepOut(
            enabled=row.second_step is not None, spare_codes_left=len(row.spare_codes or [])
        )


@router.post("/auth/second-step", tags=["auth"])
def second_step_start(data: ConfirmIn, user: CurrentUser, state: State) -> SecondStepStartOut:
    """A new secret for the app. The old one, if any, works until a code from the new one came."""
    confirm_password(state, user, data.password)
    secret = second_step.new_secret()
    state.second_steps[user.user_id] = (secret, utcnow() + second_step.PENDING)
    return SecondStepStartOut(secret=secret, link=second_step.link(secret, user.username))


@router.post("/auth/second-step/confirm", tags=["auth"])
def second_step_confirm(data: CodeIn, user: CurrentUser, state: State) -> SpareCodesOut:
    """Turn it on, because the app showed the right code. Every other browser is signed out."""
    if wait := state.login_limit.hit(f"code:{user.user_id}"):
        raise too_many(wait)
    now = utcnow()
    secret, until = state.second_steps.get(user.user_id, ("", now))
    if until <= now:
        raise ApiError(409, "start_again", "That took too long. Start again.")
    step = second_step.matching(secret, data.code, now)
    if step is None:
        raise ApiError(
            403, "wrong_code", "That code is not correct. Is the time on your phone right?"
        )
    with state.db.write() as db:
        spare = second_step.turn_on(state.key, db.get_one(User, user.user_id), secret, step)
        db.execute(
            delete(UserSession).where(
                UserSession.user_id == user.user_id, UserSession.id != user.session_id
            )
        )
        audit.record(db, state.key, user.actor, "auth.second_step_on")
    state.second_steps.pop(user.user_id, None)
    state.login_limit.reset(f"code:{user.user_id}")
    return SpareCodesOut(spare_codes=spare)


@router.post("/auth/second-step/off", tags=["auth"], status_code=204)
def second_step_off(data: ConfirmIn, user: CurrentUser, state: State) -> None:
    confirm_password(state, user, data.password)
    with state.db.write() as db:
        second_step.turn_off(db.get_one(User, user.user_id))
        audit.record(db, state.key, user.actor, "auth.second_step_off")


@router.post("/auth/logout", tags=["auth"], status_code=204)
def logout(user: CurrentUser, state: State, response: Response) -> None:
    state.vault.lock(user.session_id)
    with state.db.write() as db:
        db.execute(delete(UserSession).where(UserSession.id == user.session_id))
        audit.record(db, state.key, user.actor, "auth.logout")
    response.delete_cookie(COOKIE, path="/api")


@router.get("/auth/me", tags=["auth"])
def me(user: CurrentUser) -> UserOut:
    return UserOut(id=user.user_id, username=user.username, role=user.role)


@router.post("/auth/password", tags=["auth"], status_code=204)
def change_password(data: PasswordChangeIn, user: CurrentUser, state: State) -> None:
    """Change the password and sign out every other session."""
    confirm_password(state, user, data.current_password)
    new_hash = hash_password(data.new_password)
    with state.db.write() as db:
        db.get_one(User, user.user_id).password_hash = new_hash
        db.execute(
            delete(UserSession).where(
                UserSession.user_id == user.user_id, UserSession.id != user.session_id
            )
        )
        audit.record(db, state.key, user.actor, "auth.password_changed")


@router.get("/auth/sessions", tags=["auth"])
def sessions(user: CurrentUser, state: State) -> list[SessionOut]:
    now = utcnow()
    idle = timedelta(minutes=state.settings.session_idle_minutes)
    with state.db.read() as db:
        rows = db.scalars(
            select(UserSession)
            .where(
                UserSession.user_id == user.user_id,
                UserSession.expires_at > now,
                UserSession.last_seen_at > now - idle,
            )
            .order_by(UserSession.last_seen_at.desc())
        ).all()
    return [
        SessionOut(
            id=s.id, created_at=s.created_at, last_seen_at=s.last_seen_at,
            expires_at=s.expires_at, ip=s.ip, user_agent=s.user_agent,
            current=s.id == user.session_id,
        )
        for s in rows
    ]  # fmt: skip


@router.delete("/auth/sessions", tags=["auth"], status_code=204)
def end_other_sessions(user: CurrentUser, state: State) -> None:
    """Sign out every other browser. The one that asks stays signed in."""
    with state.db.write() as db:
        gone = db.execute(
            delete(UserSession).where(
                UserSession.user_id == user.user_id, UserSession.id != user.session_id
            )
        ).rowcount
        audit.record(db, state.key, user.actor, "auth.other_sessions_ended", detail={"count": gone})


@router.delete("/auth/sessions/{session_id}", tags=["auth"], status_code=204)
def end_session(session_id: str, user: CurrentUser, state: State) -> None:
    with state.db.write() as db:
        found = db.scalar(
            select(UserSession).where(
                UserSession.id == session_id, UserSession.user_id == user.user_id
            )
        )
        if found is None:
            raise ApiError(404, "not_found", "That session has already ended.")
        db.delete(found)
        audit.record(db, state.key, user.actor, "auth.session_ended", target_id=session_id)
