import hmac
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import delete, func, select

from .. import __version__
from ..errors import ApiError, too_many
from ..models import User, UserSession
from ..schemas import Health, LoginIn, PasswordChangeIn, SessionOut, SetupIn, UserOut
from ..security import hash_password, hash_token, new_token, utcnow, verify_password
from ..services import audit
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
    ok = verify_password(user.password_hash if user else None, data.password)
    with state.db.write() as db:
        if ok and user:
            _open_session(db, state, user, request, response)
            actor = Actor("user", user.id, user.username, ip)
            audit.record(db, state.key, actor, "auth.login")
        else:
            # The typed name is not logged: people paste passwords into the wrong box.
            audit.record(
                db, state.key, Actor("anonymous", None, "Unknown", ip), "auth.login",
                outcome="denied", detail={"known_account": user is not None},
            )  # fmt: skip
    state.hub.publish("audit")
    if not ok or user is None:
        raise ApiError(401, "bad_credentials", "Username or password is not correct.")
    state.login_limit.reset(key)
    return UserOut.model_validate(user)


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
