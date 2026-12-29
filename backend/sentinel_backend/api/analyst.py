"""The AI analyst: ask, read, stop and delete. Nothing here can change a device or an event.

`/answers` asks the model on this computer. The online AI is asked in two steps, `/previews` and
then `/previews/{token}/send`, so that nothing leaves this computer that the owner has not seen.
"""

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import select

from ..errors import ApiError, too_many
from ..models import AnalystAnswer, AnswerState, Device, Incident, OnlineAI, SecurityEvent
from ..schemas import (
    AnalystOut,
    AnswerOut,
    AskIn,
    OnlineIn,
    OnlineOut,
    PreviewOut,
    SavedFileOut,
)
from ..security import utcnow
from ..services import analyst, audit, evidence, online, redact
from .deps import CurrentUser, Owner, State
from .timeline import save_with_fingerprint

router = APIRouter(prefix="/analyst", tags=["analyst"])


def _describe(state: State, a: AnalystAnswer) -> AnswerOut:
    job = state.analyst.job
    writing = bool(job and job.answer_id == a.id and job.writing)
    return AnswerOut.model_validate(
        {**{c.key: getattr(a, c.key) for c in AnalystAnswer.__table__.columns}, "writing": writing}
    )


@router.get("")
def overview(_: CurrentUser, state: State) -> AnalystOut:
    """Whether Ollama and a model are there. Only this computer is contacted."""
    found = analyst.status(state)
    with state.db.read() as db:
        row = db.get(OnlineAI, online.ID)
    return AnalystOut(
        state=found.state, problem=found.problem, models=found.models or [],
        default_model=analyst.choose(found.models) if found.models else None,
        remote_models=found.remote, suggested=analyst.SUGGESTED, smaller=analyst.SMALLER,
        minutes=analyst.TIME_LIMIT // 60, online=_describe_online(row),
    )  # fmt: skip


# --- The AI on the internet ------------------------------------------------------------------


def _describe_online(row: OnlineAI | None) -> OnlineOut:
    return OnlineOut(
        name=online.NAME, model=online.MODEL, key_url=online.KEY_URL, enabled=row is not None,
        last_ok_at=row.last_ok_at if row else None, problem=row.problem if row else None,
    )  # fmt: skip


@router.put("/online")
def turn_on(data: OnlineIn, user: Owner, state: State) -> OnlineOut:
    """Save a key after trying it. The try sends nothing about the devices."""
    if wait := state.analyst_limit.hit(user.user_id):
        raise too_many(wait)
    try:
        online.try_key(state, data.key)
    except analyst.Refused as exc:
        raise ApiError(422, "key_not_saved", f"{exc} The key was not saved.") from exc
    with state.db.write() as db:
        row = db.get(OnlineAI, online.ID) or OnlineAI(id=online.ID)
        row.sealed_key = state.key.seal(f"online:{online.ID}", data.key)
        row.last_ok_at, row.problem = utcnow(), None
        db.add(row)
        audit.record(
            db, state.key, user.actor, "analyst.online_on", detail={"name": online.NAME}
        )  # fmt: skip
    state.hub.publish("analyst")
    return _describe_online(row)


@router.delete("/online", status_code=204)
def turn_off(user: Owner, state: State) -> None:
    """Delete the key. Prepared questions can no longer be sent."""
    state.previews.clear()
    with state.db.write() as db:
        row = db.get(OnlineAI, online.ID)
        if row is None:
            return
        db.delete(row)
        audit.record(
            db, state.key, user.actor, "analyst.online_off", detail={"name": online.NAME}
        )  # fmt: skip
    state.hub.publish("analyst")


@router.post("/previews", status_code=201)
def preview(data: AskIn, user: Owner, state: State) -> PreviewOut:
    """Show what a question would send to the online AI. This itself sends nothing."""
    if wait := state.analyst_limit.hit(user.user_id):
        raise too_many(wait)
    with state.db.read() as db:
        if db.get(OnlineAI, online.ID) is None:
            raise ApiError(409, "online_off", "The online AI is off.")
        names = redact.learn(db)
    token = online.prepare(state, data, _collect(state, data), names)
    p = state.previews[token]
    body = p.body.decode()
    return PreviewOut(
        token=token, sent_to=online.NAME, model=online.MODEL, title=p.records.title,
        records=p.sent.records, question=p.question, left_out=p.records.left_out, body=body,
        replaced=sum(x in body for x in p.names.given.values()), expires_at=p.expires_at,
    )  # fmt: skip


@router.post("/previews/{token}/send", status_code=201)
def send(token: str, user: Owner, state: State) -> AnswerOut:
    """Send exactly what the preview showed. Each preview can be sent once."""
    p = state.previews.get(token)
    if p is None or p.expires_at < utcnow():
        raise ApiError(410, "preview_gone", "This preview is too old. Ask again to see a new one.")
    with state.db.read() as db:
        row = db.get(OnlineAI, online.ID)
        active = set(db.scalars(select(Device.id).where(Device.status == "active")))
    if row is None:
        raise ApiError(409, "online_off", "The online AI is off.")
    if any(r.device_id and r.device_id not in active for r in p.records.records):
        raise ApiError(410, "preview_gone", "A device was removed meanwhile. Ask again.")
    produce = online.produce(state, online.unseal(state, row), p)
    return _start(state, user, p.ask, p.records, online.MODEL, produce, online.NAME, token)


@router.get("/answers")
def answers(
    _: CurrentUser, state: State, limit: Annotated[int, Query(ge=1, le=50)] = 20
) -> list[AnswerOut]:
    query = select(AnalystAnswer).order_by(AnalystAnswer.id.desc()).limit(limit)
    with state.db.read() as db:
        return [_describe(state, a) for a in db.scalars(query)]


def _collect(state: State, data: AskIn) -> evidence.Evidence:
    with state.db.read() as db:
        if data.subject == "question":
            return evidence.about_question(db, state.settings, data.question or "")
        if data.subject == "report":
            return evidence.about_period(db, state.settings, data.subject_id or 7, utcnow())
        row = db.get(SecurityEvent if data.subject == "event" else Incident, data.subject_id)
        device = db.get(Device, row.device_id) if row else None
        if row is None or device is None or device.status != "active":
            raise ApiError(404, "not_found", f"That {data.subject} no longer exists.")
        if isinstance(row, SecurityEvent):
            return evidence.about_events(db, state.settings, row.title, row.device_id, [row])
        found = evidence.about_incident(db, state.settings, row)
        return found


@router.post("/answers", status_code=201)
def ask(data: AskIn, user: Owner, state: State) -> AnswerOut:
    """Start an answer. It is written in the background, because a laptop needs minutes for it."""
    if wait := state.analyst_limit.hit(user.user_id):
        raise too_many(wait)
    found = analyst.status(state)
    if found.state != "ready" or not found.models:
        raise ApiError(409, "analyst_not_ready", found.problem or "Ollama is not ready.")
    model = data.model or analyst.choose(found.models)
    # Checked against the list of local models, so one that runs elsewhere cannot be named either.
    if model not in {m.name for m in found.models}:
        raise ApiError(422, "no_such_model", "That model is not on this computer.")
    ev = _collect(state, data)
    produce = analyst.local(
        state, analyst.build(model, data.subject, data.question, ev), ev, data.question
    )
    return _start(state, user, data, ev, model, produce)


def _start(
    state: State, user: Owner, data: AskIn, ev: evidence.Evidence, model: str,
    produce: analyst.Produce, sent_to: str | None = None, token: str | None = None,
) -> AnswerOut:  # fmt: skip
    with state.db.write() as db:
        if db.scalar(select(AnalystAnswer.id).where(AnalystAnswer.state == AnswerState.RUNNING)):
            raise ApiError(409, "busy", "Another answer is being written. Wait for it or stop it.")
        # Writers take turns, so the same preview cannot be sent twice.
        if token and state.previews.pop(token, None) is None:
            raise ApiError(410, "preview_gone", "This was already sent. Ask again.")
        row = AnalystAnswer(
            asked_at=utcnow(), asked_by=user.username, subject=data.subject,
            subject_id=data.subject_id, title=ev.title, model=model, sent_to=sent_to,
            state=AnswerState.RUNNING, records=[r.model_dump(mode="json") for r in ev.records],
            gaps=ev.gaps, left_out=ev.left_out,
        )  # fmt: skip
        db.add(row)
        db.flush()
        # Not the question: the audit log can never be erased.
        detail = {"answer": row.id, "about": data.subject, "model": model}
        if sent_to:
            detail["sent_to"] = sent_to
        audit.record(db, state.key, user.actor, "analyst.asked", detail=detail)
        answer_id = row.id
    state.analyst.run(state, answer_id, produce)
    state.hub.publish("analyst")
    return _describe(state, row)


def _find(db, answer_id: int) -> AnalystAnswer:  # noqa: ANN001
    row = db.get(AnalystAnswer, answer_id)
    if row is None:
        raise ApiError(404, "not_found", "That answer no longer exists.")
    return row


@router.post("/answers/{answer_id}/stop")
def stop(answer_id: int, _: Owner, state: State) -> AnswerOut:
    with state.db.write() as db:
        row = _find(db, answer_id)
        if row.state == AnswerState.RUNNING:
            row.state, row.finished_at = AnswerState.STOPPED, utcnow()
    state.analyst.stop(answer_id)
    state.hub.publish("analyst")
    return _describe(state, row)


@router.post("/answers/{answer_id}/file")
def save_file(answer_id: int, user: Owner, state: State) -> SavedFileOut:
    """The answer with the records behind it, as one file that can be checked later."""
    with state.db.read() as db:
        row = _find(db, answer_id)
        if row.state != AnswerState.DONE or row.result is None:
            raise ApiError(409, "not_done", "Only a finished answer can be saved.")
        html = analyst.paper(row)
    now = utcnow()
    days = row.subject_id if row.subject == "report" and row.subject_id else 0
    return save_with_fingerprint(
        state, user, "report.saved", f"sentinel-x-ai-report-{now.astimezone():%Y-%m-%d-%H%M}.html",
        html, row.asked_at - timedelta(days=days), row.asked_at,
    )  # fmt: skip


@router.delete("/answers/{answer_id}", status_code=204)
def remove(answer_id: int, _: Owner, state: State) -> None:
    with state.db.write() as db:
        db.delete(_find(db, answer_id))
    state.analyst.stop(answer_id)
    state.hub.publish("analyst")
