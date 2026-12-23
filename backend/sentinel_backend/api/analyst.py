"""The AI analyst: ask, read, stop and delete. Nothing here can change a device or an event."""

from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import select

from ..errors import ApiError, too_many
from ..models import AnalystAnswer, AnswerState, Device, Incident, SecurityEvent
from ..schemas import AnalystOut, AnswerOut, AskIn
from ..security import utcnow
from ..services import analyst, audit, evidence
from .deps import CurrentUser, Owner, State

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
    return AnalystOut(
        state=found.state, problem=found.problem, models=found.models or [],
        default_model=analyst.choose(found.models) if found.models else None,
        remote_models=found.remote, suggested=analyst.SUGGESTED, smaller=analyst.SMALLER,
        minutes=analyst.TIME_LIMIT // 60,
    )  # fmt: skip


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
    request = analyst.build(model, data.subject, data.question, ev)
    with state.db.write() as db:
        if db.scalar(select(AnalystAnswer.id).where(AnalystAnswer.state == AnswerState.RUNNING)):
            raise ApiError(409, "busy", "Another answer is being written. Wait for it or stop it.")
        row = AnalystAnswer(
            asked_at=utcnow(), asked_by=user.username, subject=data.subject,
            subject_id=data.subject_id, title=ev.title, model=model, state=AnswerState.RUNNING,
            records=[r.model_dump(mode="json") for r in ev.records], gaps=ev.gaps,
            left_out=ev.left_out,
        )  # fmt: skip
        db.add(row)
        db.flush()
        # Not the question: the audit log can never be erased.
        audit.record(
            db, state.key, user.actor, "analyst.asked",
            detail={"answer": row.id, "about": data.subject, "model": model},
        )  # fmt: skip
        answer_id = row.id
    state.analyst.run(state, answer_id, request, ev, data.question)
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


@router.delete("/answers/{answer_id}", status_code=204)
def remove(answer_id: int, _: Owner, state: State) -> None:
    with state.db.write() as db:
        db.delete(_find(db, answer_id))
    state.analyst.stop(answer_id)
    state.hub.publish("analyst")
