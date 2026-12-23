"""The optional AI on the internet: Groq, with a key of the owner.

Off until the owner saves a key. Even then nothing is sent by itself: `prepare` builds the exact
request with private names replaced, the owner reads it, and only that request can be sent, once.

The answer is trusted as little as one from this computer. It goes through the same `check`, against
the records as they were sent, before the private names are put back.

Groq was chosen because it has a free plan, and because section 4.2 of its services agreement
forbids training on what is sent. It speaks the format of OpenAI, so another company with that
format needs little more than other constants here.
"""

import asyncio
import json
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

import httpx
from sqlalchemy import update

from ..errors import ApiError
from ..models import OnlineAI
from ..schemas import AskIn, ResultOut
from ..security import utcnow
from . import analyst, redact
from .analyst import Refused
from .evidence import Evidence, clean

if TYPE_CHECKING:
    from ..state import AppState

log = logging.getLogger("sentinel.online")

ID, NAME, MODEL = "groq", "Groq", "openai/gpt-oss-120b"
KEY_URL = "https://console.groq.com/keys"
BASE_URL = "https://api.groq.com/openai/v1"
TIME_LIMIT = 90
# The free plan counts the question and this together, up to 8,000 a minute.
ANSWER_TOKENS = 1600
MAX_BYTES = 1_000_000
PREVIEW_LIFETIME = timedelta(minutes=10)
MAX_PREVIEWS = 5


@dataclass(frozen=True)
class Preview:
    expires_at: datetime
    # Exactly these bytes are sent.
    body: bytes
    ask: AskIn
    # As stored on this computer, and as sent.
    records: Evidence
    sent: Evidence
    question: str | None
    names: redact.Redactor


def _strict(schema: Any) -> Any:
    """The same form in the subset that Groq enforces. `check` enforces the rest."""
    if isinstance(schema, list):
        return [_strict(s) for s in schema]
    if not isinstance(schema, dict):
        return schema
    out = {k: _strict(v) for k, v in schema.items() if k not in ("minItems", "maxItems")}
    if out.get("type") == "object":
        out["additionalProperties"] = False
    return out


def prepare(state: "AppState", ask: AskIn, ev: Evidence, names: redact.Redactor) -> str:
    """Keep the request for the owner to look at. Returns the token that sends it."""
    sent, question = redact.hide_all(names, ev, ask.question)
    built = analyst.build(MODEL, ask.subject, question, sent)
    system, user = built["messages"]
    body = {
        "model": MODEL,
        "messages": [{**system, "content": system["content"] + redact.NOTE}, user],
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "answer", "strict": True, "schema": _strict(built["format"])},
        },
        "reasoning_effort": "low",
        "max_completion_tokens": ANSWER_TOKENS,
        "temperature": 0.2,
    }
    now, token = utcnow(), secrets.token_urlsafe(24)
    for old in [t for t, p in list(state.previews.items()) if p.expires_at < now]:
        state.previews.pop(old, None)
    while len(state.previews) >= MAX_PREVIEWS:
        state.previews.pop(next(iter(state.previews)), None)
    state.previews[token] = Preview(
        now + PREVIEW_LIFETIME, json.dumps(body, ensure_ascii=False, indent=1).encode(),
        ask, ev, sent, question, names,
    )  # fmt: skip
    return token


# --- Talking to it ---------------------------------------------------------------------------


def _options(state: "AppState", key: str) -> dict[str, Any]:
    return {
        "transport": state.online_transport, "follow_redirects": False,
        "timeout": httpx.Timeout(TIME_LIMIT, connect=15),
        "headers": {
            "Authorization": f"Bearer {key}", "Content-Type": "application/json",
            "User-Agent": "SENTINEL-X",
        },
    }  # fmt: skip


BAD_KEY = f"{NAME} did not accept the key."


def _problem(response: httpx.Response, body: Any) -> str | None:
    """Why there is no answer, in words for the owner. None when there is one."""
    status = response.status_code
    if status == 200:
        return None
    error = body.get("error") if isinstance(body, dict) else None
    code = str(error.get("code")) if isinstance(error, dict) else ""
    # What it says can quote the request, so only its short code goes to the log.
    log.warning("%s refused: %s %s", NAME, status, clean(code, 60))
    if status == 401:
        return BAD_KEY
    if status == 403:
        return (
            f"{NAME} refused the connection. It may not serve your network or country. A VPN can "
            "also be the reason."
        )
    if status == 429:
        wait = response.headers.get("retry-after", "")
        after = f" Try again in {int(wait) + 1} seconds." if wait.isdecimal() else ""
        if after and int(wait) > 120:
            after = f" Try again in about {int(wait) // 60 + 1} minutes."
        return f"The free limit of {NAME} is used up for now.{after or ' Try again later.'}"
    if status == 413:
        return f"The question was too large for the free plan of {NAME}."
    if code in ("json_validate_failed", "json_validation_failed"):
        return "The model did not keep to the form it was given. Ask again."
    if status == 404 or code in ("model_not_found", "model_decommissioned"):
        return f"{NAME} no longer offers the model {MODEL}. Update SENTINEL X."
    if status >= 500:
        return f"{NAME} has a problem of its own right now. Try again later."
    return f"{NAME} did not accept the question."


def _read(response: httpx.Response) -> Any:
    if len(response.content) > MAX_BYTES:
        raise ValueError("too large")
    try:
        return response.json()
    except ValueError:
        if response.status_code == 200:
            raise
        return None


UNREACHABLE = f"{NAME} could not be reached. Is this computer connected to the internet?"
NOT_UNDERSTOOD = f"{NAME} gave an answer that SENTINEL X does not understand."


def try_key(state: "AppState", key: str) -> None:
    """Ask only which models there are. Nothing about the devices is sent. Raises Refused."""
    try:
        with httpx.Client(**_options(state, key)) as http:
            response = http.get(f"{BASE_URL}/models")
        body = _read(response)
        if problem := _problem(response, body):
            raise Refused(problem)
        if MODEL not in {m["id"] for m in body["data"]}:
            raise Refused(f"{NAME} does not offer the model {MODEL} with this key.")
    except httpx.HTTPError as exc:
        raise Refused(UNREACHABLE) from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise Refused(NOT_UNDERSTOOD) from exc


def unseal(state: "AppState", row: OnlineAI) -> str:
    try:
        return state.key.unseal(f"online:{ID}", row.sealed_key)
    except ValueError as exc:
        raise ApiError(
            409, "key_unreadable", "The saved key cannot be read. Enter it again."
        ) from exc


async def _generate(state: "AppState", key: str, body: bytes) -> str:
    try:
        async with (
            asyncio.timeout(TIME_LIMIT), httpx.AsyncClient(**_options(state, key)) as http
        ):  # fmt: skip
            response = await http.post(f"{BASE_URL}/chat/completions", content=body)
        answer = _read(response)
        if problem := _problem(response, answer):
            await asyncio.to_thread(_note, state, problem if problem == BAD_KEY else None)
            raise Refused(problem)
        [choice] = answer["choices"]
        text = choice["message"]["content"]
        if choice["finish_reason"] == "length":
            raise Refused("The answer became too long and was cut off. Ask again.")
        if not isinstance(text, str) or len(text) > analyst.MAX_ANSWER_CHARS:
            raise ValueError("no text")
    except TimeoutError as exc:
        raise Refused(f"{NAME} did not answer within {TIME_LIMIT} seconds.") from exc
    except httpx.HTTPError as exc:
        raise Refused(UNREACHABLE) from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise Refused(NOT_UNDERSTOOD) from exc
    await asyncio.to_thread(_note, state, None, ok=True)
    return text


def _note(state: "AppState", problem: str | None, *, ok: bool = False) -> None:
    values: dict[str, Any] = {"problem": problem}
    if ok:
        values["last_ok_at"] = utcnow()
    with state.db.write() as db:
        db.execute(update(OnlineAI).where(OnlineAI.id == ID).values(**values))


def _restore(names: redact.Redactor, result: ResultOut) -> ResultOut:
    out = result.model_copy(deep=True)
    for s in [*([out.summary] if out.summary else []), *out.statements]:
        s.text = names.restore(s.text)
    out.unknown = [names.restore(u) for u in out.unknown]
    return out


def produce(state: "AppState", key: str, p: Preview) -> analyst.Produce:
    async def _produce(_: analyst.Job) -> ResultOut:
        text = await _generate(state, key, p.body)
        return _restore(p.names, analyst.check(text, p.sent, p.question))

    return _produce
