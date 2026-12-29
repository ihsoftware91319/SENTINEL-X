"""The main loop: check this computer, then report to the backend if there is one."""

import json
import logging
import random
import threading
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any

import httpx
from sentinel_core.private import dbapi2 as sqlite3

from . import __version__, drill, firewall
from .capabilities import ProbeError, detect
from .client import Client, ServerError
from .guard import Guard
from .history import Event, History
from .telemetry import host_facts, reading

log = logging.getLogger("sentinel.agent")

CAPABILITY_REFRESH_SECONDS = 3600
# Short, because the owner may be looking at the dashboard that just started.
MAX_BACKOFF_SECONDS = 60
VERDICT_REFRESH_SECONDS = 300
EVENTS_PER_REQUEST = 50


class Revoked(Exception):
    pass


def report_capabilities(client: Client) -> None:
    client.send(
        "PUT",
        "capabilities",
        {
            "agent_version": __version__,
            "os_version": host_facts()["os_version"],
            "capabilities": detect(),
        },
    )


def send_lists(client: Client, outbox: dict[str, dict[str, Any]], stop: threading.Event) -> None:
    """Send the newest list of each kind. It stays in the outbox until it was delivered."""
    for kind in list(outbox):
        if stop.is_set():
            return
        try:
            client.send("PUT", "inventory", outbox[kind])
        except ServerError as exc:
            # The server will refuse the same list again, so do not hold up the heartbeat for it.
            if exc.status not in (404, 413, 422):
                raise
            log.warning("server did not accept the %s list (%s)", kind, exc)
        del outbox[kind]


def _deliver(client: Client, history: History, events: list[Event]) -> str | None:
    """Send events and return the owner's verdicts, still as text. None when they were refused."""
    try:
        answer = client.send("POST", "events", {"events": [e.report() for e in events]})
    except ServerError as exc:
        if exc.status not in (413, 422) or not events:
            raise
        if len(events) == 1:
            # It would be refused forever. It stays in the history on this computer.
            log.warning("server did not accept an event (%s): %s", exc, events[0].title)
            history.confirmed(events)
            return None
        # One bad event must not hold up the others.
        answers = [_deliver(client, history, [e]) for e in events]
        return next((a for a in reversed(answers) if a), None)
    # Whoever else answers at this address must not make the queue forget anything.
    if not client.is_from_server(answer["payload"].encode(), answer["signature"]):
        raise ServerError(502, "not_our_server", "the answer is not signed by your backend")
    history.confirmed(events)
    return answer["payload"]


def catch_up(client: Client, history: History, stop: threading.Event) -> None:
    """Send every event that waits, then take over the owner's verdicts."""
    history.belongs_to(client.device_id)
    payload = None
    while not stop.is_set():
        events = history.waiting(EVENTS_PER_REQUEST)
        payload = _deliver(client, history, events) or payload
        if len(events) < EVENTS_PER_REQUEST:
            break
    if payload is None:
        return
    data = json.loads(payload)
    if data["purpose"] != "SENTINELX-VERDICTS-V1" or data["device"] != client.device_id:
        raise ServerError(502, "not_our_server", "the answer is meant for another computer")
    history.judged(
        datetime.fromisoformat(data["issued"]),
        {k: (state, datetime.fromisoformat(at)) for k, (state, at) in data["verdicts"].items()},
    )


def carry_out(client: Client, envelope: dict[str, Any]) -> tuple[bool, str]:
    """Do one approved change, if it is really for this computer, still valid and allowed."""
    payload = envelope["payload"].encode()
    if not client.is_from_server(payload, envelope["signature"]):
        return False, "Refused: not signed by the backend this computer was enrolled with."
    try:
        action = json.loads(payload)
        if action["purpose"] != "SENTINELX-ACTION-V1" or action["device"] != client.device_id:
            return False, "Refused: the approval is for another computer."
        if time.time() >= action["expires"]:
            return False, "Refused: the approval has expired."
        done = firewall.apply(action["id"], action["kind"], action["target"], client.server)
        return True, done
    except firewall.Refused as exc:
        return False, f"Refused: {exc}"
    except (ProbeError, OSError) as exc:
        return False, f"Windows did not make the change: {exc}"
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"The request could not be read: {type(exc).__name__}"


def do_approved(client: Client) -> None:
    for envelope in client.send("POST", "actions", {}):
        ok, detail = carry_out(client, envelope)
        log.log(logging.INFO if ok else logging.WARNING, "approved change: %s", detail)
        try:
            result = {"ok": ok, "detail": detail[:500]}
            client.send("POST", f"actions/{envelope['id']}/result", result)
        except ServerError as exc:
            # Deleted or withdrawn meanwhile. Sending it again would not help.
            if exc.status not in (404, 409, 422):
                raise
            log.warning("server did not accept the result (%s)", exc)


def backoff(failures: int) -> float:
    """Exponential with jitter, so many agents do not retry in step."""
    return min(MAX_BACKOFF_SECONDS, 5 * 2 ** min(failures - 1, 10)) * random.uniform(0.7, 1)  # noqa: S311


class Link:
    """Everything that needs the backend. Losing it never holds up the checks in guard.py."""

    def __init__(
        self, client: Client, interval: int, guard: Guard, remember: Callable[[str], None]
    ) -> None:
        self.client, self.interval, self.guard = client, interval, guard
        self._remember = remember
        self.due = 0.0
        self._failures = 0
        self._capabilities_due = self._events_due = self._events_blocked = 0.0
        self._state_seen: tuple[int, int] | None = None

    def greet(self, stop: threading.Event) -> None:
        """Before the checks, so that the owner's verdicts are known when they run."""
        state = (self.guard.files.revision if self.guard.files else 0, drill.revision())
        if time.monotonic() >= self._capabilities_due or state != self._state_seen:
            report_capabilities(self.client)
            self._state_seen = state
            self._capabilities_due = time.monotonic() + CAPABILITY_REFRESH_SECONDS
        answer = self.client.send("POST", "heartbeat", reading())
        self.interval = answer["heartbeat_interval_seconds"]
        # An older backend does not name any, so none is read.
        self.guard.want(answer.get("optional_lists", ()))
        if self.client.server_key is None and (key := answer.get("server_key")):
            self.client.server_key = key
            self._remember(key)
        if answer.get("actions_waiting"):
            do_approved(self.client)
            # Show the new state soon, not at the next regular check.
            self.guard.soon("firewall")
            self._capabilities_due = 0.0
        self.catch_up(stop)

    def catch_up(self, stop: threading.Event) -> None:
        now = time.monotonic()
        if now < self._events_blocked:
            return
        if now < self._events_due and not self.guard.history.waiting(1):
            return
        try:
            catch_up(self.client, self.guard.history, stop)
            self._events_due = time.monotonic() + VERDICT_REFRESH_SECONDS
        except ServerError as exc:
            if exc.code == "not_our_server":
                log.warning("events are kept back: %s", exc)
            elif exc.status in (404, 405):
                log.info("events are kept back: the backend is older than 0.6.0, update it")
            else:
                raise
            # The rest of the report does not depend on this.
            self._events_blocked = time.monotonic() + VERDICT_REFRESH_SECONDS

    def deliver_lists(self, stop: threading.Event) -> None:
        send_lists(self.client, self.guard.outbox, stop)

    def deliver(self, stop: threading.Event) -> None:
        self.deliver_lists(stop)
        self.catch_up(stop)
        if self._failures:
            log.info("connection restored")
        self._failures = 0
        self.due = time.monotonic() + self.interval

    def lost(self, exc: Exception) -> None:
        self._failures += 1
        wait = backoff(self._failures)
        self.due = time.monotonic() + wait
        if isinstance(exc, ServerError):
            log.warning("server refused the report (%s); retrying in %.0fs", exc, wait)
        else:
            log.warning("cannot reach server (%s); retrying in %.0fs", type(exc).__name__, wait)


def attempt(step: Callable[[threading.Event], None], stop: threading.Event) -> Exception | None:
    """Whatever the backend does, or something else that answers in its place, the checks go on."""
    try:
        step(stop)
    except (ServerError, httpx.HTTPError) as exc:
        return exc
    except (KeyError, TypeError, ValueError) as exc:
        return ServerError(502, "unreadable", f"the answer was not understood: {exc!r}")
    except sqlite3.Error as exc:
        return ServerError(500, "history", f"the local history could not be used: {exc}")
    return None


def pause(seconds: float, stop: threading.Event, leave: Callable[[], bool]) -> bool:
    """Wait, but notice soon when this agent should make way. Returns whether it should."""
    end = time.monotonic() + seconds
    while not stop.is_set():
        if leave():
            return True
        if (left := end - time.monotonic()) <= 0:
            return False
        stop.wait(min(2, left))
    return False


def run(
    client: Client | None,
    interval: int,
    stop: threading.Event,
    once: bool = False,
    remember: Callable[[str], None] = lambda _: None,
    guard: Guard | None = None,
    connect: Callable[[str | None], Client | None] = lambda _: None,
    leave: Callable[[], bool] = lambda: False,
) -> None:
    """Protect until stopped, and report while there is a backend to report to.

    `connect` is asked for a client while there is none. It gets the id of a revoked device, which
    is of no use any more. With `once`, a problem with the backend is raised after the checks.
    """
    guard = guard or Guard(History())
    link = Link(client, interval, guard, remember) if client else None
    revoked: str | None = None
    while not stop.is_set():
        if link is None and (client := connect(revoked)):
            link = Link(client, interval, guard, remember)
        problem: Exception | None = None
        report_now = link is not None and time.monotonic() >= link.due
        if link and report_now:
            problem = attempt(link.greet, stop)

        def send_finished(link: Link | None = link if report_now else None) -> None:
            nonlocal problem
            if link and problem is None:
                problem = attempt(link.deliver_lists, stop)

        guard.check(stop, link is not None, send_finished)
        if link and report_now and problem is None:
            problem = attempt(link.deliver, stop)
        if link and problem:
            if isinstance(problem, ServerError) and problem.code == "device_revoked":
                if once:
                    raise Revoked from problem
                log.warning(
                    "The owner revoked this device. Reporting has stopped. This computer keeps "
                    "checking itself."
                )
                revoked = link.client.device_id
                link.client.close()
                link = None
            elif once:
                raise problem
            else:
                link.lost(problem)
        if once:
            return
        due = guard.next_due(link is not None)
        due = min(due, link.due if link else time.monotonic() + interval)
        if pause(max(1.0, due - time.monotonic()), stop, leave):
            return
