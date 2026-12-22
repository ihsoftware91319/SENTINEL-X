"""The reporting loop."""

import json
import logging
import random
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx

from . import __version__, firewall
from .capabilities import ProbeError, detect
from .client import Client, ServerError
from .inventory import COLLECTORS, report
from .telemetry import host_facts, reading

log = logging.getLogger("sentinel.agent")

CAPABILITY_REFRESH_SECONDS = 3600
MAX_BACKOFF_SECONDS = 300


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


def report_inventory(client: Client, due: dict[str, float], stop: threading.Event) -> None:
    """Send each list that is due. A list is due again only after it was delivered."""
    for kind, collector in COLLECTORS.items():
        if stop.is_set():
            return
        if time.monotonic() < due.get(kind, 0.0):
            continue
        try:
            client.send("PUT", "inventory", report(kind))
        except ServerError as exc:
            # The server will refuse the same list again, so do not hold up the heartbeat for it.
            if exc.status not in (404, 413, 422):
                raise
            log.warning("server did not accept the %s list (%s)", kind, exc)
        due[kind] = time.monotonic() + collector.every_seconds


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


def run(
    client: Client,
    interval: int,
    stop: threading.Event,
    once: bool = False,
    remember: Callable[[str], None] = lambda _: None,
) -> None:
    """Report until stopped. Raises Revoked when the owner has revoked this device."""
    failures = 0
    capabilities_due = 0.0
    inventory_due: dict[str, float] = {}
    while not stop.is_set():
        try:
            if time.monotonic() >= capabilities_due:
                report_capabilities(client)
                capabilities_due = time.monotonic() + CAPABILITY_REFRESH_SECONDS
            answer = client.send("POST", "heartbeat", reading())
            interval = answer["heartbeat_interval_seconds"]
            if client.server_key is None and (key := answer.get("server_key")):
                client.server_key = key
                remember(key)
            if answer.get("actions_waiting"):
                do_approved(client)
                # Show the new state soon, not at the next regular check.
                inventory_due["firewall"] = capabilities_due = 0.0
            report_inventory(client, inventory_due, stop)
            if failures:
                log.info("connection restored")
            failures = 0
            wait: float = interval
        except ServerError as exc:
            if exc.code == "device_revoked":
                raise Revoked from exc
            if once:
                raise
            failures += 1
            wait = backoff(failures)
            log.warning("server refused the report (%s); retrying in %.0fs", exc, wait)
        except httpx.HTTPError as exc:
            if once:
                raise
            failures += 1
            wait = backoff(failures)
            log.warning("cannot reach server (%s); retrying in %.0fs", type(exc).__name__, wait)
        if once:
            return
        stop.wait(wait)
