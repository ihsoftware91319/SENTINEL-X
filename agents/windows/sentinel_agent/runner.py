"""The reporting loop."""

import logging
import random
import threading
import time

import httpx

from . import __version__
from .capabilities import detect
from .client import Client, ServerError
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


def backoff(failures: int) -> float:
    """Exponential with jitter, so many agents do not retry in step."""
    return min(MAX_BACKOFF_SECONDS, 5 * 2 ** min(failures - 1, 10)) * random.uniform(0.7, 1)  # noqa: S311


def run(client: Client, interval: int, stop: threading.Event, once: bool = False) -> None:
    """Report until stopped. Raises Revoked when the owner has revoked this device."""
    failures = 0
    capabilities_due = 0.0
    while not stop.is_set():
        try:
            if time.monotonic() >= capabilities_due:
                report_capabilities(client)
                capabilities_due = time.monotonic() + CAPABILITY_REFRESH_SECONDS
            interval = client.send("POST", "heartbeat", reading())["heartbeat_interval_seconds"]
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
