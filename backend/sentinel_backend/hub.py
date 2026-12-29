"""Pushes change notifications to open dashboards. Carries identifiers only, never telemetry."""

import asyncio
import logging

log = logging.getLogger("sentinel.hub")


class Hub:
    def __init__(self) -> None:
        self._queues: set[asyncio.Queue[dict[str, str]]] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def start(self) -> None:
        self._loop = asyncio.get_running_loop()

    @property
    def listeners(self) -> int:
        return len(self._queues)

    def subscribe(self) -> asyncio.Queue[dict[str, str]]:
        q: asyncio.Queue[dict[str, str]] = asyncio.Queue(maxsize=100)
        self._queues.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, str]]) -> None:
        self._queues.discard(q)

    def publish(self, topic: str) -> None:
        """Safe to call from the worker threads that run request handlers."""
        if self._loop and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._fan_out, {"topic": topic})

    def _fan_out(self, event: dict[str, str]) -> None:
        for q in self._queues:
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                log.warning("dashboard is not reading events; dropping one")
