"""Sliding-window limiter. In memory: counters reset when the backend restarts."""

import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable


class RateLimiter:
    def __init__(
        self, limit: int, window_seconds: float, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._limit, self._window, self._clock = limit, window_seconds, clock
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _live(self, key: str) -> deque[float]:
        hits = self._hits[key]
        while hits and hits[0] <= self._clock() - self._window:
            hits.popleft()
        return hits

    def hit(self, key: str) -> float | None:
        """Count an attempt. Returns seconds to wait if over the limit, otherwise None."""
        with self._lock:
            if len(self._hits) > 10_000:
                for k in [k for k in self._hits if not self._live(k)]:
                    del self._hits[k]
            hits = self._live(key)
            if len(hits) >= self._limit:
                return max(1.0, hits[0] + self._window - self._clock())
            hits.append(self._clock())
            return None

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
