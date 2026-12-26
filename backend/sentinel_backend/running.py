"""Makes sure only one server runs, and lets the icon and the update find and stop it.

A server without a window cannot be stopped with Ctrl+C, so it looks for a file that asks it to.
Only the standard library is used, because an update asks before anything new is installed.
"""

import asyncio
import json
import os
import time
from pathlib import Path
from typing import Any

from sentinel_core.local import try_lock

LOOK_SECONDS = 0.5


class Running:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self._lock, self._about = folder / "server.lock", folder / "running.json"
        self._wish = folder / "server.wish"
        self._fd: int | None = None

    def take(self) -> bool:
        """Become the one that runs."""
        self.folder.mkdir(parents=True, exist_ok=True)
        fd = os.open(self._lock, os.O_RDWR | os.O_CREAT, 0o600)
        end = time.monotonic() + 1
        while not try_lock(fd):
            # Whoever only looks holds the lock for a moment as well.
            if time.monotonic() > end:
                os.close(fd)
                return False
            time.sleep(0.05)
        self._fd = fd
        self._about.unlink(missing_ok=True)
        self._wish.unlink(missing_ok=True)
        return True

    def release(self) -> None:
        if self._fd is not None:
            self._about.unlink(missing_ok=True)
            self._wish.unlink(missing_ok=True)
            os.close(self._fd)
            self._fd = None

    def ready(self, **about: Any) -> None:
        """Written once the dashboard answers."""
        self._about.write_text(json.dumps(about), "utf-8")

    def holder(self) -> dict[str, Any] | None:
        """What runs now, or None. It has no "url" while it is still starting."""
        if not self._lock.exists():
            return None
        fd = os.open(self._lock, os.O_RDWR)
        free = try_lock(fd)
        os.close(fd)
        if free:
            return None
        try:
            return json.loads(self._about.read_text("utf-8"))
        except (OSError, ValueError):
            return {}

    def stop(self, patience: float = 30) -> bool:
        """Ask the server that runs to stop. Whether none runs afterwards."""
        end = time.monotonic() + patience
        while self.holder() is not None:
            if time.monotonic() > end:
                self._wish.unlink(missing_ok=True)
                return False
            self._wish.touch()
            time.sleep(0.2)
        self._wish.unlink(missing_ok=True)
        return True

    async def until_asked(self) -> None:
        while not self._wish.exists():  # noqa: ASYNC110 - another process makes the file
            await asyncio.sleep(LOOK_SECONDS)
