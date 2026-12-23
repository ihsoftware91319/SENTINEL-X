"""Makes sure only one agent runs for this account, and lets a window take over from it.

Two at once would write the same history and report everything twice.
"""

import json
import os
import sys
import threading
import time
from pathlib import Path

# The agent in the background may be in the middle of a check, which can take most of a minute.
PATIENCE_SECONDS = 120


def _try_lock(fd: int) -> bool:
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


class Instance:
    def __init__(self, folder: Path) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        self._lock, self._about = folder / "agent.lock", folder / "running.json"
        self._wish = folder / "agent.wish"
        self._fd: int | None = None

    def _acquire(self) -> bool:
        fd = os.open(self._lock, os.O_RDWR | os.O_CREAT, 0o600)
        if not _try_lock(fd):
            os.close(fd)
            return False
        self._fd = fd
        return True

    def holder(self) -> dict | None:
        """What runs now, or None. The system frees the lock even after a crash."""
        if self._fd is None:
            if self._acquire():
                self.release()
                return None
        try:
            return json.loads(self._about.read_text("utf-8"))
        except (OSError, ValueError):
            return {"background": False}

    def take(self, background: bool, stop: threading.Event) -> bool:
        """Become the one that runs. A window may replace the background, nothing else may."""
        if not self._acquire():
            holder = self.holder()
            if background or (holder and not holder["background"]):
                return False
            self._wish.touch()
            try:
                end = time.monotonic() + PATIENCE_SECONDS
                while not self._acquire():
                    if time.monotonic() > end or stop.wait(0.5):
                        return False
            finally:
                self._wish.unlink(missing_ok=True)
        self._about.write_text(json.dumps({"background": background, "pid": os.getpid()}), "utf-8")
        return True

    def asked_to_leave(self) -> bool:
        return self._wish.exists()

    def release(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
