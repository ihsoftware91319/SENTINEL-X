"""Small things the backend and the agent both need from the computer they run on."""

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


class ProbeError(Exception):
    """The system could not be asked, so nothing is known."""


def powershell(script: str, argument: Any = None) -> Any:
    """Run one of this project's fixed scripts and parse its JSON.

    Scripts are never put together from outside input. Values travel as JSON in an environment
    variable, so PowerShell cannot take them for code.
    """
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")).joinpath(
        "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
    )
    prefix = (
        "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);"
    )
    try:
        run = subprocess.run(  # noqa: S603
            [str(exe), "-NoProfile", "-NonInteractive", "-Command", prefix + script],
            capture_output=True,
            timeout=45,
            env={**os.environ, "SENTINEL_ARGUMENT": json.dumps(argument)},
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProbeError(type(exc).__name__) from exc
    if run.returncode != 0:
        lines = run.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ProbeError(lines[0][:200] if lines else f"exit code {run.returncode}")
    try:
        return json.loads(run.stdout.decode("utf-8") or "null")
    except ValueError as exc:
        raise ProbeError("unreadable output") from exc


def try_lock(fd: int) -> bool:
    """Lock an open file for this process. The system frees it even after a crash."""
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
