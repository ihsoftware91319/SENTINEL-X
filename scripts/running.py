"""Called by setup.sh: names what still runs from this folder, because that blocks an update.

Windows does not let anyone replace a program that is running. The agent that starts by itself is
left alone: it does not run from the files that are replaced, and restarts after the update. The
server without a window is stopped here, and setup.sh starts it again at the end.
"""

import os
import sys
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent.parent
PROGRAMS = {
    "sentinel-backend": "The server and dashboard (the window where you ran scripts/start.sh)",
    "sentinel-agent": "The agent (the window where you ran sentinel-agent)",
}
BUILD = "An update, setup or dashboard build (the window where you ran it)"


def inside(path: str, folder: Path) -> bool:
    # Windows can name the same folder in a short form such as C:\Users\RUNNER~1.
    real, base = (os.path.normcase(os.path.realpath(p)) for p in (path, folder))
    return Path(real).is_relative_to(base)


def installs(process: psutil.Process) -> bool:
    """Whether this is the pip that setup.sh runs."""
    try:
        python, *rest = process.cmdline() or [""]
    except psutil.Error:
        return False
    # The folder, because on Linux the program itself is a link that leads out of .venv.
    folder = Path(python).parent
    return (
        rest[:2] == ["-m", "pip"]
        and folder.is_absolute()
        and inside(str(folder), ROOT / ".venv")
    )


def program(process: psutil.Process) -> str | None:
    """Which part of SENTINEL X this process is."""
    if installs(process):
        return "pip"
    paths = []
    # Windows hides some of this for programs that run as administrator, but not `exe`.
    for read in (process.exe, process.cmdline):
        try:
            found = read()
        except psutil.Error:
            continue
        paths += [found] if isinstance(found, str) else found
    for path in filter(None, paths):
        name = Path(path).name.lower().removesuffix(".exe")
        if name in PROGRAMS:
            try:
                full = (
                    path if os.path.isabs(path) else os.path.join(process.cwd(), path)
                )
            except psutil.Error:
                continue
            if inside(full, ROOT / ".venv"):
                return name
    if paths and Path(paths[0]).name.lower().removesuffix(".exe") == "node":
        try:
            if inside(process.cwd(), ROOT / "dashboard"):
                return "node"
        except psutil.Error:
            pass
    return None


def pause() -> int:
    """Stops the server that the icon started. Versions before 0.15.0 do not have one."""
    try:
        from sentinel_backend import desktop
    except (ImportError, SystemExit):
        return 0
    sys.argv = [sys.argv[0], "pause"]
    return desktop.main()


def main() -> int:
    found = set()
    for process in psutil.process_iter():
        try:
            found.add(program(process))
        except psutil.Error:
            continue
    found.discard(None)
    if not found:
        return pause()
    if found <= {"node", "pip"}:
        print(
            "STOPPED: another update, setup or dashboard build is running. Nothing was changed."
        )
        print("Wait until its window is done, then try again if it did not say Ready.")
        print("No such window? Then restart the computer and try again.")
        return 1
    print(
        "STOPPED: SENTINEL X is still running, so it cannot be updated. Nothing was changed.\n"
    )
    print("Still running:")
    for name in sorted({PROGRAMS.get(name, BUILD) for name in found}):
        print(f"  - {name}")
    print(
        "\n1. Press Ctrl+C in each of those windows and wait until you can type there again."
    )
    print("2. Run this again: bash scripts/setup.sh")
    print("\nIs the window already closed? Then stop it from Git Bash, opened with")
    print("Run as administrator:")
    for name in sorted(found):
        if sys.platform != "win32":
            print(f"  pkill -f {name if name in PROGRAMS else 'npm'}")
        elif name in PROGRAMS:
            print(f"  taskkill //F //T //IM {name}.exe")
        else:
            print("  Restart the computer to stop an unfinished update or build.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
