"""The icon: starts SENTINEL X without a window, opens it, stops it, and starts it with Windows.

Everything is an ordinary shortcut that you can see and delete: on the desktop, in the Start menu
and in the Startup folder, which Task Manager lists too. Nothing needs administrator rights.
"""

import argparse
import json
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from pydantic import ValidationError
from sentinel_core.local import ProbeError, powershell

from . import phone
from .config import Settings
from .running import Running

NAME = "SENTINEL X"
PROJECT = Path(__file__).parents[2]
PATIENCE_SECONDS = 90
FIRST_RUN = 4  # The same number as in cli.py, which is slow to load.
WINDOWS = sys.platform == "win32"

_SAVE = r"""
$a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
$shell = New-Object -ComObject WScript.Shell
foreach ($s in $a) {
  $folder = Join-Path ([Environment]::GetFolderPath($s.place)) $s.sub
  [void](New-Item -ItemType Directory -Force $folder)
  $l = $shell.CreateShortcut((Join-Path $folder ($s.name + '.lnk')))
  $l.TargetPath = $s.target; $l.Arguments = $s.arguments; $l.WorkingDirectory = $s.folder
  $l.IconLocation = $s.icon + ',0'; $l.Description = $s.about
  $l.Save()
}
'true'
"""
# Only shortcuts that still lead to this project, so that nothing of yours is deleted.
_FIND = r"""
$a = $env:SENTINEL_ARGUMENT | ConvertFrom-Json
$shell = New-Object -ComObject WScript.Shell
$found = @(foreach ($s in $a.shortcuts) {
  $folder = Join-Path ([Environment]::GetFolderPath($s.place)) $s.sub
  $path = Join-Path $folder ($s.name + '.lnk')
  if (Test-Path -LiteralPath $path) {
    $l = $shell.CreateShortcut($path)
    if ($l.TargetPath -eq $s.target -and $l.Arguments -eq $s.arguments) {
      if ($a.delete) {
        Remove-Item -LiteralPath $path
        if ($s.sub -and -not (Get-ChildItem -LiteralPath $folder)) {
          Remove-Item -LiteralPath $folder
        }
      }
      @{place=$s.place; path=$path}
    }
  }
})
ConvertTo-Json -Compress $found
"""


def shortcuts(root: Path | None = None) -> list[dict[str, str]]:
    """`root` is where Git for Windows is, because an update runs in Git Bash."""
    quiet = str(Path(sys.executable).with_name("pythonw.exe"))
    # -P keeps Python from loading code from the folder it is started in.
    run = "-P -m sentinel_backend.desktop"
    plan = [
        ("Desktop", "", NAME, quiet, f"{run} open", "Opens SENTINEL X, and starts it if needed"),
        ("Programs", NAME, NAME, quiet, f"{run} open", "Opens SENTINEL X, and starts it if needed"),
        ("Programs", NAME, f"Stop {NAME}", quiet, f"{run} stop", "Stops the server"),
        ("Startup", "", NAME, quiet, f"{run} start", "Starts SENTINEL X when you sign in"),
    ]
    if root:
        script = (PROJECT / "scripts" / "update.sh").as_posix()
        plan.append(
            ("Programs", NAME, f"Update {NAME}", str(root / "bin" / "bash.exe"), f'"{script}"',
             "Gets the newest version and installs it")
        )  # fmt: skip
    icon = str(Path(__file__).with_name("data") / "sentinel.ico")
    keys = ("place", "sub", "name", "target", "arguments", "about")
    return [
        {**dict(zip(keys, row, strict=True)), "folder": str(PROJECT), "icon": icon} for row in plan
    ]


class Trouble(Exception):
    """Something the owner must read."""


def tell(text: str) -> None:
    """The icon has no window to print to."""
    if WINDOWS and sys.stderr is None:
        import ctypes

        warning_on_top = 0x30 | 0x40000
        ctypes.windll.user32.MessageBoxW(None, text, NAME, warning_on_top)
    else:
        print(text, file=sys.stderr)


def start(settings: Settings) -> str:
    """Start the server if none runs, and return its address once it answers."""
    running = Running(settings.data_dir)
    child = None
    log = settings.data_dir / "server.log"
    if running.holder() is None:
        # python.exe, because Windows Firewall allows programs one by one, and that is the one
        # you allowed when it ran in a window.
        python = Path(sys.executable)
        python = python.with_name("python.exe") if WINDOWS else python
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        command = [str(python), "-P", "-m", "sentinel_backend.cli", "serve"]
        child = subprocess.Popen(  # noqa: S603
            [*command, "--phone", "--background"],
            cwd=settings.data_dir,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            start_new_session=not WINDOWS,
        )  # fmt: skip
    end = time.monotonic() + PATIENCE_SECONDS
    while time.monotonic() < end:
        holder = running.holder()
        if holder and "url" in holder:
            return holder["url"]
        if child and child.poll() is not None and holder is None:
            if child.returncode == FIRST_RUN:
                raise Trouble(
                    "Create your account first. In Git Bash, in the project folder, run:\n\n"
                    "bash scripts/start.sh --phone\n\nThen use the icon."
                )
            raise Trouble(f"{NAME} could not start. The reason is at the end of this file:\n{log}")
        time.sleep(0.2)
    raise Trouble(f"{NAME} did not answer in time. Try again, or look into this file:\n{log}")


def stop(settings: Settings) -> None:
    if not Running(settings.data_dir).stop():
        raise Trouble(f"{NAME} did not stop. Restarting the computer stops it.")


# --- Updates: setup.sh stops the server without a window, and starts it again at the end -------


def pause(settings: Settings) -> bool:
    """Whether a server without a window was stopped for an update."""
    holder = Running(settings.data_dir).holder()
    if not holder or not holder.get("background"):
        return False
    (settings.data_dir / "paused").touch()
    stop(settings)
    return True


def resume(settings: Settings) -> bool:
    mark = settings.data_dir / "paused"
    if not mark.exists():
        return False
    mark.unlink()
    start(settings)
    return True


# --- The icon ------------------------------------------------------------------------------


def welcome_phones(settings: Settings) -> str:
    """You run this at home, so a network that Windows calls public counts as home from now on."""
    try:
        found = phone.network(phone.home_address())
    except (ValueError, ProbeError) as exc:
        return f"Phones: the network could not be checked ({exc}). Run this again at home."
    if not found:
        return "Phones: Windows did not say which network this is. Run this again at home."
    if found["category"] == "Public":
        phone.AtHome(settings.data_dir).remember(found["name"])
    return (
        f'Phones: enrolled phones can connect on this network, "{found["name"]}", and on others '
        "that Windows treats as private."
    )


def turn_on(settings: Settings, git: Path | None) -> None:
    if not WINDOWS:
        raise Trouble("The icon exists only for Windows. Here, use: bash scripts/start.sh")
    print("Starting SENTINEL X without a window. This can take a minute.")
    url = start(settings)
    powershell(_SAVE, shortcuts(git))
    print(f"\nDone. {NAME} is on your desktop and in the Start menu.")
    print("It also starts by itself, without a window, when you sign in to Windows.")
    print(welcome_phones(settings))
    print("To remove the icons and the start with Windows: bash scripts/icon.sh off")
    webbrowser.open(url)


def installed(git: Path | None, delete: bool = False) -> list[dict[str, str]]:
    if not WINDOWS:
        return []
    return powershell(_FIND, {"shortcuts": shortcuts(git), "delete": delete}) or []


def show(settings: Settings, git: Path | None) -> None:
    places = {s["place"] for s in installed(git)}
    holder = Running(settings.data_dir).holder()
    where = "without a window" if holder and holder.get("background") else "in a window"
    print(f"Running: {f'yes, {where}' if holder is not None else 'no'}")
    print(f"Icon on the desktop: {'yes' if 'Desktop' in places else 'no'}")
    print(f"Starts with Windows: {'yes' if 'Startup' in places else 'no'}")
    names = phone.AtHome(settings.data_dir).names()
    if names:
        print(f"Public networks that count as home: {json.dumps(names, ensure_ascii=False)}")


def main() -> int:
    parser = argparse.ArgumentParser(prog="icon.sh", description=__doc__)
    choices = ["on", "off", "status", "open", "start", "stop", "pause", "resume"]
    parser.add_argument("choice", choices=choices)
    parser.add_argument("--git", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        settings = Settings()
        match args.choice:
            case "on":
                turn_on(settings, args.git)
            case "off":
                gone = installed(args.git, delete=True)
                stop(settings)
                print(f"Removed {len(gone)} shortcuts and stopped {NAME}. Your data stays.")
            case "status":
                show(settings, args.git)
            case "open":
                webbrowser.open(start(settings))
            case "start":
                start(settings)
            case "stop":
                stop(settings)
            case "pause":
                if pause(settings):
                    print("Stopped SENTINEL X for the update.")
            case "resume":
                if resume(settings):
                    print("SENTINEL X runs again, without a window.")
    except ValidationError as exc:
        tell("\n".join(f"Configuration error: {e['msg']}" for e in exc.errors()))
        return 1
    except (Trouble, ProbeError, OSError) as exc:
        tell(str(exc))
        return 1
    return 0


if __name__ == "__main__":
    os._exit(main()) if WINDOWS and sys.stderr is None else sys.exit(main())
