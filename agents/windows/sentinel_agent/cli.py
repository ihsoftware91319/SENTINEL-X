"""sentinel-agent: checks this computer, and reports to your dashboard if you have linked one."""

import argparse
import json
import logging
import os
import signal
import socket
import sys
import threading
import time
from datetime import datetime
from importlib import metadata
from logging.handlers import RotatingFileHandler
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric import ec
from sentinel_core.private import dbapi2 as sqlite3

from . import __version__, alerts, autostart, drill, local_report, privacy, watch
from .capabilities import ProbeError, detect
from .client import Client, ServerError, check_server_url
from .firewall import Refused, remove_all
from .guard import Guard
from .history import History
from .instance import Instance
from .inventory import report
from .runner import Revoked, run
from .store import KEY_STORAGE, Enrollment, Store
from .telemetry import host_facts

log = logging.getLogger("sentinel.agent")

LOG_FORMAT = "%(asctime)s %(levelname)s %(message)s"
HISTORY = "history.db"


def fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def enroll(store: Store, args: argparse.Namespace) -> int:
    if store.load():
        return fail("This computer is already enrolled. Run `sentinel-agent forget` first.")
    server = check_server_url(args.server)
    ca_pem = args.ca.read_text("utf-8") if args.ca else None
    code = args.code or input("Enrollment code from the dashboard: ")
    key = ec.generate_private_key(ec.SECP256R1())
    client = Client(server, key, ca_pem=ca_pem)
    result = client.send(
        "POST",
        "enroll",
        {
            "code": code.strip(),
            "name": args.name or socket.gethostname(),
            "agent_version": __version__,
            "public_key": client.public_key_pem(),
            "key_storage": KEY_STORAGE,
            **host_facts(),
        },
    )
    name = args.name or socket.gethostname()
    store.save(
        Enrollment(
            server,
            result["device_id"],
            name,
            ca_pem,
            result["heartbeat_interval_seconds"],
            result.get("server_key"),
        ),
        key,
    )
    if Instance(store.dir).holder():
        print(f"Enrolled as {name}. The agent that is running starts reporting within a minute.")
    else:
        print(f"Enrolled as {name}. Start reporting with: sentinel-agent run")
    return 0


def installed_version() -> str | None:
    """What scripts/setup.sh installed last. None while it is being replaced."""
    try:
        return metadata.version("sentinel-agent")
    except metadata.PackageNotFoundError:
        return None


def protect(store: Store, once: bool, background: bool) -> int:
    stop = threading.Event()
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stop.set())
    instance = Instance(store.dir)
    if not background and (holder := instance.holder()) and holder["background"]:
        print("Taking over from the agent in the background. This can take a minute.")
    if not instance.take(background, stop):
        if background:
            return 0  # The window that runs already does the work.
        return fail("The agent is already running in another window.")
    history = History(store.dir / HISTORY)
    guard = Guard(history)
    guard.files = watch.current = watch.Watch(store.dir)
    watcher = watch.Watcher(guard.files, guard, lambda: History(store.dir / HISTORY))

    def connect(revoked: str | None) -> Client | None:
        """Read again each time, so enrolling later needs no restart."""
        loaded = store.load()
        if loaded is None or loaded[0].device_id == revoked:
            return None
        e, key = loaded
        log.info("reporting to %s as %s", e.server, e.name)
        return Client(e.server, key, e.device_id, e.ca_pem, server_key=e.server_key)

    started_as = installed_version()

    def leave() -> bool:
        # Only once setup has installed the new version, so the computer stays checked until then.
        # Setup starts it again, and otherwise Task Scheduler does within five minutes.
        return background and (
            instance.asked_to_leave() or installed_version() not in (None, started_as)
        )

    print("Checking this computer. Press Ctrl+C to stop.")
    if store.load() is None:
        print("It is not linked to a dashboard. Alerts and history stay on this computer.")
    if background:
        try:
            alerts.show(
                "SENTINEL X is on", "It is checking this computer, because you turned this on."
            )
        except ProbeError as exc:
            log.warning("no notification at the start: %s", exc)
    try:
        if once:
            watcher.once(history)
        else:
            watcher.start()
        run(None, 30, stop, once, store.remember_server_key, guard, connect, leave)
    except Revoked:
        return fail("The owner revoked this device. Reporting has stopped.")
    finally:
        if watcher.is_alive():
            watcher.finish()
        history.close()
        instance.release()
    return 0


def local(at: str) -> str:
    return datetime.fromisoformat(at).astimezone().strftime("%Y-%m-%d %H:%M")


def show_events(store: Store, everything: bool) -> int:
    path = store.dir / HISTORY
    if not path.exists():
        return fail("Nothing has been checked yet. Start with: sentinel-agent run")
    history = History(path)
    events, checks = history.events(everything), history.checks()
    history.close()
    for e in reversed(events):
        print(f"[{e.level}] {e.title}")
        print(f"  First seen {local(e.first_at)}, last seen {local(e.last_at)}", end="")
        print("" if e.state == "open" else f". You marked it as {e.state}", end="")
        print("." if e.incident_id is None else f". Part of incident {e.incident_id}.")
        for label, value in [*e.facts, *(["Seen", s] for s in e.seen)]:
            print(f"  {label}: {value}")
        print(f"  Why: {e.reason}\n  What to do: {e.action}\n")
    if not events:
        print("The rules found nothing that needs a look. That is no proof that all is well.")
    # Never let an empty list read as safe.
    gaps = [c for c in checks if c[1] != "AVAILABLE"]
    if gaps:
        print("Not or only partly checked:")
        for kind, _, detail, at in gaps:
            print(f"  {kind.replace('_', ' ')} ({local(at)}): {detail}")
    return 0


def write_report(store: Store, args: argparse.Namespace) -> int:
    if not (store.dir / HISTORY).exists():
        return fail("Nothing has been checked yet. Start with: sentinel-agent run")
    history = History(store.dir / HISTORY)
    try:
        path = local_report.write(store.dir, history, args.days, args.out)
    finally:
        history.close()
    print(f"Saved: {path}\nIt names programs and accounts, so think before you share it.")
    if sys.platform == "win32" and not args.no_open:
        os.startfile(path)  # noqa: S606  # Always the file written above.
    return 0


def show_status(store: Store) -> int:
    loaded = store.load()
    if loaded:
        e = loaded[0]
        print(f"Enrolled as {e.name}\nServer: {e.server}\nDevice: {e.device_id}")
    else:
        print("Not linked to a dashboard. This computer can still check itself.")
    holder = Instance(store.dir).holder()
    where = "in the background" if holder and holder["background"] else "in a window"
    print(f"Running: {'yes, ' + where if holder else 'no'}")
    if sys.platform == "win32":
        print(f"Starts by itself when you sign in: {'yes' if autostart.state() else 'no'}")
    if (store.dir / HISTORY).exists():
        history = History(store.dir / HISTORY)
        checks = [c[3] for c in history.checks()]
        print(f"Last check: {local(max(checks)) if checks else 'none yet'}")
        print(f"Events to look at: {len(history.events())}")
        if loaded:
            print(f"Waiting for the dashboard: {len(history.waiting())}")
        history.close()
    return 0


def resume_autostart(store: Store) -> int:
    """The last step of an update. Never lets the agent stay off without saying so."""
    instance = Instance(store.dir)
    problem = "it did not start"
    try:
        if not autostart.resume(store.dir, instance.holder() is not None):
            return 0
        end = time.monotonic() + 30
        while (holder := instance.holder()) is None and time.monotonic() < end:
            time.sleep(0.5)
        if holder:
            print("The agent is checking this computer again.")
            return 0
    except ProbeError as exc:
        problem = str(exc)
    return fail(
        f"ATTENTION: the agent that starts by itself is off ({problem}).\n"
        "Open Git Bash with Run as administrator, go to the project folder and run:\n"
        "  .venv/Scripts/sentinel-agent autostart on"
    )


def change_autostart(store: Store, choice: str) -> int:
    if choice == "on":
        autostart.turn_on(store.dir)
        print(
            "On. The agent is starting now, and will start each time you sign in to Windows.\n"
            f'You can see it in Task Scheduler as "{autostart.NAME}".\n'
            "Turn it off with: sentinel-agent autostart off"
        )
    elif choice == "off":
        was_on = autostart.turn_off()
        print("Off. The agent was stopped." if was_on else "It was already off.")
    elif choice == "resume":
        return resume_autostart(store)
    else:
        print("On." if autostart.state() else "Off.")
    return 0


def printable(text: str) -> str:
    """A file name can hold characters that would give orders to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def show_watched(store: Store) -> int:
    chosen = watch.Choice(store.dir).all()
    if not any(not c.unchanging for c in chosen):
        print("Off. No folder is watched. Turn it on with: sentinel-agent watch on")
    for c in chosen:
        how = "every change is reported" if c.unchanging else "watched for ransomware"
        print(f"{c.id}. {c.label}: {printable(c.path)} ({how})")
    if chosen and not Instance(store.dir).holder():
        print("ATTENTION: the agent is not running, so nothing is watched right now.")
    return 0


def show_names(store: Store, limit: int = 100) -> int:
    rows = watch.Watch(store.dir).names()
    for at, what, label, path in rows[-limit:]:
        print(f"{local(at)}  {what}, {label}: {printable(path)}")
    if len(rows) > limit:
        print(f"These are the last {limit} of {len(rows)}. All: {store.dir / watch.NAMES}")
    if not rows:
        print("No watched file was made unreadable or changed. That covers only what is watched.")
    return 0


def run_drill() -> int:
    print("Making files in a new temporary folder and scrambling them. Yours are not touched.")
    noticed, seconds = watch.drill()
    if noticed < watch.SCRAMBLED_FILES:
        return fail(f"Only {noticed} of 20 were noticed, so the warning does not work here.")
    print(f"Noticed {noticed} of 20 in {seconds:.1f} seconds. The files are deleted again.")
    if sys.platform == "win32":
        alerts.show("SENTINEL X test", "A ransomware warning would arrive like this. All is well.")
        print("A test notification should appear at the bottom right of your screen.")
    return 0


def run_attack_drill(store: Store, virus: bool) -> int:
    print(
        "Imitating attacks on this computer. Everything is harmless and made for this drill. It\n"
        "is removed again at the end, and your protection stays on. This takes about a minute.\n"
    )
    if virus:
        print("Microsoft Defender will warn of a test virus by itself. That is part of it.\n")

    def show(r: drill.Result) -> None:
        print(f"{drill.WORDS[r.outcome]:<12}{r.name}\n{'':<12}{r.detail}\n", flush=True)

    report = drill.run(store.dir, show, virus)
    print(drill.summary(report))
    for warning in report["warnings"]:
        print(f"ATTENTION: {warning}")
    if report["left"]:
        return fail(f"Not everything could be removed: {', '.join(report['left'])}")
    print("Everything the drill made is removed again.")
    if virus:
        print("Defender keeps its record of the test virus in its Protection history.")
    if sys.platform == "win32":
        alerts.show("SENTINEL X drill", f"{drill.summary(report)} This is a test, all is well.")
        print(
            "A notification should appear at the bottom right of your screen. If you do not see "
            "it,\nyou would not see a real warning either."
        )
    return 0


def change_watched(store: Store, args: argparse.Namespace) -> int:
    choice = watch.Choice(store.dir)
    if args.choice in ("add", "remove") and not args.path:
        return fail(f"Say which one: sentinel-agent watch {args.choice} PATH")
    if args.choice == "on":
        have = {c.path for c in choice.all()}
        for path in watch.usual_folders().values():
            if str(path.resolve()) not in have:
                choice.add(path)
    elif args.choice == "off":
        choice.clear()
    elif args.choice == "add":
        choice.add(Path(args.path), args.unchanging)
    elif args.choice == "remove":
        choice.remove(args.path)
    elif args.choice == "report":
        return show_names(store)
    elif args.choice == "test":
        return run_drill()
    return show_watched(store)


def show_privacy() -> int:
    """Read right now, so it needs neither the dashboard nor a running agent."""
    body = report("privacy")
    if body["status"] not in ("AVAILABLE", "LIMITED"):
        return fail(body["detail"])
    says = {"allowed": "on", "denied": "OFF", "ask": "asks first", None: "not stated"}
    for resource in privacy.RESOURCES:
        mine = [i for i in body["items"] if i["resource"] == resource]
        print(f"{resource.capitalize()}")
        for i in (i for i in mine if i["entry"] == "switch"):
            print(f"  {i['name']}: {says[i['access']]}")
        used = sorted((i for i in mine if i["last_start"]), key=lambda i: i["last_start"])
        for i in reversed(used):
            when = "IN USE NOW" if i["in_use"] else local(i["last_start"])
            where = f" ({printable(i['path'])})" if i["path"] else ""
            off = ", access is off" if i["access"] == "denied" else ""
            print(f"  {when}  {printable(i['name'])}{where}{off}")
        if not used:
            print("  No use is recorded.")
    print(body["detail"])
    return 0


def log_to_file(folder: Path) -> None:
    """In the background there is no window to write to."""
    folder.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        folder / "agent.log", maxBytes=1_000_000, backupCount=1, encoding="utf-8", delay=True
    )
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT, handlers=[handler])


def main() -> int:
    parser = argparse.ArgumentParser(prog="sentinel-agent", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("enroll", help="link this computer to your backend")
    p.add_argument("--server", default="http://127.0.0.1:8765")
    p.add_argument("--code", help="enrollment code; asked for if omitted")
    p.add_argument("--name", help="name shown in the dashboard; defaults to the host name")
    p.add_argument("--ca", type=Path, help="certificate of a backend on another machine")
    p = sub.add_parser("run", help="check this computer until stopped, and report if enrolled")
    p.add_argument("--once", action="store_true", help="check and report once, then exit")
    # Used by automatic start.
    p.add_argument("--background", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--dir", type=Path, help=argparse.SUPPRESS)
    p = sub.add_parser("events", help="show what was found on this computer, without the dashboard")
    p.add_argument("--all", action="store_true", help="include what you already reviewed")
    p = sub.add_parser("report", help="write a security report, without the dashboard")
    p.add_argument("--days", type=int, choices=[1, 7, 30, 90], default=7)
    p.add_argument("--out", type=Path, help="where to save it; otherwise in the agent's folder")
    p.add_argument("--no-open", action="store_true", help="only save it")
    p = sub.add_parser("autostart", help="start by itself when you sign in to Windows")
    p.add_argument("choice", choices=["on", "off", "status", "resume"], nargs="?", default="status")
    p = sub.add_parser("watch", help="warn when files in your folders are made unreadable")
    p.add_argument(
        "choice", nargs="?", default="status",
        choices=["status", "on", "off", "add", "remove", "report", "test"],
        help="on: Desktop, Documents and Pictures. report: names of affected files. test: a drill",
    )  # fmt: skip
    p.add_argument("path", nargs="?", help="for add and remove")
    p.add_argument(
        "--unchanging", action="store_true", help="with add: report every change to this path"
    )
    p = sub.add_parser("drill", help="imitate harmless attacks, and show what is missed")
    p.add_argument(
        "--virus", action="store_true",
        help="also let Microsoft Defender catch the official test virus, which it keeps on record",
    )  # fmt: skip
    # What the made-up programs of the drill do: nothing, for a minute at most.
    p.add_argument("--idle", action="store_true", help=argparse.SUPPRESS)
    sub.add_parser("privacy", help="show who used the camera, microphone and location, and when")
    sub.add_parser("test-alert", help="show a test notification")
    sub.add_parser("probe", help="print what this computer supports, without contacting a server")
    sub.add_parser("status", help="show whether the agent runs, and what it is linked to")
    sub.add_parser("forget", help="delete the local key; also revoke the device in the dashboard")
    sub.add_parser(
        "remove-blocks", help="remove every firewall rule SENTINEL X made on this computer"
    )
    args = parser.parse_args()
    # Git Bash cannot show every letter that a file name may hold. That must not end a command.
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:  # There is none in the background.
            stream.reconfigure(errors="replace")

    store = Store(getattr(args, "dir", None))
    if getattr(args, "background", False):
        log_to_file(store.dir)
    else:
        logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        match args.command:
            case "enroll":
                return enroll(store, args)
            case "run":
                return protect(store, args.once, args.background)
            case "probe":
                print(json.dumps({"host": host_facts(), "capabilities": detect()}, indent=2))
            case "status":
                return show_status(store)
            case "events":
                return show_events(store, args.all)
            case "report":
                return write_report(store, args)
            case "autostart":
                return change_autostart(store, args.choice)
            case "watch":
                return change_watched(store, args)
            case "drill":
                if args.idle:
                    time.sleep(drill.IDLE_SECONDS)
                    return 0
                return run_attack_drill(store, args.virus)
            case "privacy":
                return show_privacy()
            case "test-alert":
                if sys.platform != "win32":
                    return fail("Notifications are shown only on Windows.")
                alerts.show("SENTINEL X test", "Alerts work. Nothing was found, this is a test.")
                print("Sent. It should appear at the bottom right of your screen.")
            case "forget":
                store.clear()
                print("Local key deleted. Revoke the device in the dashboard as well.")
            case "remove-blocks":
                if sys.platform != "win32":
                    return fail("SENTINEL X changes the firewall only on Windows.")
                print(f"Removed {remove_all()} firewall rules made by SENTINEL X.")
    except (Refused, ProbeError) as exc:
        return fail(f"That did not work: {exc}")
    except ServerError as exc:
        return fail(f"The server refused: {exc}")
    except httpx.HTTPError as exc:
        return fail(f"Cannot reach the server: {exc}")
    except (OSError, ValueError, sqlite3.Error) as exc:
        return fail(str(exc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
