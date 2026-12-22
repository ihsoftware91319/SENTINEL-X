"""sentinel-agent: enroll this computer and report its status."""

import argparse
import json
import logging
import signal
import socket
import sys
import threading
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric import ec

from . import __version__
from .capabilities import ProbeError, detect
from .client import Client, ServerError, check_server_url
from .firewall import Refused, remove_all
from .runner import Revoked, run
from .store import KEY_STORAGE, Enrollment, Store
from .telemetry import host_facts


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
    print(f"Enrolled as {name}. Start reporting with: sentinel-agent run")
    return 0


def report(store: Store, once: bool) -> int:
    loaded = store.load()
    if loaded is None:
        return fail("This computer is not enrolled. Run `sentinel-agent enroll` first.")
    enrollment, key = loaded
    client = Client(
        enrollment.server,
        key,
        enrollment.device_id,
        enrollment.ca_pem,
        server_key=enrollment.server_key,
    )
    stop = threading.Event()
    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stop.set())
    print(f"Reporting to {enrollment.server} as {enrollment.name}. Press Ctrl+C to stop.")
    try:
        run(client, enrollment.interval, stop, once, store.remember_server_key)
    except Revoked:
        return fail("The owner revoked this device. Reporting has stopped.")
    finally:
        client.close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="sentinel-agent", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("enroll", help="link this computer to your backend")
    p.add_argument("--server", default="http://127.0.0.1:8765")
    p.add_argument("--code", help="enrollment code; asked for if omitted")
    p.add_argument("--name", help="name shown in the dashboard; defaults to the host name")
    p.add_argument("--ca", type=Path, help="certificate of a backend on another machine")
    p = sub.add_parser("run", help="report status until stopped")
    p.add_argument("--once", action="store_true", help="send one report and exit")
    sub.add_parser("probe", help="print what this computer supports, without contacting a server")
    sub.add_parser("status", help="show the local enrollment")
    sub.add_parser("forget", help="delete the local key; also revoke the device in the dashboard")
    sub.add_parser(
        "remove-blocks", help="remove every firewall rule SENTINEL X made on this computer"
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    store = Store()
    try:
        match args.command:
            case "enroll":
                return enroll(store, args)
            case "run":
                return report(store, args.once)
            case "probe":
                print(json.dumps({"host": host_facts(), "capabilities": detect()}, indent=2))
            case "status":
                loaded = store.load()
                if loaded is None:
                    return fail("Not enrolled.")
                e = loaded[0]
                print(f"Enrolled as {e.name}\nServer: {e.server}\nDevice: {e.device_id}")
            case "forget":
                store.clear()
                print("Local key deleted. Revoke the device in the dashboard as well.")
            case "remove-blocks":
                if sys.platform != "win32":
                    return fail("SENTINEL X changes the firewall only on Windows.")
                print(f"Removed {remove_all()} firewall rules made by SENTINEL X.")
    except (Refused, ProbeError) as exc:
        return fail(f"Nothing more was changed: {exc}")
    except ServerError as exc:
        return fail(f"The server refused: {exc}")
    except httpx.HTTPError as exc:
        return fail(f"Cannot reach the server: {exc}")
    except (OSError, ValueError) as exc:
        return fail(str(exc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
