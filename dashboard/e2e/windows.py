"""Stands in for a Windows computer, so the firewall screens can be tested on any system.

It uses the real agent code, including every check before a change. Only PowerShell is replaced: a
list in memory plays the firewall. The real firewall is changed in agents/windows/tests instead.
"""

import os
import re
import sys
import threading
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric import ec
from sentinel_agent import (
    __version__,
    capabilities,
    firewall,
    guard,
    hardware,
    inventory,
    listing,
    neighbors,
    privacy,
    runner,
)
from sentinel_agent.client import Client

rules = [
    {"name": "Core Networking - DNS (UDP-Out)", "description": "", "direction": 2, "action": 1,
     "enabled": True, "program": r"%SystemRoot%\system32\svchost.exe", "service": "dnscache",
     "protocol": 17, "local_ports": "*", "remote_ports": "53", "remote_addresses": "*",
     "profiles": 7, "group": "Core Networking"},
    # As long as the ones on a real computer, where names and lists can have no spaces to break at.
    {"name": "@{Example.LanguageExperiencePack_19041.80.271.0_neutral__8wekyb3d8bbwe"
     "?ms-resource://Example.LanguageExperiencePack/Resources/AppDisplayNameForThisLanguage}",
     "description": "", "direction": 1, "action": 1, "enabled": True,
     "program": r"C:\Program Files\WindowsApps\Example.Pack_19041.80.271.0_x64\ExampleHost.exe",
     "service": "*", "protocol": 6, "local_ports": "80,443,554,8554-8558,23554,23555,23556",
     "remote_ports": "*", "remote_addresses": "LocalSubnet", "profiles": 6, "group": "Example"},
]  # fmt: skip
profiles = {"Domain": True, "Private": True, "Public": False}


def powershell(script, argument=None):
    if script == firewall._LIST:
        return rules
    if script == firewall._LIFELINES:
        return ["192.168.1.1"]
    if script == firewall._TURN_ON:
        profiles[argument["profile"]] = True
        return {"on": True}
    before = len(rules)
    rules[:] = [r for r in rules if not r.get("id", "").startswith(argument["prefix"])]
    if script == firewall._UNBLOCK:
        return {"before": before - len(rules), "after": 0}
    for r in argument["rules"]:
        rules.append({
            **rules[0], "id": r["Name"], "name": r["DisplayName"], "description": r["Description"],
            "direction": 1 if r["Direction"] == "Inbound" else 2, "action": 0, "program": "*",
            "service": "*", "protocol": 6 if "Protocol" in r else 256, "remote_ports": "*",
            "local_ports": r.get("LocalPort", "*"),
            "remote_addresses": ", ".join(r["RemoteAddress"]) if isinstance(r.get("RemoteAddress"), list)
            else f"{r['RemoteAddress']}/255.255.255.255"
            if "RemoteAddress" in r else "*", "group": "SENTINEL X",
        })  # fmt: skip
    return {"good": len(argument["rules"]), "off": [], "ignored": []}


# Programs and addresses as a real computer has them. Nothing here is contacted.
TALK = [
    ("browser.exe", [f"142.250.{n}.{40 + n}" for n in range(14)], 443, "established"),
    ("browser.exe", ["151.101.1.140", "151.101.65.140"], 443, "close_wait"),
    ("mail.exe", ["52.97.146.162", "40.99.150.2"], 993, "established"),
    ("svchost.exe", ["20.190.159.0", "13.107.4.50"], 443, "established"),
    ("svchost.exe", ["192.168.1.1"], 53, "established"),
    ("player.exe", ["35.186.224.25", "192.168.1.40"], 4070, "established"),
    ("System", ["192.168.1.12"], 445, "established"),
    ("powershell.exe", ["93.184.216.34"], 443, "established"),
    (None, ["104.16.132.229", "104.16.133.229"], 443, "time_wait"),
]


def connections():
    items = []
    for number, (program, peers, port, state) in enumerate(TALK):
        for n, peer in enumerate(peers):
            items.append({
                "key": f"{number}|{n}", "protocol": "tcp", "local_address": "192.168.1.5",
                "local_port": 50000 + 100 * number + n, "remote_address": peer,
                "remote_port": port, "state": state,
                "pid": 1000 + number if program else None, "process": program,
            })  # fmt: skip
    items.append({
        "key": "listen", "protocol": "tcp", "local_address": "0.0.0.0", "local_port": 445,
        "remote_address": None, "remote_port": None, "state": "listen", "pid": 4,
        "process": "System",
    })  # fmt: skip
    return inventory.Listing(items, f"{len(items)} open. Stand-in.")


START = datetime.now(UTC)
REAL_PATHS = {
    "browser": "C:#Program Files#Example#Browser#browser.exe",
    "calls": "C:#Users#sam#AppData#Roaming#Calls#bin#calls.exe",
    "game": "C:#Users#sam#Downloads#free-game.exe",
}


def consent():
    """What Windows would have recorded. The game listens once the test asks for it, by making a file."""

    def ticks(at):
        return int((at - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 10**7)

    def entry(name, minutes=None, seconds=60, access=None):
        if minutes is None:
            return privacy.Entry(name, access, None, None)
        at = START - timedelta(minutes=minutes)
        stop = ticks(at + timedelta(seconds=seconds)) if seconds else 0
        return privacy.Entry(name, access, ticks(at), stop)

    p, store = REAL_PATHS, "_8wekyb3d8bbwe"
    listening = [entry(p["game"], 0, 20)] if os.path.exists(sys.argv[3]) else []
    return privacy.Consent(
        {r: privacy.Record("Allow") for r in privacy.RESOURCES},
        {
            "camera": privacy.Record(
                "Allow", "Allow",
                [entry("Example.Camera" + store, 4000, 45, "Allow"),
                 entry("Example.Scanner" + store, None, access="Deny")],
                [entry(p["calls"], 1500, 1900), entry(p["browser"], 9000, 300)],
            ),
            "microphone": privacy.Record(
                "Allow", "Allow", [entry("Example.Recorder" + store, None, access="Allow")],
                [entry(p["calls"], 12, None), entry(p["browser"], 190, 900), *listening],
            ),
            "location": privacy.Record(
                "Deny", "Deny", [entry("Example.Weather" + store, 30000, 2, "Deny")], []
            ),
        },
    )  # fmt: skip


def detect():
    return [
        {"key": "firewall.manage", "status": "AVAILABLE", "detail": "Stand-in.",
         "data": {"actions": list(capabilities.ACTIONS)}},
        {"key": "firewall.read", "status": "AVAILABLE", "detail": "Stand-in.",
         "data": {"profiles": profiles}},
    ]  # fmt: skip


firewall.powershell = powershell
firewall.is_elevated = lambda: True
runner.detect = detect
guard.WINDOWS = False  # The real state of this machine is not part of the test.
inventory.COLLECTORS["connections"] = inventory.Collector(connections, 60)
inventory.COLLECTORS["processes"] = inventory.Collector(
    lambda: inventory.Listing([
        {"key": f"{1000 + n}:0", "name": name, "pid": 1000 + n, "user": "PC#sam".replace("#", "\\"),
         "path": REAL_PATHS["browser"].replace("#", "\\") if name == "browser.exe" else None,
         "started_at": START.isoformat(), "memory_bytes": 50_000_000 + n}
        for n, (name, *_) in enumerate(TALK) if name
    ], "Stand-in.", "LIMITED"), 60)  # fmt: skip
guard.COLLECTORS = {
    k: inventory.COLLECTORS[k] for k in ("firewall", "connections", "privacy", "processes")
}
if sys.platform != "win32":
    inventory.COLLECTORS["firewall"] = inventory.Collector(firewall.firewall, 900)
    guard.COLLECTORS["firewall"] = inventory.COLLECTORS["firewall"]

inventory.COLLECTORS["names"] = inventory.Collector(
    lambda: listing.Listing([
        {"key": "search.example", "name": "search.example", "exists": True,
         "addresses": "142.250.0.40, 142.250.1.41"},
        {"key": "typo.example", "name": "typo.example", "exists": False, "addresses": None},
    ], "2 names. Stand-in.", "LIMITED"), 5, optional=True)  # fmt: skip
HOME = neighbors.Place("Stand-in Wi-Fi", "192.168.1.7", 24, "192.168.1.1")
# Nobody is really asked: a test must not look around in the network of the machine it runs on.
inventory.COLLECTORS["neighbors"] = inventory.Collector(
    lambda: listing.Listing(neighbors.items_of(HOME, [
        {"address": "192.168.1.1", "mac": "10-00-00-00-00-01"},
        {"address": "192.168.1.20", "mac": "0A-00-00-00-00-02"},
    ]), "2 devices answered on Stand-in Wi-Fi.", "LIMITED"), 5, optional=True)  # fmt: skip
inventory.COLLECTORS["hardware"] = inventory.Collector(
    lambda: listing.Listing(hardware.from_windows({
        "cpu": [{"name": "Stand-in processor", "cores": 2, "threads": 4, "mhz": 2400}],
        "memory": [{"bytes": 8 * 1024**3, "mhz": 1600, "slot": "DIMM A"}],
        "disks": [{"name": "Stand-in disk", "kind": "SSD", "bus": "SATA", "bytes": 512 * 10**9,
                   "health": "Healthy"}],
        "secure_boot": [0],
    }), "Stand-in."), 3600)  # fmt: skip
for kind in ("names", "neighbors", "hardware"):
    guard.COLLECTORS[kind] = inventory.COLLECTORS[kind]

privacy.read_consent = consent
privacy.running = lambda: [
    ("calls.exe", REAL_PATHS["calls"].replace("#", "\\").lower(), 0)
]
inventory.COLLECTORS["privacy"] = inventory.Collector(privacy.privacy, 5)
guard.COLLECTORS["privacy"] = inventory.COLLECTORS["privacy"]

server, code = sys.argv[1:3]
assert re.match(r"http://127\.0\.0\.1:", server), "only for the test backend"
key = ec.generate_private_key(ec.SECP256R1())
client = Client(server, key)
answer = client.send("POST", "enroll", {
    "code": code, "name": "Stand-in PC", "platform": "windows", "agent_version": __version__,
    "os_version": "Windows (stand-in)", "public_key": client.public_key_pem(),
    "key_storage": "test",
})  # fmt: skip
client = Client(server, key, answer["device_id"], server_key=answer["server_key"])
stop = threading.Event()
threading.Thread(target=lambda: (sys.stdin.read(), os._exit(0)), daemon=True).start()
runner.run(client, 5, stop)
