"""Stands in for a Windows computer, so the firewall screens can be tested on any system.

It uses the real agent code, including every check before a change. Only PowerShell is replaced: a
list in memory plays the firewall. The real firewall is changed in agents/windows/tests instead.
"""

import os
import re
import sys
import threading

from cryptography.hazmat.primitives.asymmetric import ec
from sentinel_agent import __version__, capabilities, firewall, guard, inventory, runner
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
            "remote_addresses": f"{r['RemoteAddress']}/255.255.255.255"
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
guard.COLLECTORS = {k: inventory.COLLECTORS[k] for k in ("firewall", "connections")}
if sys.platform != "win32":
    inventory.COLLECTORS["firewall"] = inventory.Collector(firewall.firewall, 900)
    guard.COLLECTORS["firewall"] = inventory.COLLECTORS["firewall"]

server, code = sys.argv[1:]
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
