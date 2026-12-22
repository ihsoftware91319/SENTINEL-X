import json
import os
import shutil
import socket
import subprocess
import sys
import time
import uuid
import warnings

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from sentinel_agent import firewall
from sentinel_agent.capabilities import ACTIONS, ProbeError, powershell
from sentinel_agent.client import Client
from sentinel_agent.runner import carry_out
from sentinel_agent.store import Enrollment, Store

SERVER = "http://127.0.0.1:8765"
ID = "0f8fad5b-d9cb-469f-a165-70867728950e"
ON_WINDOWS = pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("CI"),
    reason="changes the real firewall, so only on a throwaway Windows machine",
)


def row(**over):
    return {
        "name": "Web", "description": "", "direction": 1, "action": 1, "enabled": True,
        "program": None, "service": None, "protocol": 6, "local_ports": "80", "remote_ports": "*",
        "remote_addresses": "*", "profiles": 0x7FFFFFFF, "group": "", **over,
    }  # fmt: skip


def test_rules_are_read():
    [a, b, c] = firewall.rules([
        row(), row(),
        row(name="Mine", group="SENTINEL X", description=f"Approval {ID}. Undo", direction=2,
            action=0, protocol=256, local_ports=None, profiles=6, enabled=False),
    ])  # fmt: skip
    assert a["direction"] == "in" and a["action"] == "allow" and a["protocol"] == "TCP"
    assert a["profiles"] == "All" and a["remote_ports"] is None and a["group"] is None
    assert a["key"] != b["key"], "Windows allows identical rules"
    assert c["action_id"] == ID and c["profiles"] == "Private, Public" and c["protocol"] is None
    assert c["key"] < a["key"], "our own must survive a cut"


def test_another_program_cannot_pass_as_ours():
    [r] = firewall.rules([row(group="Other", description=f"Approval {ID}")])
    assert r["action_id"] is None


@pytest.fixture
def calls(monkeypatch):
    seen = []

    def fake(script, argument=None):
        seen.append((script, argument))
        if script == firewall._LIFELINES:
            return ["9.9.9.9", "2620:fe::fe", "192.168.1.1", "fe80::1%12"]
        if script == firewall._UNBLOCK:
            return {"before": 1, "after": 0}
        if script == firewall._TURN_ON:
            return {"on": True}
        return {"good": len(argument["rules"]), "off": ["Public"], "ignored": []}

    monkeypatch.setattr(firewall, "powershell", fake)
    monkeypatch.setattr(firewall, "is_elevated", lambda: True)
    return seen


@pytest.mark.parametrize(
    "kind,target",
    [
        ("block_address", {"address": "192.168.1.5"}),
        ("block_address", {"address": "9.9.9.9"}),
        ("block_address", {"address": "::ffff:9.9.9.9"}),
        ("block_address", {"address": "2620:fe::fe"}),
        ("block_address", {"address": "Any"}),
        ("block_address", {"address": "LocalSubnet"}),
        ("block_port", {"port": 68, "protocol": "udp"}),
        ("block_port", {"port": "1-65535", "protocol": "tcp"}),
        ("block_port", {"port": True, "protocol": "tcp"}),
        ("block_port", {"port": 80, "protocol": "any"}),
        ("block_program", {"path": "Any"}),
        ("block_program", {"path": r"\\server\share\x.exe"}),
        ("firewall_on", {"profile": "*"}),
        ("unblock", {"action": "*"}),
        ("firewall_off", {}),
        ("run", {"command": "calc"}),
    ],
)
def test_agent_has_its_own_refusals(calls, kind, target):
    with pytest.raises(firewall.Refused):
        firewall.apply(ID, kind, target, SERVER)
    assert all(script == firewall._LIFELINES for script, _ in calls), "nothing was changed"


def test_backend_address_is_never_blocked(calls):
    with pytest.raises(firewall.Refused, match="SENTINEL X itself"):
        firewall.apply(ID, "block_address", {"address": "93.184.216.34"}, "https://93.184.216.34:1")


def test_a_rule_without_effect_is_not_called_protection(calls):
    said = firewall.apply(ID, "block_address", {"address": "93.184.216.34"}, SERVER)
    assert "no effect on Public networks" in said


def test_needs_administrator(calls, monkeypatch):
    monkeypatch.setattr(firewall, "is_elevated", lambda: False)
    with pytest.raises(firewall.Refused, match="administrator"):
        firewall.apply(ID, "firewall_on", {"profile": "Public"}, SERVER)
    with pytest.raises(firewall.Refused):
        firewall.remove_all()


def test_values_never_become_script(monkeypatch):
    seen = {}

    def run(command, **kw):
        seen.update(command=command, env=kw["env"])
        return subprocess.CompletedProcess(command, 0, b"null", b"")

    monkeypatch.setattr(subprocess, "run", run)
    powershell("fixed", {"x": "'; calc #"})
    assert "calc" not in " ".join(seen["command"])
    assert json.loads(seen["env"]["SENTINEL_ARGUMENT"]) == {"x": "'; calc #"}


def test_no_script_can_weaken_the_firewall():
    text = " ".join(v for v in vars(firewall).values() if isinstance(v, str)).lower()
    for word in ("allow'", "enabled false", "enabled='false'", "disable-netfirewall", "invoke-"):
        assert word not in text


class Backend:
    """Signs like the real one."""

    def __init__(self):
        from cryptography.hazmat.primitives.asymmetric import ed25519

        self.key = ed25519.Ed25519PrivateKey.generate()

    def client(self):
        import base64

        public = base64.b64encode(self.key.public_key().public_bytes_raw()).decode()
        key = ec.generate_private_key(ec.SECP256R1())
        return Client(SERVER, key, "me", server_key=public)

    def envelope(self, **over):
        import base64

        payload = json.dumps({
            "purpose": "SENTINELX-ACTION-V1", "device": "me", "id": ID, "kind": "firewall_on",
            "target": {"profile": "Public"}, "expires": int(time.time()) + 60, **over,
        })  # fmt: skip
        signature = base64.b64encode(self.key.sign(payload.encode())).decode()
        return {"id": ID, "payload": payload, "signature": signature}


@pytest.mark.parametrize(
    "over,words",
    [
        ({"device": "another"}, "another computer"),
        ({"purpose": "x"}, "another computer"),
        ({"expires": 1}, "expired"),
        ({"kind": "run"}, "does not know"),
        ({"target": {}}, "could not be read"),
    ],
)
def test_envelope_is_checked(calls, over, words):
    b = Backend()
    ok, said = carry_out(b.client(), b.envelope(**over))
    assert not ok and words in said and calls == []


def test_signature_is_checked(calls):
    b = Backend()
    good = b.envelope()
    assert carry_out(b.client(), good)[0]
    calls.clear()
    changed = {**good, "payload": good["payload"].replace("Public", "Domain")}
    unknown = b.client()
    unknown.server_key = None
    for client, envelope in ((b.client(), changed), (Backend().client(), good), (unknown, good)):
        ok, said = carry_out(client, envelope)
        assert not ok and "not signed" in said
    assert calls == []


def test_server_key_is_remembered_once(tmp_path):
    store = Store(tmp_path)
    store.remember_server_key("ignored")
    key = ec.generate_private_key(ec.SECP256R1())
    store.save(Enrollment(SERVER, "id", "name", None, 30), key)
    store.remember_server_key("first")
    store.remember_server_key("second")
    assert store.load()[0].server_key == "first"


# --- For real -----------------------------------------------------------------------------


def reaches(address, port=443):
    try:
        socket.create_connection((address, port), timeout=6).close()
        return True
    except OSError:
        return False


@pytest.fixture
def firewall_on():
    """GitHub's machines may have it off. Put back whatever was there."""
    read = 'Get-NetFirewallProfile | % { "$($_.Name)=$($_.Enabled)" }'
    command = ["powershell", "-NoProfile", "-Command"]
    before = subprocess.run([*command, read], capture_output=True, text=True).stdout.split()
    warnings.warn(f"firewall before: {before}", stacklevel=1)
    for name in ("Domain", "Private", "Public"):
        said = firewall.apply(str(uuid.uuid4()), "firewall_on", {"profile": name}, SERVER)
        assert said == f"The firewall is on for {name} networks."
    yield
    firewall.remove_all()
    for pair in before:
        name, value = pair.split("=")
        script = f"Set-NetFirewallProfile -Name {name} -Enabled {value}"
        subprocess.run([*command, script], check=True)


@ON_WINDOWS
def test_windows_blocks_and_unblocks_an_address(firewall_on):
    needed = {firewall._spelled(a) for a in powershell(firewall._LIFELINES)}
    address = next(a for a in ("1.1.1.1", "8.8.8.8", "9.9.9.9") if a not in needed)
    assert reaches(address), "this test needs the internet"
    action = str(uuid.uuid4())
    for _ in range(2):  # Twice, because an approval can be delivered twice.
        said = firewall.apply(action, "block_address", {"address": address}, SERVER)
    assert said == "Windows has 2 new blocking rules."
    assert not reaches(address)
    own = [i for i in firewall.firewall().items if i["action_id"] == action]
    assert {(i["direction"], i["action"], i["enabled"]) for i in own} == {
        ("in", "block", True), ("out", "block", True),
    }  # fmt: skip
    assert len(own) == 2 and address in own[0]["remote_addresses"]
    count = len(firewall.firewall().items)
    said = firewall.apply(str(uuid.uuid4()), "unblock", {"action": action}, SERVER)
    assert said == "The rules were removed." and reaches(address)
    assert len(firewall.firewall().items) == count - 2, "no other rule may be touched"


@ON_WINDOWS
def test_windows_keeps_one_program_off_the_network(firewall_on, tmp_path):
    curl = tmp_path / "it's a copy.exe"
    shutil.copy(r"C:\Windows\System32\curl.exe", curl)

    def fetch(program):
        command = [str(program), "-sS", "-m", "8", "-o", "NUL", "https://github.com"]
        return subprocess.run(command, capture_output=True).returncode == 0

    assert fetch(curl), "this test needs the internet"
    firewall.apply(ID, "block_program", {"path": str(curl)}, SERVER)
    assert not fetch(curl) and fetch(r"C:\Windows\System32\curl.exe")
    assert firewall.remove_all() == 2
    assert fetch(curl)


@ON_WINDOWS
def test_windows_program_refusals():
    for path in (r"C:\Windows\explorer.exe", r"C:\PROGRA~1\Windows Defender\MpCmdRun.exe",
                 sys.executable, r"C:\no\such.exe"):  # fmt: skip
        with pytest.raises(firewall.Refused):
            firewall.apply(ID, "block_program", {"path": path}, SERVER)


@ON_WINDOWS
def test_windows_failure_leaves_nothing_behind():
    fields = [{"Direction": "Inbound"}, {"Direction": "Sideways"}]
    with pytest.raises(ProbeError):
        firewall._block(ID, "broken", *fields)
    assert not [i for i in firewall.firewall().items if i["action_id"] == ID]


@ON_WINDOWS
def test_windows_rules_are_listed_quickly():
    start = time.monotonic()
    listing = firewall.firewall()
    warnings.warn(f"{listing.detail} {time.monotonic() - start:.1f} s", stacklevel=1)
    assert len(listing.items) > 100
    assert {"in", "out"} == {i["direction"] for i in listing.items}


def test_actions_match_the_code():
    assert set(ACTIONS) == {
        "block_address",
        "block_port",
        "block_program",
        "firewall_on",
        "unblock",
    }
