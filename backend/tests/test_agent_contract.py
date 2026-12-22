"""The real agent client talking to the real backend."""

import sys
import threading
import warnings

import pytest
from conftest import API, BASE, PASSWORD
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

runner = pytest.importorskip("sentinel_agent.runner")
from sentinel_agent import __version__, inventory  # noqa: E402
from sentinel_agent.client import Client  # noqa: E402
from sentinel_agent.telemetry import host_facts  # noqa: E402


def test_agent_end_to_end(owner, app, new_code):
    transport = TestClient(app, base_url=BASE)._transport
    key = ec.generate_private_key(ec.SECP256R1())
    client = Client(BASE, key, transport=transport)
    payload = {
        "code": new_code(), "name": "Real host", "agent_version": __version__,
        "public_key": client.public_key_pem(), "key_storage": "test", **host_facts(),
    }  # fmt: skip
    device_id = client.send("POST", "enroll", payload)["device_id"]
    client = Client(BASE, key, device_id, transport=transport)
    runner.run(client, 30, threading.Event(), once=True)

    d = owner.get(f"{API}/devices/{device_id}").json()
    assert d["presence"] == "online" and d["latest"]["memory_total_bytes"] > 0
    assert len(d["capabilities"]) >= 15

    # Whatever this machine really runs must pass the server's own rules.
    for kind in inventory.COLLECTORS:
        inv = owner.get(f"{API}/devices/{device_id}/inventory/{kind}").json()
        if kind in ("security_log", "defender"):
            continue  # Can be empty, and may need administrator rights.
        windows_only = inventory.COLLECTORS[kind].windows_only and sys.platform != "win32"
        assert bool(inv["items"]) != windows_only, inv["detail"]

    # The rules must cope with this machine's real lists. What they say about it is only shown,
    # because a build machine may really have an open port or a disabled service.
    for e in owner.get(f"{API}/events").json()["items"]:
        warnings.warn(f"{e['level']}: {e['title']} {e['facts']} {e['seen']}", stacklevel=1)
    for kind in ("security_log", "defender"):
        log = owner.get(f"{API}/devices/{device_id}/inventory/{kind}").json()
        warnings.warn(f"{kind}: {log['status']} {log['detail']}", stacklevel=1)

    owner.post(f"{API}/devices/{device_id}/revoke", json={"password": PASSWORD})
    with pytest.raises(runner.Revoked):
        runner.run(client, 30, threading.Event(), once=True)
