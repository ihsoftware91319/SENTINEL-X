"""The real agent client talking to the real backend."""

import os
import subprocess
import sys
import threading
import warnings

import pytest
from conftest import API, BASE, PASSWORD
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

runner = pytest.importorskip("sentinel_agent.runner")
from sentinel_agent import __version__, firewall, inventory  # noqa: E402
from sentinel_agent.client import Client  # noqa: E402
from sentinel_agent.telemetry import host_facts  # noqa: E402


@pytest.fixture
def agent(app, new_code):
    transport = TestClient(app, base_url=BASE)._transport
    key = ec.generate_private_key(ec.SECP256R1())
    client = Client(BASE, key, transport=transport)
    payload = {
        "code": new_code(), "name": "Real host", "agent_version": __version__,
        "public_key": client.public_key_pem(), "key_storage": "test", **host_facts(),
    }  # fmt: skip
    answer = client.send("POST", "enroll", payload)
    return Client(
        BASE, key, answer["device_id"], transport=transport, server_key=answer["server_key"]
    )


def report(client):
    runner.run(client, 30, threading.Event(), once=True)


def test_agent_end_to_end(owner, agent):
    device_id = agent.device_id
    report(agent)

    d = owner.get(f"{API}/devices/{device_id}").json()
    assert d["presence"] == "online" and d["latest"]["memory_total_bytes"] > 0
    assert len(d["capabilities"]) >= 15

    # Whatever this machine really runs must pass the server's own rules.
    for kind in inventory.COLLECTORS:
        inv = owner.get(f"{API}/devices/{device_id}/inventory/{kind}").json()
        if inventory.COLLECTORS[kind].optional:
            assert inv is None  # Never read before the owner wants it.
            continue
        if kind in ("security_log", "defender", "privacy"):
            continue  # Can be empty, and may need administrator rights.
        windows_only = inventory.COLLECTORS[kind].windows_only and sys.platform != "win32"
        assert bool(inv["items"]) != windows_only, inv["detail"]

    # The rules must cope with this machine's real lists. What they say about it is only shown,
    # because a build machine may really have an open port or a disabled service.
    for e in owner.get(f"{API}/events").json()["items"]:
        warnings.warn(f"{e['level']}: {e['title']} {e['facts']} {e['seen']}", stacklevel=1)
    for kind in ("security_log", "defender", "privacy"):
        log = owner.get(f"{API}/devices/{device_id}/inventory/{kind}").json()
        warnings.warn(f"{kind}: {log['status']} {log['detail']}", stacklevel=1)

    owner.post(f"{API}/devices/{device_id}/revoke", json={"password": PASSWORD})
    with pytest.raises(runner.Revoked):
        report(agent)


def ask(owner, device_id, **change):
    return owner.post(f"{API}/actions", json={"device_id": device_id, "change": change})


def approve(owner, answer):
    assert answer.status_code == 201, answer.text
    url = f"{API}/actions/{answer.json()['id']}/approve"
    assert owner.post(url, json={"password": PASSWORD}).status_code == 200
    return answer.json()["id"]


def state(owner, action_id):
    groups = owner.get(f"{API}/actions").json().values()
    return next(a for group in groups for a in group if a["id"] == action_id)


@pytest.fixture
def pretend_windows(monkeypatch):
    """Everything is real except PowerShell, whose changes are remembered instead."""
    calls = []

    def powershell(script, argument=None):
        if script == firewall._LIST:  # Asked for regularly, but only on Windows.
            return []
        calls.append((script, argument))
        if script == firewall._LIFELINES:
            return ["1.1.1.1", "192.168.1.1"]
        if script == firewall._UNBLOCK:
            return {"before": 2, "after": 0}
        return {"good": len(argument["rules"]), "off": [], "ignored": []}

    monkeypatch.setattr(firewall, "powershell", powershell)
    monkeypatch.setattr(firewall, "is_elevated", lambda: True)
    manage = {
        "key": "firewall.manage", "status": "AVAILABLE", "detail": "",
        "data": {"actions": list(firewall.ACTIONS)},
    }  # fmt: skip
    monkeypatch.setattr(runner, "detect", lambda: [manage])
    monkeypatch.setattr(runner, "host_facts", lambda: {"os_version": "Windows"})
    return calls


@pytest.fixture
def windows_agent(owner, agent, app, pretend_windows):
    from sentinel_backend.models import Device

    with app.state.sentinel.db.write() as db:
        db.get_one(Device, agent.device_id).platform = "windows"
    report(agent)
    return agent


def test_agent_carries_out_only_what_was_approved(owner, windows_agent, pretend_windows):
    device_id = windows_agent.device_id
    answer = ask(owner, device_id, kind="block_address", address="93.184.216.34")
    report(windows_agent)
    assert pretend_windows == [], "nothing may happen before the approval"
    action_id = approve(owner, answer)
    report(windows_agent)
    [_, (script, argument)] = pretend_windows
    assert script == firewall._BLOCK and "93.184" not in script
    assert [r["RemoteAddress"] for r in argument["rules"]] == ["93.184.216.34"] * 2
    assert state(owner, action_id)["state"] == "done"
    pretend_windows.clear()
    report(windows_agent)
    assert pretend_windows == [], "one approval is used once"

    undo = approve(owner, owner.post(f"{API}/actions/{action_id}/undo"))
    report(windows_agent)
    assert pretend_windows[0][1] == {"prefix": f"SENTINEL-X-{action_id}-"}
    assert (state(owner, undo)["state"], state(owner, action_id)["state"]) == ("done", "undone")


def test_agent_refuses_what_its_own_backend_did_not_sign(owner, windows_agent, pretend_windows):
    action_id = approve(
        owner, ask(owner, windows_agent.device_id, kind="block_port", port=3389, protocol="tcp")
    )
    windows_agent.server_key = "A" * 43 + "="
    report(windows_agent)
    assert pretend_windows == []
    assert state(owner, action_id)["state"] == "failed"
    assert "not signed" in state(owner, action_id)["result"]


def test_agent_refuses_its_dns_server(owner, windows_agent):
    answer = ask(owner, windows_agent.device_id, kind="block_address", address="1.1.1.1")
    action_id = approve(owner, answer)
    report(windows_agent)
    assert state(owner, action_id)["state"] == "failed"
    assert "DNS" in state(owner, action_id)["result"]


@pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("CI"),
    reason="changes the real firewall, so only on a throwaway Windows machine",
)
def test_windows_firewall_is_changed_and_changed_back_for_real(owner, agent):
    def in_windows(action_id):
        script = f"@(Get-NetFirewallRule -Name 'SENTINEL-X-{action_id}-*' -EA 0).Count"
        run = subprocess.run(["powershell", "-NoProfile", script], capture_output=True, text=True)
        return int(run.stdout)

    report(agent)
    answer = ask(owner, agent.device_id, kind="block_port", port=3389, protocol="tcp")
    action_id = answer.json()["id"]
    assert in_windows(action_id) == 0
    approve(owner, answer)
    report(agent)
    found = state(owner, action_id)
    assert (found["state"], found["present"]) == ("done", True), found
    assert in_windows(action_id) == 1
    warnings.warn(f"firewall: {found['result']}", stacklevel=1)
    approve(owner, owner.post(f"{API}/actions/{action_id}/undo"))
    report(agent)
    assert state(owner, action_id)["state"] == "undone"
    assert in_windows(action_id) == 0


def test_a_warning_about_files_arrives_without_their_names(owner, agent, state, tmp_path):
    """Neither the database nor what the AI would read may hold a name from the owner's folder."""
    from sentinel_agent import watch
    from sentinel_agent.guard import Guard
    from sentinel_agent.history import History

    from sentinel_backend.services import analyst, evidence

    folder = tmp_path / "Divorce papers"
    folder.mkdir()
    files = [folder / f"Letter to lawyer {n}.pdf" for n in range(15)]
    for f in files:
        f.write_bytes(b"%PDF-1.7" + os.urandom(5000))
    history = History()
    guard = Guard(history, lambda *_: None)
    guard.files = watch.current = watch.Watch(tmp_path / "agent")
    try:
        guard.files.choice.add(folder)
        guard.files.choice.add(files[0], unchanging=True)
        watcher = watch.Watcher(guard.files, guard, lambda: history)
        watcher.once(history)
        for f in files:
            f.write_bytes(os.urandom(5000))
        guard.files._kept_due = 0
        watcher.once(history)
        runner.run(agent, 30, threading.Event(), once=True, guard=guard)
    finally:
        watch.current = None
    got = {e["rule"]: e for e in owner.get(f"{API}/events").json()["items"]}
    assert got["files.scrambled"]["title"] == "Files are being made unreadable in: Folder 1"
    assert got["files.kept"]["title"] == "Item 2 that you keep unchanged was changed"
    d = owner.get(f"{API}/devices/{agent.device_id}").json()
    [found] = [c for c in d["capabilities"] if c["key"] == "files.watch"]
    assert found["data"]["on"] and found["data"]["watched"][0]["files"] == 15
    with state.db.read() as db:
        read = evidence.about_question(db, state.settings, "What happened to my files?")
    records = read.records
    assert analyst.STEPS["stop_ransomware"].fits(read)
    assert any("made unreadable" in r.text for r in records)
    stored = b"".join(f.read_bytes() for f in state.settings.data_dir.glob("*.db*"))
    texts = [str(got), str(d), *(r.text for r in records)]
    for private in ("Divorce", "lawyer", tmp_path.name):
        assert not any(private in t for t in texts)
        assert private.encode() not in stored


def test_a_first_use_of_the_microphone_is_one_event_for_both(owner, agent, state, monkeypatch):
    """The computer and the backend judge the same list. The owner must not be asked twice."""
    from datetime import UTC, datetime

    from sentinel_agent import guard, privacy
    from sentinel_agent.history import History

    from sentinel_backend.services import evidence

    now = int((datetime.now(UTC) - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds()) * 10**7
    programs = []
    consent = privacy.Consent(
        {}, {"microphone": privacy.Record("Allow", "Allow", [], programs)}
    )  # fmt: skip
    monkeypatch.setattr(privacy, "read_consent", lambda: consent)
    only = {"privacy": inventory.Collector(privacy.privacy, 0)}
    monkeypatch.setattr(guard, "COLLECTORS", only)
    monkeypatch.setitem(inventory.COLLECTORS, "privacy", only["privacy"])
    watching = guard.Guard(History(), lambda *_: None)

    def look():
        runner.run(agent, 30, threading.Event(), once=True, guard=watching)
        found = owner.get(f"{API}/events").json()["items"]
        return [e["title"] for e in found if e["rule"].startswith("privacy.")]

    assert look() == []
    path = "C:#Program Files#Zoom#Zoom.exe"
    programs.append(privacy.Entry(path, None, now - 10**9, now))
    assert look() == ["Zoom.exe used your microphone for the first time"] == look()
    changes = owner.get(f"{API}/devices/{agent.device_id}/changes").json()["items"]
    assert [(c["kind"], c["change"], c["name"]) for c in changes] == [
        ("privacy", "added", "Zoom.exe")
    ]
    with state.db.read() as db:
        read = evidence.about_question(db, state.settings, "Who used my microphone?")
    texts = [r.text for r in read.records]
    assert any("microphone access added: Zoom.exe" in t for t in texts)
    assert any("Zoom.exe" in t and "last start" in t for t in texts)
