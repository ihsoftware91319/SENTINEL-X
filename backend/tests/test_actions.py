"""Approvals and policies: what may be asked, who decides, and what a computer is handed."""

import base64
import hashlib
import json
from datetime import timedelta

import pytest
from conftest import API, PASSWORD, FakeDevice
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from test_detection import listening, peer
from test_inventory import body

from sentinel_backend.models import (
    ActionKind,
    ApprovalRequest,
    AuditLog,
    Device,
    IntelAnswer,
    IntelService,
)
from sentinel_backend.security import utcnow
from sentinel_backend.services import maintenance, policy

BAD = "93.184.216.34"
KINDS = [k.value for k in ActionKind]


def capabilities(status="AVAILABLE", actions=KINDS, profiles=None):
    manage = {
        "key": "firewall.manage", "status": status, "detail": "", "data": {"actions": actions},
    }  # fmt: skip
    read = {
        "key": "firewall.read", "status": "AVAILABLE", "detail": "",
        "data": {"profiles": profiles or {"Domain": True, "Private": True, "Public": True}},
    }  # fmt: skip
    return {"agent_version": "0.5.0", "capabilities": [manage, read]}


@pytest.fixture
def computer(device):
    assert device.send("PUT", "capabilities", capabilities()).status_code == 204
    return device


@pytest.fixture
def ask(owner, computer):
    def _ask(kind="block_address", status=201, **target):
        if kind == "block_address" and not target:
            target = {"address": BAD}
        change = {"kind": kind, **target}
        r = owner.post(f"{API}/actions", json={"device_id": computer.id, "change": change})
        assert r.status_code == status, r.text
        return r.json()

    return _ask


@pytest.fixture
def approve(owner):
    def _approve(action, status=200, password=PASSWORD):
        r = owner.post(f"{API}/actions/{action['id']}/approve", json={"password": password})
        assert r.status_code == status, r.text
        return r.json()

    return _approve


def collect(device):
    r = device.send("POST", "actions", {})
    assert r.status_code == 200, r.text
    return r.json()


def answer(device, action, ok=True, status=204):
    r = device.send("POST", f"actions/{action['id']}/result", {"ok": ok, "detail": "said so"})
    assert r.status_code == status, r.text


def beat(device):
    return device.send("POST", "heartbeat", {}).json()


def groups(owner):
    return owner.get(f"{API}/actions").json()


def move_back(state, **by):
    """Let time pass for every request."""
    with state.db.write() as db:
        for row in db.scalars(select(ApprovalRequest)):
            row.expires_at -= timedelta(**by)
            row.requested_at -= timedelta(**by)


def test_nothing_is_handed_over_without_approval(owner, computer, ask, approve):
    action = ask()
    assert action["state"] == "waiting" and action["title"] == f"Block {BAD}"
    assert beat(computer)["actions_waiting"] is False and collect(computer) == []
    approve(action, 403, "wrong password here")
    assert collect(computer) == []
    approve(action)
    assert beat(computer)["actions_waiting"] is True
    [envelope] = collect(computer)
    payload = json.loads(envelope["payload"])
    assert payload["device"] == computer.id and payload["target"] == {"address": BAD}
    key = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(beat(computer)["server_key"]))
    key.verify(base64.b64decode(envelope["signature"]), envelope["payload"].encode())

    assert [a["id"] for a in collect(computer)] == [action["id"]], "until the computer answers"
    answer(computer, action)
    assert collect(computer) == [] and beat(computer)["actions_waiting"] is False
    [block] = groups(owner)["blocks"]
    assert block["state"] == "done" and block["result"] == "said so" and block["can_undo"]
    answer(computer, action)  # The same answer twice is harmless.
    approve(action, 409)


def test_declined_is_final(owner, computer, ask, approve):
    action = ask()
    assert owner.post(f"{API}/actions/{action['id']}/decline").json()["state"] == "declined"
    approve(action, 409)
    assert collect(computer) == []
    answer(computer, action, status=409)
    ask()  # The owner may change their mind.


def test_undo_needs_its_own_approval(owner, computer, ask, approve):
    action = ask()
    assert owner.post(f"{API}/actions/{action['id']}/undo").status_code == 409
    approve(action)
    collect(computer)
    answer(computer, action)
    undo = owner.post(f"{API}/actions/{action['id']}/undo").json()
    assert undo["title"] == f"Undo: Block {BAD}" and collect(computer) == []
    assert owner.post(f"{API}/actions/{action['id']}/undo").status_code == 409
    approve(undo)
    [envelope] = collect(computer)
    assert json.loads(envelope["payload"])["target"]["action"] == action["id"]
    answer(computer, undo)
    now = groups(owner)
    assert now["blocks"] == [] and {a["state"] for a in now["history"]} == {"undone", "done"}


def test_a_failed_undo_leaves_the_block_undoable(owner, computer, ask, approve):
    action = ask()
    approve(action)
    collect(computer)
    answer(computer, action)
    undo = owner.post(f"{API}/actions/{action['id']}/undo").json()
    approve(undo)
    collect(computer)
    answer(computer, undo, ok=False)
    assert groups(owner)["blocks"][0]["can_undo"]
    assert owner.post(f"{API}/actions/{action['id']}/undo").status_code == 201


@pytest.mark.parametrize(
    "target",
    [
        {"kind": "block_address", "address": "192.168.1.1"},
        {"kind": "block_address", "address": "127.0.0.1"},
        {"kind": "block_address", "address": "::ffff:10.0.0.1"},
        {"kind": "block_address", "address": "224.0.0.1"},
        {"kind": "block_address", "address": "8.8.8.0/24"},
        {"kind": "block_port", "port": 68, "protocol": "udp"},
        {"kind": "block_port", "port": 8765, "protocol": "tcp"},
        {"kind": "block_program", "path": r"C:\Windows\System32\svchost.exe"},
        {"kind": "block_program", "path": r"c:\program files\Windows Defender\MsMpEng.exe"},
    ],
)
def test_policy_refuses(ask, target):
    assert ask(**target, status=409)["error"]["code"] == "not_allowed"


@pytest.mark.parametrize(
    "target",
    [
        {"kind": "block_program", "path": "game.exe"},
        {"kind": "block_program", "path": r"C:\Games\*.exe"},
        {"kind": "block_program", "path": r"C:\Games\..\Windows\explorer.exe"},
        {"kind": "block_program", "path": r"\\server\share\game.exe"},
        {"kind": "block_program", "path": r"%windir%\explorer.exe"},
        {"kind": "block_port", "port": 0, "protocol": "tcp"},
        {"kind": "firewall_on", "profile": "All"},
        {"kind": "firewall_off", "profile": "Public"},
        {"kind": "unblock", "action": "x"},
        {"kind": "block_address", "address": BAD, "script": "calc"},
    ],
)
def test_malformed_changes_are_rejected(ask, target):
    ask(**target, status=422)


def test_allowed_kinds(ask):
    ask("block_port", port=3389, protocol="tcp")
    ask("firewall_on", profile="Public")
    program = ask("block_program", path=r'"C:\Games\Some Game\game.exe"')
    assert program["target"] == {"path": r"C:\Games\Some Game\game.exe"}
    assert program["title"] == "Keep game.exe off the network"


def test_duplicates(owner, computer, ask, approve):
    action = ask()
    ask(address="::ffff:" + BAD, status=409)
    approve(action)
    ask(status=409)
    collect(computer)
    answer(computer, action)
    assert ask(status=409)["error"]["code"] == "already_blocked"
    program = ask("block_program", path=r"C:\Games\game.exe")
    assert ask("block_program", path=r"c:\games\GAME.EXE", status=409)
    assert program["state"] == "waiting"


@pytest.mark.parametrize(
    "report,words",
    [
        (capabilities("PERMISSION_REQUIRED"), "as administrator"),
        (capabilities(actions=[]), "Update the agent"),
    ],
)
def test_computer_must_be_able_to(owner, computer, ask, approve, report, words):
    action = ask()
    computer.send("PUT", "capabilities", report)
    assert words in ask(address="93.184.216.35", status=409)["error"]["message"]
    assert words in approve(action, 409)["error"]["message"]


def test_policy_is_checked_again_when_the_computer_collects(owner, computer, ask, approve):
    action = ask()
    approve(action)
    computer.send("PUT", "capabilities", capabilities("PERMISSION_REQUIRED"))
    assert collect(computer) == []
    [failed] = groups(owner)["history"]
    assert failed["state"] == "failed" and "administrator" in failed["result"]


def test_only_windows(owner, computer, ask, state):
    with state.db.write() as db:
        db.execute(update(Device).values(platform="linux"))
    assert "Windows" in ask(status=409)["error"]["message"]


def test_old_requests_and_approvals_expire(owner, computer, ask, approve, state):
    waiting = ask()
    move_back(state, days=8)
    approve(waiting, 409)
    approved = ask()
    approve(approved)
    move_back(state, hours=2)
    assert beat(computer)["actions_waiting"] is False and collect(computer) == []
    assert [a["state"] for a in groups(owner)["history"]] == ["expired", "expired"]


def test_missing_answer_is_said_and_a_late_one_counts(owner, computer, ask, approve, state):
    action = ask()
    approve(action)
    collect(computer)
    move_back(state, hours=2)
    [block] = groups(owner)["blocks"]
    assert block["state"] == "unconfirmed" and block["can_undo"] and collect(computer) == []
    answer(computer, action)
    assert groups(owner)["blocks"][0]["state"] == "done"


def test_a_device_sees_only_its_own(owner, app, new_code, computer, ask, approve):
    action = ask()
    approve(action)
    other = FakeDevice(TestClient(app, base_url="http://127.0.0.1:8765"))
    assert other.enroll(new_code()).status_code == 201
    assert collect(other) == []
    answer(other, action, status=404)


def rule(action_id=None, **over):
    return {
        "key": action_id or "x", "name": "x", "direction": "out", "action": "block",
        "enabled": True, "program": None, "service": None, "protocol": None, "local_ports": None,
        "remote_ports": None, "remote_addresses": BAD, "profiles": "All", "group": None,
        "action_id": action_id, **over,
    }  # fmt: skip


def test_a_block_removed_in_windows_is_noticed(owner, computer, ask, approve):
    action = ask()
    approve(action)
    collect(computer)
    answer(computer, action)

    def present(*items, **over):
        listing = body(*items, kind="firewall", **over)
        assert computer.send("PUT", "inventory", listing).status_code == 204
        return groups(owner)["blocks"][0]["present"]

    assert groups(owner)["blocks"][0]["present"] is None, "no list yet"
    assert present(rule(action["id"])) is True
    assert present(rule(action["id"], enabled=False)) is False
    assert present(rule(), truncated=True) is None
    assert present(rule()) is False
    ask()  # So it can be blocked again.


def listed(state, address=BAD):
    with state.db.write() as db:
        db.merge(
            IntelService(id="abuseipdb", sealed_key="", every_address=False, used_on="", used=0)
        )
        db.flush()
        db.add(
            IntelAnswer(
                address=address, service="abuseipdb", verdict="listed", summary="bad",
                evidence="EXTERNAL_INTEL", checked_at=utcnow(),
            )
        )  # fmt: skip


def test_policy_suggests_blocking_a_listed_address_once(owner, computer, state):
    listed(state)
    send = lambda: computer.send("PUT", "inventory", body(peer("x.exe", BAD), kind="connections"))  # noqa: E731
    assert send().status_code == 204
    [found] = groups(owner)["waiting"]
    assert (found["origin"], found["state"]) == ("policy", "waiting")
    assert found["target"] == {"address": BAD} and found["reason"]
    assert collect(computer) == [], "a policy cannot approve"
    owner.post(f"{API}/actions/{found['id']}/decline")
    send()
    assert groups(owner)["waiting"] == [], "declined once is enough"


def test_policy_suggests_turning_the_firewall_on(owner, computer, state, approve):
    off = capabilities(profiles={"Domain": True, "Private": True, "Public": False})
    computer.send("PUT", "capabilities", off)
    computer.send("PUT", "capabilities", off)
    [found] = groups(owner)["waiting"]
    assert found["target"] == {"profile": "Public"} and found["origin"] == "policy"
    approve(found)
    collect(computer)
    answer(computer, found)
    computer.send("PUT", "capabilities", capabilities())
    assert groups(owner)["waiting"] == [] and groups(owner)["blocks"] == []
    computer.send("PUT", "capabilities", off)
    assert len(groups(owner)["waiting"]) == 1, "it was turned off again"


def test_policy_can_be_turned_off(owner, computer, state):
    on = {p["id"] for p in owner.get(f"{API}/policies").json() if p["enabled"]}
    assert on == {"suggest_address", "suggest_firewall", "suggest_cut"}
    for p in owner.get(f"{API}/policies").json():
        r = owner.put(f"{API}/policies/{p['id']}", json={"enabled": False})
        assert r.json()["enabled"] is False
    listed(state)
    computer.send("PUT", "inventory", body(peer("x.exe", BAD), kind="connections"))
    computer.send("PUT", "capabilities", capabilities(profiles={"Public": False}))
    assert groups(owner)["waiting"] == []
    assert owner.put(f"{API}/policies/nope", json={"enabled": True}).status_code == 404


def test_blocking_without_asking_takes_the_password_once(owner, computer, state):
    url = f"{API}/policies/auto_address"
    assert owner.put(url, json={"enabled": True}).status_code == 422
    wrong = owner.put(url, json={"enabled": True, "password": "wrong password here"})
    assert wrong.status_code == 403
    listed(state)
    send = lambda *a: computer.send(  # noqa: E731
        "PUT", "inventory", body(*(peer("x.exe", x) for x in a), kind="connections")
    )
    r = owner.put(url, json={"enabled": True, "password": PASSWORD})
    assert r.json()["enabled"] and r.json()["automatic"]
    send(BAD)
    [found] = groups(owner)["waiting"]
    assert (found["state"], found["decided_by"]) == ("approved", "SENTINEL X")
    [change] = collect(computer)
    assert json.loads(change["payload"])["target"] == {"address": BAD}
    answer(computer, found)
    assert [b["id"] for b in groups(owner)["blocks"] if b["can_undo"]] == [found["id"]]
    # A wrong list cannot block everything: the rest waits for the owner.
    many = [f"93.184.216.{n}" for n in range(100, 100 + policy.MAX_AUTOMATIC)]
    for a in many:
        listed(state, a)
    send(*many)
    states = [a["state"] for a in groups(owner)["waiting"]]
    assert states.count("approved") == policy.MAX_AUTOMATIC - 1 and states.count("waiting") == 1


def scrambled(computer, day="2026-12-01", mark=""):
    found = {
        "fingerprint": hashlib.sha256((day + mark).encode()).hexdigest(),
        "rule": "files.scrambled", "level": "suspicious", "evidence": "INFERRED",
        "title": f"{mark}Files are being made unreadable in: Documents", "reason": "r",
        "action": "a", "facts": [], "seen": [], "subjects": [],
        "first_at": utcnow().isoformat(), "last_at": utcnow().isoformat(),
        "noticed_at": utcnow().isoformat(),
    }  # fmt: skip
    r = computer.send("POST", "events", {"events": [found]})
    assert r.status_code == 200, r.text


def test_scrambled_files_suggest_cutting_the_internet(owner, computer, approve):
    scrambled(computer, mark="Drill: ")
    assert groups(owner)["waiting"] == [], "a drill is no reason"
    scrambled(computer)
    [found] = groups(owner)["waiting"]
    assert (found["kind"], found["state"], found["target"]) == ("cut_internet", "waiting", {})
    approve(found)
    collect(computer)
    answer(computer, found)
    [block] = groups(owner)["blocks"]
    undo = owner.post(f"{API}/actions/{block['id']}/undo").json()
    approve(undo)
    collect(computer)
    answer(computer, undo)
    scrambled(computer)
    assert groups(owner)["waiting"] == [], "the same attack was already dealt with"
    scrambled(computer, day="2026-12-02")
    assert len(groups(owner)["waiting"]) == 1, "a new attack is a new reason"


def test_an_older_agent_cannot_cut_the_internet(owner, device):
    old = [k for k in KINDS if k != "cut_internet"]
    device.send("PUT", "capabilities", capabilities(actions=old))
    r = owner.post(
        f"{API}/actions", json={"device_id": device.id, "change": {"kind": "cut_internet"}}
    )
    assert r.status_code == 409 and "Update the agent" in r.json()["error"]["message"]


def test_open_ports_are_suggested_only_when_asked_for(owner, computer):
    send = lambda: computer.send("PUT", "inventory", body(listening(3389), kind="connections"))  # noqa: E731
    send()
    assert groups(owner)["waiting"] == []
    owner.put(f"{API}/policies/suggest_port", json={"enabled": True})
    send()
    [found] = groups(owner)["waiting"]
    assert found["target"] == {"port": 3389, "protocol": "tcp"} and found["state"] == "waiting"


def test_events_offer_a_fitting_change(owner, computer, ask, state):
    listed(state)
    items = [peer("x.exe", BAD), listening(3389)]
    computer.send("PUT", "inventory", body(*items, kind="connections"))
    events = owner.get(f"{API}/events").json()["items"]
    offers = {o["title"]: (e["id"], o["change"]) for e in events for o in e["offers"]}
    assert set(offers) == {f"Block {BAD}", "Block incoming TCP port 3389"}
    event_id, change = offers["Block incoming TCP port 3389"]
    r = owner.post(
        f"{API}/actions",
        json={"device_id": computer.id, "change": change, "event_id": event_id},
    )
    assert r.status_code == 201 and "3389" in r.json()["reason"]


def test_viewer_may_look_but_not_decide(owner, ask, state):
    action = ask()
    with state.db.write() as db:
        from sentinel_backend.models import User

        db.execute(update(User).values(role="viewer"))
    assert len(groups(owner)["waiting"]) == 1
    url = f"{API}/actions/{action['id']}"
    for r in (
        owner.post(f"{url}/approve", json={"password": PASSWORD}),
        owner.post(f"{url}/decline"),
        owner.post(f"{url}/undo"),
        owner.put(f"{API}/policies/suggest_address", json={"enabled": False}),
    ):
        assert r.status_code == 403


def test_every_step_is_audited(owner, computer, ask, approve, state):
    action = ask()
    approve(action)
    collect(computer)
    answer(computer, action)
    with state.db.read() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.action.like("action.%"))).all()
    assert [(r.action, r.actor_type) for r in rows] == [
        ("action.requested", "user"), ("action.approved", "user"), ("action.done", "device"),
    ]  # fmt: skip
    assert all(r.detail["title"] == f"Block {BAD}" for r in rows)


def test_retention_keeps_blocks_in_force(owner, computer, ask, approve, state):
    kept = ask()
    approve(kept)
    collect(computer)
    answer(computer, kept)
    ask("block_port", port=22, protocol="tcp")
    move_back(state, days=200)
    assert maintenance.purge(state)["actions"] == 1
    assert [a["id"] for a in groups(owner)["blocks"]] == [kept["id"]]


def test_deleting_a_device_deletes_its_requests(owner, computer, ask, state):
    ask()
    owner.post(f"{API}/devices/{computer.id}/revoke", json={"password": PASSWORD})
    assert groups(owner) == {"waiting": [], "blocks": [], "history": []}
    owner.post(f"{API}/devices/{computer.id}/delete", json={"password": PASSWORD})
    with state.db.read() as db:
        assert db.scalars(select(ApprovalRequest)).all() == []
