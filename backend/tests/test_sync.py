"""Events a computer found by itself: the real agent, its queue, and the real backend."""

import json
import threading
from datetime import timedelta

import pytest
from conftest import API, FakeDevice
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from test_agent_contract import agent, report  # noqa: F401
from test_detection import peer, process, task

from sentinel_backend.models import AuditLog, Incident, IntelService, SecurityEvent
from sentinel_backend.security import utcnow

guard = pytest.importorskip("sentinel_agent.guard")
from sentinel_agent import inventory, runner  # noqa: E402
from sentinel_agent.history import History  # noqa: E402

BAD = r"C:\Users\Public\x.pdf.exe"


@pytest.fixture
def computer(monkeypatch, agent):  # noqa: F811
    """The real agent on a computer whose lists are made up."""

    class Computer:
        pass

    c = Computer()
    c.id, c.alerts, c.history = agent.device_id, [], History()
    c.lists = {"processes": [], "connections": [], "startup": []}
    collectors = {
        k: inventory.Collector(lambda k=k: inventory.Listing(c.lists[k], "ok"), 0) for k in c.lists
    }
    monkeypatch.setattr(guard, "COLLECTORS", collectors)
    monkeypatch.setattr(inventory, "COLLECTORS", collectors)
    monkeypatch.setattr(guard, "WINDOWS", False)
    monkeypatch.setattr(runner, "detect", lambda: [])
    c.guard = guard.Guard(c.history, lambda *a: c.alerts.append(a))

    def offline():
        """The backend is off: checks run, and nothing can be sent."""
        c.guard.check(threading.Event(), linked=True)

    def online():
        link = runner.Link(agent, 30, c.guard, lambda _: None)
        for step in (link.greet, lambda s: c.guard.check(s, linked=True), link.deliver):
            step(threading.Event())

    c.offline, c.online = offline, online
    return c


@pytest.fixture
def events(owner):
    return lambda q="": owner.get(f"{API}/events{q}").json()["items"]


def infected():
    return {
        "processes": [process("x.pdf.exe", BAD)],
        "connections": [peer("x.pdf.exe", "93.184.216.34", key="c")],
        "startup": [task(BAD)],
    }


def test_what_happened_while_the_backend_was_off_arrives_once(owner, computer, events, state):
    clean, computer.lists = computer.lists, infected()
    computer.offline()
    computer.offline()
    assert len(computer.alerts) == 1 and events() == []
    computer.lists = clean  # Gone again before the backend returns.
    noticed = {e.fingerprint: e.noticed_at for e in computer.history.events()}
    for _ in range(3):
        computer.online()
    found = events()
    assert len(found) == len(noticed) == 3
    assert all(e["noticed_at"] < e["last_at"] or e["first_at"] == e["noticed_at"] for e in found)
    [incident] = owner.get(f"{API}/incidents").json()["items"]
    assert len(incident["events"]) == 3
    assert len({e.incident_id for e in computer.history.events()}) == 1
    with state.db.read() as db:
        assert db.scalar(select(func.count()).select_from(Incident)) == 1


def test_seen_by_both_is_one_event(owner, computer, events, state):
    """The backend checks the same lists with the same rules, so both find the same things."""
    computer.lists = infected()
    computer.offline()
    for _ in range(3):
        computer.online()
    assert len(events()) == 3
    assert len(owner.get(f"{API}/incidents").json()["items"]) == 1
    with state.db.read() as db:
        here = set(db.scalars(select(SecurityEvent.fingerprint)))
    assert here == {e.fingerprint for e in computer.history.events()}


def test_verdicts_go_down_and_cannot_come_up(owner, computer, events):
    computer.lists = infected()
    computer.online()
    [incident] = owner.get(f"{API}/incidents").json()["items"]
    owner.post(f"{API}/incidents/{incident['id']}/close", json={"state": "expected"})
    computer.online()
    computer.offline()
    assert computer.history.events() == [] and len(computer.alerts) == 1
    computer.online()
    assert events() == [] and len(events("?reviewed=true")) == 3


def test_dealt_with_and_seen_again_while_off_opens_again(owner, computer, events):
    computer.lists = {**computer.lists, "startup": [task(BAD)]}
    computer.online()
    [e] = events()
    computer.lists["startup"] = []
    owner.post(f"{API}/events/{e['id']}/review", json={"state": "resolved"})
    computer.online()
    computer.lists["startup"] = [task(BAD)]
    computer.offline()
    computer.lists["startup"] = []
    assert events() == []
    computer.online()
    assert [x["id"] for x in events()] == [e["id"]]


def test_what_was_seen_before_the_verdict_does_not_open_it_again(owner, computer, events):
    computer.lists = {**computer.lists, "startup": [task(BAD)]}
    computer.online()
    computer.offline()  # Changes the event after it was sent, so it waits again.
    computer.lists["startup"] = []
    [e] = events()
    owner.post(f"{API}/events/{e['id']}/review", json={"state": "resolved"})
    computer.online()
    assert events() == [] and computer.history.events() == []


def test_a_large_backlog_arrives_completely(computer, events):
    many = [process("x.pdf.exe", f"C:\\{n}\\x.pdf.exe", pid=n) for n in range(130)]
    computer.lists = {**computer.lists, "processes": many}
    computer.offline()
    computer.lists["processes"] = []
    computer.online()
    assert len(events("?limit=200")) == 130 and computer.history.waiting() == []


def finding(**over):
    now = utcnow().isoformat()
    return {
        "fingerprint": "a" * 64, "rule": "process.masquerade", "level": "suspicious",
        "evidence": "INFERRED", "title": "t", "reason": "r", "action": "a",
        "facts": [{"label": "File", "value": "x"}], "seen": [], "subjects": ["file:x"],
        "first_at": now, "last_at": now, "noticed_at": now, **over,
    }  # fmt: skip


@pytest.mark.parametrize(
    "over",
    [
        {"rule": "intel.listed"},
        {"level": "malicious"},
        {"evidence": "EXTERNAL_INTEL"},
        {"evidence": "DEMO"},
        {"fingerprint": "x"},
        {"subjects": ["address:192.168.1.1"]},
        {"subjects": ["address:not an address"]},
        {"subjects": ["other:x"]},
        {"state": "expected"},
        {"first_at": "2026-01-01T00:00:00"},
        {"title": "x" * 301},
    ],
)
def test_a_computer_cannot_claim_more_than_its_rules_can(device, events, over):
    assert device.send("POST", "events", {"events": [finding(**over)]}).status_code == 422
    assert events() == []


def test_times_from_a_wrong_clock_are_not_believed(device, events):
    future = (utcnow() + timedelta(days=9)).isoformat()
    sent = finding(first_at=future, last_at=future, noticed_at=future)
    assert device.send("POST", "events", {"events": [sent]}).status_code == 200
    [e] = events()
    assert max(e["first_at"], e["last_at"], e["noticed_at"]) <= utcnow().isoformat()


def test_a_computer_cannot_rewrite_another_rules_event_or_another_computers(
    owner, app, new_code, device, events
):
    device.send("POST", "events", {"events": [finding()]})
    device.send("POST", "events", {"events": [finding(rule="process.double_extension")]})
    assert [e["rule"] for e in events()] == ["process.masquerade"]
    other = FakeDevice(TestClient(app, base_url="http://127.0.0.1:8765"))
    other.enroll(new_code())
    [e] = events()
    owner.post(f"{API}/events/{e['id']}/review", json={"state": "expected"})
    answer = other.send("POST", "events", {"events": [finding()]}).json()
    assert json.loads(answer["payload"])["verdicts"] == {}
    assert [x["device_id"] for x in events()] == [other.id]


def test_only_older_facts_do_not_replace_newer_ones(device, events):
    device.send("POST", "events", {"events": [finding(title="new")]})
    old = (utcnow() - timedelta(days=2)).isoformat()
    late = finding(title="old", first_at=old, last_at=old, noticed_at=old)
    device.send("POST", "events", {"events": [late]})
    [e] = events()
    assert e["title"] == "new" and e["first_at"][:10] == old[:10]


def test_addresses_found_offline_are_looked_up_only_with_a_key(device, state):
    sent = finding(subjects=["address:93.184.216.34", "address:2606:2800:220:1::1"])
    device.send("POST", "events", {"events": [sent]})
    assert state.intel.waiting == {}
    with state.db.write() as db:
        db.add(
            IntelService(id="otx", sealed_key="x", every_address=False, used_on="", used=0)
        )  # fmt: skip
    device.send("POST", "events", {"events": [sent]})
    assert list(state.intel.waiting) == ["93.184.216.34"]


def test_the_audit_log_is_not_flooded(device, state):
    with state.db.read() as db:
        before = db.scalar(select(func.count()).select_from(AuditLog))
    device.send("POST", "events", {"events": [finding()]})
    with state.db.read() as db:
        assert db.scalar(select(func.count()).select_from(AuditLog)) == before


def test_agent_report_still_runs_for_real(owner, agent):  # noqa: F811
    report(agent)
    assert owner.get(f"{API}/devices/{agent.device_id}").json()["agent_version"] == "0.12.0"
