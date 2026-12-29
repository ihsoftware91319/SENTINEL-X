"""Which events belong together, and how the owner handles them as one."""

from datetime import timedelta

import pytest
from conftest import API, PASSWORD
from sentinel_core.rules import about
from sqlalchemy import select, text, update
from test_detection import BAD, PUBLIC, entry, found, listening, peer, process, task
from test_inventory import body

from sentinel_backend.models import AuditLog, Incident, SecurityEvent
from sentinel_backend.security import utcnow
from sentinel_backend.services import maintenance


@pytest.fixture
def send(device):
    def _send(kind, *items, **over):
        assert device.send("PUT", "inventory", body(*items, kind=kind, **over)).status_code == 204

    return _send


@pytest.fixture
def incidents(owner):
    def _incidents(**params):
        return owner.get(f"{API}/incidents", params=params).json()["items"]

    return _incidents


def detected(outcome="stopped", severity="high", path=BAD, minutes_ago=5, **over):
    at = (utcnow() - timedelta(minutes=minutes_ago)).isoformat()
    return {
        "key": "{A}", "name": "Trojan:Win32/Example", "severity": severity, "outcome": outcome,
        "executed": False, "path": path, "files": 1, "first_at": at, "last_at": at, **over,
    }  # fmt: skip


def test_the_same_thing_has_one_name():
    quoted = r'"C:\Users\Public\x.exe" /silent'
    assert about(file=quoted) == about(file=r"%PUBLIC%\x.exe") == about(file=BAD)
    assert about(file=r"C:\Apps\A.exe") != about(file=r"C:\Apps\B.exe")
    assert about(account=r"PC\Sam") == about(account="sam")
    assert about(address=f"::ffff:{PUBLIC}") == about(address=PUBLIC)
    assert about(address="192.168.1.1", file=None, account=None) == ()


def test_defender_detections():
    assert found("defender", detected()) == [("defender.detection", "malicious")]
    assert found("defender", detected(severity="low")) == [("defender.detection", "suspicious")]
    unknown = detected("found", "unknown", None, executed=None, files=0)
    assert found("defender", unknown) == [("defender.detection", "suspicious")]


def test_defender_event_follows_the_outcome(owner, send):
    send("defender", detected("found"))
    [e] = owner.get(f"{API}/events").json()["items"]
    assert e["title"].startswith("Microsoft Defender found") and e["evidence"] == "REAL_OBSERVATION"
    send("defender", detected("stopped"))
    [again] = owner.get(f"{API}/events").json()["items"]
    assert again["id"] == e["id"] and "stopped" in again["title"]


def test_events_about_one_file_become_an_incident(send, incidents, owner):
    send("startup", task(BAD))
    assert incidents() == [], "one event is not an incident"
    send("processes", process("x.exe", BAD))
    send("connections", peer("x.exe", PUBLIC), listening(3389))
    [i] = incidents()
    assert i["open"] and i["origin"] == "rule" and i["level"] == "suspicious"
    assert len(i["events"]) == 2 and i["shared"] == [r"file:\users\public\x.exe"]
    assert "and 1 related event" in i["title"]
    send("defender", detected())
    [grown] = incidents()
    assert grown["id"] == i["id"] and len(grown["events"]) == 3 and grown["level"] == "malicious"
    assert grown["title"].startswith("Microsoft Defender found and stopped")
    overview = owner.get(f"{API}/detection").json()
    assert overview["open_incidents"] == 1
    listed = owner.get(f"{API}/events").json()["items"]
    assert sum(e["incident_id"] == i["id"] for e in listed) == 3 and len(listed) == 4


def test_unrelated_or_only_unusual_events_stay_apart(send, incidents):
    send("startup", task(BAD), task(r"C:\Users\Public\y.exe", key="task|y"))
    send("connections", listening(3389), listening(5900))
    unusual = entry("signin", 1, "192.168.1.9", method="remote_desktop", account="sam")
    send("security_log", unusual, entry("signin_failed", 5, account="sam"))
    assert incidents() == []


def test_a_chain_of_links_is_one_incident(send, incidents):
    send("startup", task(BAD))
    send("processes", process("x.exe", BAD))
    # The first shares the file with the startup entry, the second the address with the first.
    send("connections", peer("x.exe", PUBLIC), peer("mshta.exe", PUBLIC))
    [i] = incidents()
    assert len(i["events"]) == 3 and f"address:{PUBLIC}" in i["shared"]


@pytest.fixture
def incident(send, incidents):
    send("startup", task(BAD))
    send("defender", detected())
    [i] = incidents()
    return i


def test_close_reopen_and_come_back(owner, send, incidents, incident, state):
    url = f"{API}/incidents/{incident['id']}"
    closed = owner.post(f"{url}/close", json={"state": "resolved"}).json()
    assert not closed["open"] and {e["state"] for e in closed["events"]} == {"resolved"}
    assert incidents() == [] and len(incidents(closed=True)) == 1
    # The startup entry is still there, so the incident is not over.
    send("startup", task(BAD))
    [back] = incidents()
    assert back["id"] == incident["id"]
    owner.post(f"{url}/close", json={"state": "expected"})
    send("startup", task(BAD))
    assert incidents() == []
    assert owner.post(f"{url}/reopen").json()["open"]
    assert owner.post(f"{url}/close", json={"state": "open"}).status_code == 422
    with state.db.read() as db:
        actions = [e.action for e in db.scalars(select(AuditLog).order_by(AuditLog.seq))]
    assert actions[-3:] == ["incident.closed", "incident.closed", "incident.reopened"]


def test_a_new_event_after_closing_starts_a_new_incident(owner, send, incidents, incident):
    owner.post(f"{API}/incidents/{incident['id']}/close", json={"state": "resolved"})
    send("processes", process("x.pdf.exe", r"C:\Users\Public\x.pdf.exe"))
    send("startup", task(r"C:\Users\Public\x.pdf.exe", key="task|2"))
    [new] = incidents()
    assert new["id"] != incident["id"]


def test_owner_can_follow_one_event_and_keep_notes(owner, send, state):
    send("connections", listening(3389))
    [e] = owner.get(f"{API}/events").json()["items"]
    r = owner.post(f"{API}/events/{e['id']}/incident")
    assert r.status_code == 201 and r.json()["origin"] == "owner"
    assert owner.post(f"{API}/events/{e['id']}/incident").status_code == 409
    assert owner.post(f"{API}/events/999/incident").status_code == 404
    url = f"{API}/incidents/{r.json()['id']}/notes"
    noted = owner.post(url, json={"text": "  private words <b>  "})
    assert noted.status_code == 201
    assert [n["text"] for n in noted.json()["notes"]] == ["private words <b>"]
    assert owner.post(url, json={"text": " "}).status_code == 422
    with state.db.read() as db:
        assert "private words" not in str([a.detail for a in db.scalars(select(AuditLog))])


def test_access_and_paging(owner, send, incidents):
    send("connections", listening(3389), listening(5900), listening(5432))
    for e in owner.get(f"{API}/events").json()["items"]:
        owner.post(f"{API}/events/{e['id']}/incident")
    first = owner.get(f"{API}/incidents?limit=2").json()
    rest = owner.get(f"{API}/incidents?before={first['next_before']}").json()
    assert len(first["items"]) == 2 and len(rest["items"]) == 1 and rest["next_before"] is None
    owner.cookies.clear()
    assert owner.get(f"{API}/incidents").status_code == 401
    for path in ("close", "reopen", "notes"):
        assert owner.post(f"{API}/incidents/1/{path}", json={}).status_code == 401


def test_incidents_expire_with_their_events_and_go_with_the_device(
    owner, device, send, state, incident
):
    with state.db.write() as db:
        db.execute(update(SecurityEvent).values(last_at=utcnow() - timedelta(days=91)))
    assert maintenance.purge(state)["incidents"] == 1
    assert owner.post(f"{API}/incidents/{incident['id']}/reopen").status_code == 404
    send("startup", task(BAD))
    send("defender", detected())
    for action in ("revoke", "delete"):
        owner.post(f"{API}/devices/{device.id}/{action}", json={"password": PASSWORD})
    with state.db.read() as db:
        assert db.scalars(select(Incident)).all() == []
        for table in ("incident_events", "incident_notes"):
            assert db.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0


def test_one_incident_can_be_read_by_its_id(owner, send):
    send("startup", task(BAD))
    [event] = owner.get(f"{API}/events").json()["items"]
    made = owner.post(f"{API}/events/{event['id']}/incident").json()
    owner.post(f"{API}/incidents/{made['id']}/close", json={"state": "expected"})
    got = owner.get(f"{API}/incidents/{made['id']}").json()
    assert got["events"][0]["id"] == event["id"] and got["open"] is False
    assert owner.get(f"{API}/incidents/999").status_code == 404
