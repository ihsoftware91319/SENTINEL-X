"""Search, notices and diagnostics."""

from datetime import timedelta

import pytest
from conftest import API, PASSWORD
from sqlalchemy import text, update
from test_inventory import body, service
from test_timeline import beats, event  # noqa: F401 - fixtures

from sentinel_backend.models import AuditLog, Device
from sentinel_backend.security import utcnow
from sentinel_backend.services import maintenance


@pytest.fixture
def find(owner):
    def _find(words):
        r = owner.post(f"{API}/search", json={"text": words})
        assert r.status_code == 200, r.text
        return {g["kind"]: g for g in r.json()["groups"]}

    return _find


def test_search_finds_a_thing_wherever_it_is_recorded(owner, device, find, event):  # noqa: F811
    device.send("PUT", "inventory", body(service()))
    device.send("PUT", "inventory", body(service(start_type="disabled")))
    n = event(1, title="The spooler acts oddly")
    owner.post(f"{API}/events/{n}/incident")
    owner.post(f"{API}/incidents/1/notes", json={"text": "I asked about the SPOOLER"})
    got = find("spooler")
    assert set(got) >= {"found", "note", "item", "changed"}
    assert got["found"]["hits"][0]["id"] == str(n) and got["found"]["hits"][0]["level"]
    assert got["item"]["hits"][0]["list"] == "services"
    assert got["note"]["hits"][0]["device_id"] == device.id
    assert "disabled" in got["changed"]["hits"][0]["detail"]


def test_search_needs_every_word_and_reads_paths_and_other_letters(find, event):  # noqa: F811
    event(1, facts=[{"label": "Path", "value": r"C:\Users\Zoë\x.exe"}])
    assert "found" in find(r"c:\users\zoë")
    assert "found" in find("hides x.exe")
    assert "found" not in find("hides y.exe")
    assert find("100%_nothing") == {}


def test_search_counts_the_same_program_once(device, find):
    many = [service(f"s{n}", display_name="Helper", path=f"C:\\{n}.exe") for n in range(30)]
    device.send("PUT", "inventory", body(*many))
    [hit] = find("helper")["item"]["hits"]
    assert hit["count"] == 30


def test_search_shows_some_and_counts_all(find, event):  # noqa: F811
    for n in range(25):
        event(n + 1)
    got = find("hides")["found"]
    assert got["total"] == 25 and len(got["hits"]) == 20


def test_search_is_for_signed_in_people_and_leaves_no_trace(anon, owner, state, find):
    find("something private")
    with state.db.read() as db:
        assert "private" not in str(db.execute(text("SELECT * FROM audit_logs")).all())
    owner.cookies.clear()
    assert anon.post(f"{API}/search", json={"text": "xx"}).status_code == 401
    assert anon.get(f"{API}/notices").status_code == 401
    assert anon.get(f"{API}/diagnostics").status_code == 401


def notices(owner):
    return owner.get(f"{API}/notices").json()


def test_a_notice_is_new_until_seen_and_stays_until_dealt_with(owner, event):  # noqa: F811
    n = event(1)
    got = notices(owner)
    assert got["new"] == 1 and got["items"][0]["event_id"] == n
    assert owner.post(f"{API}/notices/seen", json={"as_of": got["as_of"]}).status_code == 204
    got = notices(owner)
    assert got["new"] == 0 and len(got["items"]) == 1
    event(0)
    assert [i["new"] for i in notices(owner)["items"]] == [True, False]
    owner.post(f"{API}/events/{n}/review", json={"state": "expected"})
    assert len(notices(owner)["items"]) == 1


def test_seen_never_reaches_into_the_future(owner, event):  # noqa: F811
    later = (utcnow() + timedelta(days=9)).isoformat()
    owner.post(f"{API}/notices/seen", json={"as_of": later})
    event(-0.01)
    assert notices(owner)["new"] == 1


def test_a_silent_device_and_wrong_passwords_are_notices(owner, state, device):
    assert notices(owner)["items"] == []
    with state.db.write() as db:
        db.execute(update(Device).values(last_seen_at=utcnow() - timedelta(hours=2)))
    owner.post(f"{API}/auth/login", json={"username": "owner", "password": "wrong"})
    owner.post(f"{API}/auth/login", json={"username": "owner", "password": "wrong"})
    got = {i["kind"]: i for i in notices(owner)["items"]}
    assert set(got) == {"silent", "sign_in"}
    assert "2 times" in got["sign_in"]["title"]
    owner.post(f"{API}/devices/{device.id}/revoke", json={"password": PASSWORD})
    assert [i["kind"] for i in notices(owner)["items"]] == ["sign_in"]


def checks(owner):
    got = owner.get(f"{API}/diagnostics").json()
    assert not [c for c in got["server"] if "This check failed" in c["text"]]
    return (
        {c["name"]: c for c in got["server"]},
        {c["name"]: c for d in got["devices"] for c in d["checks"]},
    )


def test_diagnostics_of_a_healthy_system(owner, state, device, beats):  # noqa: F811
    beats(0, 1)
    device.send("PUT", "inventory", body(service()))
    maintenance.note_run(state, "Deleting old records")
    server, own = checks(owner)
    assert {n: c["state"] for n, c in server.items()} == {
        "Database": "ok", "Encryption on disk": "ok", "Database layout": "ok",
        "Audit log": "ok", "Disk space": "ok",
        "Background work": "ok", "Live updates": "warn", "Phones at home": "unknown",
        "Services on the internet": "ok",
    }  # fmt: skip
    assert own["Reports"]["state"] == own["Lists"]["state"] == "ok"
    assert own["Version"]["state"] == "warn", "the made-up device says it runs 0.1.0"


def test_diagnostics_name_what_is_wrong(owner, state, device, beats):  # noqa: F811
    beats(0, 200)
    maintenance.note_run(state, "Deleting old records", OSError("secret path"))
    with state.db.write() as db:
        db.execute(update(AuditLog).where(AuditLog.seq == 1).values(actor_label="Mallory"))
        db.execute(update(Device).values(last_seen_at=utcnow() - timedelta(minutes=90)))
    server, own = checks(owner)
    assert server["Audit log"]["state"] == "bad" and server["Audit log"]["advice"]
    assert server["Background work"]["state"] == "warn"
    assert "secret" not in server["Background work"]["text"]
    assert own["Reports"]["text"] == "The last one came 1 h 30 min ago."
    assert "gap" in own["Last 24 hours"]["text"]


def test_a_check_that_breaks_does_not_hide_the_others(owner, monkeypatch):
    def boom(*_):
        raise RuntimeError

    monkeypatch.setattr("shutil.disk_usage", boom)
    got = {c["name"]: c for c in owner.get(f"{API}/diagnostics").json()["server"]}
    assert got["Disk"]["state"] == "unknown" and got["Database"]["state"] == "ok"
