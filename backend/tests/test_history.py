"""The history of connections: what it keeps, what it leaves out, and how it ends."""

from datetime import timedelta

import pytest
from conftest import API
from pydantic import TypeAdapter
from sqlalchemy import func, select

from sentinel_backend.models import ConnectionSpan, Device
from sentinel_backend.schemas import InventoryIn
from sentinel_backend.security import utcnow
from sentinel_backend.services import history, inventory, maintenance


def link(address, process="a.exe", port=443, **over):
    return {
        "key": f"{process}{address}{port}", "protocol": "tcp", "local_address": "192.168.1.5",
        "local_port": 50000, "remote_address": address, "remote_port": port,
        "state": "established", "pid": 7, "process": process, **over,
    }  # fmt: skip


@pytest.fixture
def at(state, device):
    """Stores one list of connections as if it had arrived that many minutes ago."""
    start = utcnow()

    def _at(minutes_ago, *items):
        data = TypeAdapter(InventoryIn).validate_python(dict(
            kind="connections", status="AVAILABLE", detail="ok", scope="user", truncated=False,
            items=list(items),
        ))  # fmt: skip
        with state.db.write() as db:
            inventory.store(db, device.id, data, start - timedelta(minutes=minutes_ago))

    return _at


@pytest.fixture
def spans(owner, device):
    def _spans(minutes=1440):
        r = owner.get(f"{API}/devices/{device.id}/connection-history?minutes={minutes}")
        assert r.status_code == 200, r.text
        return r.json()

    return _spans


def rows(state):
    with state.db.read() as db:
        return db.scalar(select(func.count()).select_from(ConnectionSpan))


def test_a_lasting_connection_is_one_entry_with_only_name_address_and_time(at, spans):
    at(3, link("8.8.8.8"), link("8.8.8.8", port=80), link("1.1.1.1"))
    at(2, link("8.8.8.8"))
    at(1, link("8.8.8.8"), link("1.1.1.1"))
    found = spans()
    assert [s["address"] for s in found["spans"]].count("8.8.8.8") == 1
    assert [s["address"] for s in found["spans"]].count("1.1.1.1") == 2
    assert set(found["spans"][0]) == {"program", "address", "first_at", "last_at"}
    assert len(found["read"]) == 1 and not found["truncated"]


def test_a_silence_is_not_bridged_and_an_empty_list_is_still_known(at, spans):
    at(60, link("8.8.8.8"))
    at(20)
    at(19, link("8.8.8.8"))
    found = spans()
    assert len(found["read"]) == 2  # Between them nothing arrived, so nothing is claimed.
    assert len(found["spans"]) == 2


def test_connections_inside_the_computer_and_open_ports_are_left_out(at, spans):
    listening = link(None, process="b.exe", remote_port=None, state="listen")
    at(1, link("127.0.0.1"), link("::1"), link("::ffff:127.0.0.1"), listening, link("192.168.1.9"))
    assert [s["address"] for s in spans()["spans"]] == ["192.168.1.9"]


def test_history_ends_after_the_limit_even_for_a_connection_that_never_closed(state, at, spans):
    day = 1440
    at(5 * day, link("9.9.9.9"))
    for minutes in (3 * day + 2, 3 * day - 1, 3 * day - 4):
        at(minutes, link("8.8.8.8"))
    maintenance.purge(state)
    found = spans(43_200)["spans"]
    assert "9.9.9.9" not in [s["address"] for s in found]
    limit = utcnow() - timedelta(days=3, minutes=1)
    assert all(s["first_at"] >= limit.isoformat()[:19] for s in found)


def test_the_owner_can_switch_it_off_and_delete_it(owner, state, at):
    at(3, link("8.8.8.8"))
    before = owner.get(f"{API}/connection-history").json()
    assert before["enabled"] and before["entries"] == 1 and before["kept_days"] == 3
    assert (
        owner.put(f"{API}/connection-history", json={"enabled": False}).json()["enabled"] is False
    )
    at(2, link("1.1.1.1"))
    assert owner.get(f"{API}/connection-history").json()["entries"] == 1
    after = owner.delete(f"{API}/connection-history").json()
    assert after == {"enabled": False, "entries": 0, "oldest_at": None, "kept_days": 3}
    assert rows(state) == 0
    actions = [a["action"] for a in owner.get(f"{API}/audit?limit=5").json()["items"]]
    assert "history.deleted" in actions and "history.switched" in actions
    assert "connection_history" not in [p["id"] for p in owner.get(f"{API}/policies").json()]


def test_it_goes_with_the_device_and_is_refused_without_a_session(owner, state, device, at):
    at(1, link("8.8.8.8"))
    assert rows(state) == 2
    with state.db.write() as db:
        db.delete(db.get(Device, device.id))
    assert rows(state) == 0
    owner.cookies.clear()
    for method, path in [
        ("GET", "connection-history"),
        ("DELETE", "connection-history"),
        ("GET", f"devices/{device.id}/connection-history"),
    ]:
        assert owner.request(method, f"{API}/{path}").status_code == 401


def test_a_very_long_history_says_that_it_was_cut(monkeypatch, at, spans):
    monkeypatch.setattr(history, "MAX_SPANS", 2)
    at(1, link("8.8.8.8"), link("1.1.1.1"), link("9.9.9.9"))
    assert spans()["truncated"]
