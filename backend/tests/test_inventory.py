"""Lists reported by agents, and what counts as a change."""

from datetime import timedelta

import pytest
from conftest import API, PASSWORD
from sqlalchemy import func, select, update

from sentinel_backend.models import DeviceChange, DeviceInventory
from sentinel_backend.security import utcnow
from sentinel_backend.services import maintenance


def service(key="spooler", **over):
    return {
        "key": key, "name": key, "display_name": "Print Spooler", "state": "running",
        "start_type": "automatic", "path": r"C:\Windows\spoolsv.exe", "account": "LocalSystem",
        **over,
    }  # fmt: skip


def body(*items, kind="services", **over):
    return {
        "kind": kind, "status": "AVAILABLE", "detail": "ok", "scope": "user", "truncated": False,
        "items": list(items), **over,
    }  # fmt: skip


@pytest.fixture
def send(device):
    def _send(payload, status=204):
        r = device.send("PUT", "inventory", payload)
        assert r.status_code == status, r.text

    return _send


@pytest.fixture
def changes(owner, device):
    def _changes():
        rows = owner.get(f"{API}/devices/{device.id}/changes").json()["items"]
        return [(c["change"], c["name"]) for c in reversed(rows)]

    return _changes


def test_first_list_is_a_baseline_then_changes_are_recorded(owner, device, send, changes):
    send(body(service(), service("old")))
    assert changes() == []
    send(body(service(path=r"C:\Temp\evil.exe"), service("new")))
    assert changes() == [("added", "new"), ("removed", "old"), ("changed", "spooler")]
    newest = owner.get(f"{API}/devices/{device.id}/changes?limit=1").json()
    c = newest["items"][0]
    assert c["before"]["path"] == r"C:\Windows\spoolsv.exe"
    assert c["after"]["path"] == r"C:\Temp\evil.exe"
    assert c["since"] <= c["at"] and c["evidence"] == "REAL_OBSERVATION"
    older = owner.get(f"{API}/devices/{device.id}/changes?before={newest['next_before']}").json()
    assert len(older["items"]) == 2 and older["next_before"] is None


@pytest.mark.parametrize(
    "second",
    [
        body(service(state="stopped")),
        body(service(path=None)),
        body(service(), service("admin-only"), scope="admin"),
        body(service("other"), truncated=True),
    ],
    ids=["state", "unreadable", "other-rights", "incomplete"],
)
def test_not_a_change(send, changes, second):
    send(body(service()))
    send(second)
    assert changes() == []


def test_failure_keeps_the_last_list_and_the_baseline(owner, device, send, changes):
    send(body(service()))
    send(body(status="NOT_TESTED", detail="timeout", scope="none"))
    inv = owner.get(f"{API}/devices/{device.id}/inventory/services").json()
    assert inv["status"] == "NOT_TESTED" and len(inv["items"]) == 1
    assert inv["checked_at"] > inv["collected_at"]
    assert changes() == []
    send(body(service(), service("new")))
    assert changes() == [("added", "new")]


def test_processes_have_no_history(send, changes):
    def process(pid):
        return {
            "key": f"{pid}:1", "name": "a.exe", "pid": pid, "path": None, "user": None,
            "started_at": "2026-01-01T00:00:00Z", "memory_bytes": 1,
        }  # fmt: skip

    send(body(process(1), kind="processes"))
    send(body(process(2), kind="processes"))
    assert changes() == []


@pytest.mark.parametrize(
    "bad",
    [
        body(service(), service()),
        body(service(command_line="x")),
        body(service(), status="NOT_TESTED"),
        body(service(), kind="processes"),
        body(kind="passwords"),
        body(service(path="x" * 501)),
    ],
    ids=["duplicate", "extra-field", "failed-with-items", "wrong-kind", "unknown-kind", "long"],
)
def test_bad_lists_are_refused(send, bad):
    send(bad, status=422)


def test_reading_requires_sign_in_and_a_known_device(owner, device, app):
    path = f"{API}/devices/{device.id}/inventory/services"
    assert owner.get(path).json() is None
    assert owner.get(f"{API}/devices/nope/inventory/services").status_code == 404
    assert owner.get(f"{API}/devices/nope/changes").status_code == 404
    assert owner.get(f"{API}/devices/{device.id}/inventory/nope").status_code == 422
    owner.cookies.clear()
    assert owner.get(path).status_code == 401
    assert owner.get(f"{API}/devices/{device.id}/changes").status_code == 401


def test_changes_expire_and_are_deleted_with_the_device(owner, device, send, state):
    for items in ([service()], [service("a")]):
        send(body(*items))

    def count(model):
        with state.db.read() as db:
            return db.scalar(select(func.count()).select_from(model))

    with state.db.write() as db:
        first = select(func.min(DeviceChange.id)).scalar_subquery()
        db.execute(
            update(DeviceChange)
            .where(DeviceChange.id == first)
            .values(at=utcnow() - timedelta(days=91))
        )
    assert maintenance.purge(state)["changes"] == 1 and count(DeviceChange) == 1
    for action in ("revoke", "delete"):
        r = owner.post(f"{API}/devices/{device.id}/{action}", json={"password": PASSWORD})
        assert r.status_code == 204
    assert count(DeviceChange) == count(DeviceInventory) == 0
