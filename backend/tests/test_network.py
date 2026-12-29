"""Data used, names looked up and devices on the home network."""

from datetime import timedelta

import pytest
from conftest import API
from sqlalchemy import select, update
from test_inventory import body

from sentinel_backend.models import DeviceHeartbeat, DeviceInventory, EvidenceClass, HomeDevice
from sentinel_backend.security import utcnow
from sentinel_backend.services import maintenance

PHONE = "0a:00:00:00:00:02"


def seen(mac=PHONE, address="192.168.1.20", **over):
    return {
        "key": mac, "mac": mac, "address": address, "name": None, "router": False,
        "made_up": True, "network": "Home", **over,
    }  # fmt: skip


def looked(*items):
    return body(*items, kind="neighbors", status="LIMITED")


NAMES = body(
    {"key": "a.example", "name": "a.example", "exists": True, "addresses": "1.1.1.1, 2606::1"},
    kind="names", status="LIMITED",
)  # fmt: skip


@pytest.fixture
def switch(owner):
    def _switch(kind, enabled=True):
        r = owner.put(f"{API}/network/options/{kind}", json={"enabled": enabled})
        assert r.status_code == 200, r.text
        return r.json()

    return _switch


@pytest.fixture
def home(owner):
    return lambda: owner.get(f"{API}/network/home").json()["items"]


@pytest.fixture
def beat(state, device):
    """Counters as a device reported them some minutes ago."""
    start = utcnow().replace(minute=30, second=0, microsecond=0) - timedelta(hours=3)

    def _beat(minute, received, sent=0):
        with state.db.write() as db:
            db.add(
                DeviceHeartbeat(
                    device_id=device.id, received_at=start + timedelta(minutes=minute),
                    evidence=EvidenceClass.REAL_OBSERVATION, net_recv_bytes=received,
                    net_sent_bytes=sent,
                )
            )  # fmt: skip
        return start

    return _beat


def test_traffic_is_counted_by_hour(owner, device, beat):
    for minute, received in ((0, 1000), (2, 1500), (29, 1700), (31, 1900), (32, 2000)):
        start = beat(minute, received, received // 10)
    got = owner.get(f"{API}/devices/{device.id}/traffic").json()
    # The step from minute 2 to 29 was too long without a report to know its hour.
    assert got["unplaced_received"] == 200 and got["unplaced_sent"] == 20
    assert [h["received"] for h in got["hours"]] == [500, 300]
    assert got["measured"] is True and got["restarts"] == 0
    assert got["hours"][0]["at"].startswith(start.strftime("%Y-%m-%dT%H:00"))


def test_a_restart_is_no_traffic(owner, device, beat):
    for minute, received in ((0, 9000), (1, 50), (2, 80)):
        beat(minute, received)
    got = owner.get(f"{API}/devices/{device.id}/traffic").json()
    assert got["restarts"] == 1 and sum(h["received"] for h in got["hours"]) == 30


def test_traffic_that_nobody_measured_is_not_zero(owner, device, beat):
    beat(0, None, None)
    assert owner.get(f"{API}/devices/{device.id}/traffic").json()["measured"] is False
    assert owner.get(f"{API}/devices/nobody/traffic").status_code == 404


def test_private_lists_are_off_and_then_not_kept(owner, device, home, switch):
    assert owner.get(f"{API}/network/options").json() == {"names": False, "neighbors": False}
    assert device.send("POST", "heartbeat", {}).json()["optional_lists"] == []
    # An agent that sends one anyway has it thrown away.
    assert device.send("PUT", "inventory", looked(seen())).status_code == 204
    assert device.send("PUT", "inventory", NAMES).status_code == 204
    assert home() == []
    for kind in ("names", "neighbors"):
        assert owner.get(f"{API}/devices/{device.id}/inventory/{kind}").json() is None
    switch("names")
    assert device.send("POST", "heartbeat", {}).json()["optional_lists"] == ["names"]


def test_turning_a_list_off_deletes_it(owner, device, home, switch, state):
    switch("names"), switch("neighbors")
    device.send("PUT", "inventory", NAMES)
    device.send("PUT", "inventory", looked(seen()))
    assert owner.get(f"{API}/devices/{device.id}/inventory/names").json()["items"]
    assert len(home()) == 1
    switch("neighbors", False)
    assert home() == []
    switch("names", False)
    with state.db.read() as db:
        assert db.scalars(select(DeviceInventory)).all() == []
    log = [e for e in owner.get(f"{API}/audit").json()["items"] if e["action"] == "list.switched"]
    assert [e["detail"]["enabled"] for e in log] == [False, False, True, True]


def test_only_the_two_private_lists_can_be_switched(owner, anon):
    assert owner.put(f"{API}/network/options/processes", json={"enabled": True}).status_code == 422


def settle(state):
    """As if the first look was two days ago."""
    with state.db.write() as db:
        db.execute(update(HomeDevice).values(first_at=utcnow() - timedelta(days=2)))


def test_the_first_day_is_learned_and_later_arrivals_are_new(owner, device, home, switch, state):
    switch("neighbors")
    router = seen("10:00:00:00:00:01", "192.168.1.1", router=True, made_up=False)
    device.send("PUT", "inventory", looked(router))
    # Devices sleep, so this one was probably here before too.
    device.send("PUT", "inventory", looked(router, seen()))
    assert {d["state"] for d in home()} == {"first"}
    assert owner.get(f"{API}/notices").json()["items"] == []

    settle(state)
    guest = seen("0a:00:00:00:00:03", "192.168.1.30", name="Guest-Phone")
    device.send("PUT", "inventory", looked(router, seen(), guest))
    [new] = [d for d in home() if d["state"] == "new"]
    [notice] = owner.get(f"{API}/notices").json()["items"]
    assert notice["kind"] == "arrived" and "Guest-Phone" in notice["title"]

    r = owner.patch(f"{API}/network/home/{new['id']}", json={"label": "Ali's phone"})
    assert r.json()["state"] == "known"
    assert owner.get(f"{API}/notices").json()["items"] == []
    # It keeps the owner's name when it comes back at another address.
    device.send("PUT", "inventory", looked({**guest, "address": "192.168.1.31", "name": None}))
    [back] = [d for d in home() if d["label"]]
    assert (back["address"], back["name"], back["state"]) == (
        "192.168.1.31",
        "Guest-Phone",
        "known",
    )
    # Who is at home does not stand in the log.
    assert "Ali" not in owner.get(f"{API}/audit").text


def test_another_network_starts_its_own_first_day(device, home, switch, state):
    switch("neighbors")
    device.send("PUT", "inventory", looked(seen()))
    settle(state)
    device.send("PUT", "inventory", looked(seen(network="Office")))
    assert {(d["network"], d["state"]) for d in home()} == {("Home", "first"), ("Office", "first")}


def test_visitors_are_forgotten_and_named_devices_stay(owner, device, home, switch, state):
    switch("neighbors")
    device.send("PUT", "inventory", looked(seen(), seen("0a:00:00:00:00:04", "192.168.1.9")))
    owner.patch(f"{API}/network/home/{home()[0]['id']}", json={"label": "Mine"})
    with state.db.write() as db:
        db.execute(update(HomeDevice).values(last_at=utcnow() - timedelta(days=91)))
    assert maintenance.purge(state)["home"] == 1
    assert [d["label"] for d in home()] == ["Mine"]
    assert owner.patch(f"{API}/network/home/999", json={"label": "x"}).status_code == 404


@pytest.mark.parametrize("bad", [{"mac": "nonsense"}, {"address": "300.1.1.1"}, {"network": ""}])
def test_a_wrong_neighbor_is_refused(device, switch, bad):
    switch("neighbors")
    assert device.send("PUT", "inventory", looked({**seen(), **bad})).status_code == 422


def test_hardware_needs_no_switch(owner, device):
    disk = {"key": "disk|000", "group": "disk", "name": "SSD", "value": "512 GB", "good": True}
    assert device.send("PUT", "inventory", body(disk, kind="hardware")).status_code == 204
    got = owner.get(f"{API}/devices/{device.id}/inventory/hardware").json()
    assert got["items"] == [disk]
    [hit] = [g for g in owner.post(f"{API}/search", json={"text": "ssd"}).json()["groups"]]
    assert hit["hits"][0]["detail"].startswith("Hardware")


def test_all_of_it_needs_a_sign_in(app, device):
    from conftest import BASE, CSRF
    from fastapi.testclient import TestClient

    http = TestClient(app, base_url=BASE, headers=CSRF)
    for path in ("network/options", "network/home", f"devices/{device.id}/traffic"):
        assert http.get(f"{API}/{path}").status_code == 401
    assert http.put(f"{API}/network/options/names", json={"enabled": True}).status_code == 401
