"""Names looked up, devices at home and hardware."""

import socket
import sys
import threading

import pytest

from sentinel_agent import guard, inventory, neighbors
from sentinel_agent.capabilities import ProbeError
from sentinel_agent.guard import Guard
from sentinel_agent.hardware import from_linux, from_windows, memory_size, size
from sentinel_agent.history import History
from sentinel_agent.inventory import Collector
from sentinel_agent.listing import Listing
from sentinel_agent.names import group
from sentinel_agent.neighbors import Place, items_of, reach


def test_names_are_joined_with_their_addresses():
    rows = [
        {"name": "www.a.example", "status": 0, "data": "b.example"},
        {"name": "WWW.a.example.", "status": 0, "data": "1.1.1.1"},
        {"name": "www.a.example", "status": 0, "data": "2606:4700::1"},
        {"name": "gone.example", "status": 9003, "data": ""},
        {"name": "1.1.168.192.in-addr.arpa", "status": 0, "data": "router"},
        {"name": None, "status": 0, "data": "x"},
    ]
    found, gone = group(rows)
    assert found == {
        "key": "www.a.example", "name": "www.a.example", "exists": True,
        "addresses": "1.1.1.1, 2606:4700::1",
    }  # fmt: skip
    assert gone["name"] == "gone.example" and not gone["exists"] and gone["addresses"] is None


HOME = Place("Home", "192.168.1.7", 24, "192.168.1.1", 5)


def test_neighbors_leave_out_groups_and_other_networks():
    rows = [
        {"address": "192.168.1.1", "mac": "10-00-00-00-00-01"},
        {"address": "192.168.1.20", "mac": "0A-00-00-00-00-02"},
        {"address": "192.168.1.255", "mac": "FF-FF-FF-FF-FF-FF"},
        {"address": "224.0.0.22", "mac": "01-00-5E-00-00-16"},
        {"address": "10.9.9.9", "mac": "10-00-00-00-00-09"},
        {"address": "192.168.1.30", "mac": "00-00-00-00-00-00"},
        {"address": "192.168.1.31", "mac": ""},
    ]
    router, phone = items_of(HOME, rows)
    assert router["router"] and router["mac"] == "10:00:00:00:00:01" and not router["made_up"]
    assert phone["made_up"] and not phone["router"] and phone["network"] == "Home"


def test_a_large_network_is_not_asked_as_a_whole():
    addresses = reach(Place("Office", "10.1.2.3", 8, "10.0.0.1"))
    assert len(addresses) == 253 and "10.1.2.3" not in addresses
    assert all(a.startswith("10.1.2.") for a in addresses)
    assert len(reach(Place("Small", "192.168.1.2", 30, "192.168.1.1"))) == 1


@pytest.mark.parametrize(
    ("place", "says"),
    [
        (None, "not connected"),
        (Place("Cafe", "192.168.1.7", 24, "192.168.1.1", public=True), "as public"),
        (Place("Cable", "8.8.4.4", 24, "8.8.4.1"), "without a home network"),
    ],
)
def test_nobody_is_asked_on_a_network_of_others(monkeypatch, place, says):
    monkeypatch.setattr(neighbors, "where", lambda: place)
    monkeypatch.setattr(neighbors, "knock", lambda _: pytest.fail("asked"))
    with pytest.raises(ProbeError, match=says):
        neighbors.neighbors()


def test_a_look_around(monkeypatch):
    asked = []
    monkeypatch.setattr(neighbors, "ANSWER_SECONDS", 0)
    monkeypatch.setattr(neighbors, "where", lambda: HOME)
    monkeypatch.setattr(neighbors, "knock", asked.extend)
    row = {"address": "192.168.1.20", "mac": "0a:00:00:00:00:02"}
    monkeypatch.setattr(neighbors, "table", lambda _: [row])
    monkeypatch.setattr(neighbors, "call", lambda a: "tv.lan" if a.endswith(".20") else None)
    got = neighbors.neighbors()
    assert len(asked) == 253
    assert got.items[0]["name"] == "tv.lan" and got.detail.startswith("1 device answered on Home")


def test_a_knock_is_one_empty_packet():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(5)
        neighbors_port, neighbors.DISCARD = neighbors.DISCARD, s.getsockname()[1]
        try:
            neighbors.knock(["127.0.0.1"])
        finally:
            neighbors.DISCARD = neighbors_port
        assert s.recvfrom(100)[0] == b""


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_windows_names_the_network_and_its_neighbors():
    place = neighbors.where()
    assert place and place.index and place.address and place.gateway
    assert isinstance(neighbors.table(place), list)


def test_private_lists_are_read_only_when_wanted(monkeypatch):
    read = []

    def collect(kind):
        read.append(kind)
        return Listing([{"key": kind}], "ok")

    collectors = {
        "software": Collector(lambda: collect("software"), 0),
        "names": Collector(lambda: collect("names"), 0, optional=True),
    }
    monkeypatch.setattr(guard, "COLLECTORS", collectors)
    monkeypatch.setattr(inventory, "COLLECTORS", collectors)
    monkeypatch.setattr(guard, "WINDOWS", False)
    g = Guard(History(), lambda *a: None)

    def check(linked=True):
        read.clear()
        g.check(threading.Event(), linked)
        return list(read)

    assert check() == ["software"]
    # A backend can name nothing but private lists here, and only known ones.
    g.want(["names", "software", "keyboard"])
    assert g.wanted == {"names"} and check() == ["software", "names"] and "names" in g.outbox
    assert check(linked=False) == []
    g.want([])
    assert "names" not in g.outbox and check() == ["software"]


def test_hardware_as_windows_names_it():
    items = from_windows(
        {
            "cpu": [{"name": "Core i5 ", "cores": 2, "threads": 4, "mhz": 2400}],
            "memory": [{"bytes": 8 * 1024**3, "mhz": 1600, "slot": "DIMM A"}],
            "graphics": [{"name": "HD Graphics", "driver": ""}],
            "disks": [
                {"name": "Old", "kind": "HDD", "bus": "SATA", "bytes": 500107862016,
                 "health": "Warning"},
                {"name": "New", "kind": "Unspecified", "bus": "USB", "bytes": 0, "health": ""},
            ],
            "adapters": [{"name": "Wi-Fi", "about": "Card", "state": "Up", "speed": "72 Mbps"}],
            "bios": [{"version": "A1", "date": "2015-01-02"}],
            "system": [{"name": "Windows 10 Pro", "build": "19045", "bits": "64-bit",
                        "installed": "2024-01-01"}],
            "secure_boot": [0], "tpm": ["Trusted Platform Module 2.0", "Other"],
        }
    )  # fmt: skip
    said = {i["name"]: i["value"] for i in items}
    assert said["Core i5"] == "2 cores, 4 threads, up to 2.4 GHz"
    assert said["DIMM A"] == "8 GB, 1600 MHz" and said["HD Graphics"] == "Driver not named"
    assert said["Old"] == "500 GB, HDD, SATA, Windows says: warning"
    good = {i["name"]: i["good"] for i in items}
    assert good["Old"] is False and good["New"] is None and good["Secure Boot"] is False
    assert good["Security chip (TPM)"] is True
    assert len({i["key"] for i in items}) == len(items)


def test_a_computer_with_one_of_each_part():
    items = from_windows(
        {"cpu": {"name": "Xeon", "cores": 2, "threads": 4, "mhz": None}, "secure_boot": 1,
         "tpm": "Trusted Platform Module 2.0", "graphics": None, "disks": []}
    )  # fmt: skip
    assert [i["name"] for i in items] == ["Xeon", "Secure Boot", "Security chip (TPM)"]


def test_parts_that_do_not_answer_are_missing_and_not_made_up():
    assert from_windows({}) == [] and from_windows({"cpu": None, "secure_boot": []}) == []
    assert size(0) is None and size(1_500_000_000_000) == "1.5 TB"
    assert memory_size(512 * 1024**2) == "512 MB"


@pytest.mark.skipif(sys.platform != "linux", reason="Linux only")
def test_linux_names_its_parts():
    assert {"processor", "memory", "system"} <= {i["group"] for i in from_linux()}
