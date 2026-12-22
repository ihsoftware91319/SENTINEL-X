import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from conftest import API, BASE, PASSWORD, FakeDevice
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import func, select, update

from sentinel_backend.models import Device, DeviceHeartbeat, EnrollmentCode, RequestNonce
from sentinel_backend.security import utcnow
from sentinel_backend.services.devices import presence
from sentinel_backend.services.maintenance import purge

READING = {"cpu_percent": 12.5, "memory_percent": 40, "uptime_seconds": 99}


def code(response):
    return response.json()["error"]["code"]


def test_enroll_then_report(owner, device):
    answer = device.send("POST", "heartbeat", READING).json()
    assert answer["heartbeat_interval_seconds"] == 30 and answer["actions_waiting"] is False
    [d] = owner.get(f"{API}/devices").json()
    assert d["presence"] == "online" and d["latest"]["cpu_percent"] == 12.5
    assert d["latest"]["evidence"] == "REAL_OBSERVATION"
    assert d["latest"]["battery_percent"] is None, "unmeasured must stay null, not zero"


def test_code_is_single_use_and_typo_tolerant(new_code, app):
    http = TestClient(app, base_url=BASE)
    c = new_code()
    assert FakeDevice(http).enroll(c.lower().replace("-", " ").replace("0", "o")).status_code == 201
    assert code(FakeDevice(http).enroll(c)) == "bad_code"


def test_code_race_has_one_winner(new_code, app):
    http = TestClient(app, base_url=BASE)
    c = new_code()
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda _: FakeDevice(http).enroll(c).status_code, range(6)))
    assert sorted(results) == [201, 403, 403, 403, 403, 403]


def test_code_expires_and_new_code_replaces_old(new_code, app, state):
    http = TestClient(app, base_url=BASE)
    old, current = new_code(), new_code()
    assert code(FakeDevice(http).enroll(old)) == "bad_code"
    with state.db.write() as db:
        db.execute(update(EnrollmentCode).values(expires_at=utcnow() - timedelta(seconds=1)))
    assert code(FakeDevice(http).enroll(current)) == "bad_code"


def test_enroll_requires_possession_of_the_key(new_code, app):
    http = TestClient(app, base_url=BASE)
    victim, attacker = FakeDevice(http), FakeDevice(http)
    assert code(attacker.enroll(new_code(), public_key=victim.pem)) == "bad_signature"


def test_enroll_rejects_other_curves_and_reused_keys(new_code, app, device):
    http = TestClient(app, base_url=BASE)
    assert code(FakeDevice(http, ec.SECP384R1()).enroll(new_code())) == "bad_key"
    device.id = "enroll"
    assert code(device.enroll(new_code())) == "key_in_use"


def test_enroll_rate_limited(owner, app):
    http = TestClient(app, base_url=BASE)
    codes = [FakeDevice(http).enroll("AAAAA-AAAAA").status_code for _ in range(12)]
    assert codes[:10] == [403] * 10 and codes[-1] == 429


def test_enrollment_code_status(owner, app):
    issued = owner.post(f"{API}/enrollment/codes").json()
    url = f"{API}/enrollment/codes/{issued['id']}"
    assert owner.get(url).json()["state"] == "waiting"
    d = FakeDevice(TestClient(app, base_url=BASE))
    d.enroll(issued["code"])
    assert owner.get(url).json() == {"state": "used", "device_id": d.id}


# --- Request signing


def test_replay_is_rejected(device):
    path = f"{API}/agent/heartbeat"
    headers = device.headers("POST", path, b"{}")
    assert device.http.post(path, content=b"{}", headers=headers).status_code == 200
    assert code(device.http.post(path, content=b"{}", headers=headers)) == "replayed"


def test_tampered_body_and_moved_path_are_rejected(device):
    path = f"{API}/agent/heartbeat"
    headers = device.headers("POST", path, b'{"cpu_percent":1}')
    assert code(device.http.post(path, content=b'{"cpu_percent":9}', headers=headers)) == (
        "bad_signature"
    )
    moved = f"{API}/agent/capabilities"
    assert code(device.http.put(moved, content=b'{"cpu_percent":1}', headers=headers)) == (
        "bad_signature"
    )


def test_wrong_key_and_unknown_device_look_the_same(device):
    other = ec.generate_private_key(ec.SECP256R1())
    a = device.send("POST", "heartbeat", {}, key=other)
    device.id = "00000000-0000-0000-0000-000000000000"
    b = device.send("POST", "heartbeat", {})
    assert (a.status_code, a.json()) == (b.status_code, b.json()) and a.status_code == 401


@pytest.mark.parametrize("offset", [-600, 600])
def test_clock_skew(device, offset):
    assert code(device.send("POST", "heartbeat", {}, ts=int(time.time()) + offset)) == "clock_skew"


def test_forged_requests_do_not_burn_nonces(device):
    other = ec.generate_private_key(ec.SECP256R1())
    nonce = "n" * 20
    device.send("POST", "heartbeat", {}, nonce=nonce, key=other)
    assert device.send("POST", "heartbeat", {}, nonce=nonce).status_code == 200


@pytest.mark.parametrize(
    "bad", [{"cpu_percent": 101}, {"cpu_percent": -1}, {"evidence": "DEMO"}, {"uptime_seconds": -5}]
)
def test_bad_readings_are_rejected(device, bad):
    assert device.send("POST", "heartbeat", bad).status_code == 422


# --- Capabilities


def caps(*items):
    return {
        "agent_version": "0.1.0",
        "capabilities": [{"key": k, "status": s, "detail": "d"} for k, s in items],
    }


def test_capabilities_replace_and_audit_changes(owner, device):
    def report(*items):
        return device.send("PUT", "capabilities", caps(*items)).status_code

    assert report(("a", "AVAILABLE"), ("b", "LIMITED")) == 204
    assert report(("a", "AVAILABLE"), ("b", "LIMITED")) == 204
    assert report(("a", "UNAVAILABLE")) == 204
    d = owner.get(f"{API}/devices/{device.id}").json()
    assert [(c["key"], c["status"]) for c in d["capabilities"]] == [("a", "UNAVAILABLE")]
    log = owner.get(f"{API}/audit", params={"target_id": device.id}).json()["items"]
    changes = [e for e in log if e["action"] == "device.capabilities_changed"]
    assert len(changes) == 1, "an unchanged report must not be logged"
    assert changes[0]["detail"]["changes"] == {
        "a": {"from": "AVAILABLE", "to": "UNAVAILABLE"},
        "b": {"from": "LIMITED", "to": None},
    }


def test_capabilities_validation(device):
    assert device.send("PUT", "capabilities", caps(("a", "GREAT"))).status_code == 422
    twice = caps(("a", "LIMITED"), ("a", "LIMITED"))
    assert device.send("PUT", "capabilities", twice).status_code == 422


# --- Management


def test_revoke_then_delete(owner, device, state):
    device.send("POST", "heartbeat", READING)
    url = f"{API}/devices/{device.id}"
    assert code(owner.post(f"{url}/delete", json={"password": PASSWORD})) == "not_revoked"
    assert code(owner.post(f"{url}/revoke", json={"password": "wrong"})) == "wrong_password"
    assert owner.post(f"{url}/revoke", json={"password": PASSWORD}).status_code == 204
    assert code(device.send("POST", "heartbeat", READING)) == "device_revoked"
    assert owner.get(url).json()["presence"] == "revoked"
    assert owner.post(f"{url}/delete", json={"password": PASSWORD}).status_code == 204
    assert owner.get(url).status_code == 404
    with state.db.read() as db:
        assert db.scalar(select(func.count()).select_from(DeviceHeartbeat)) == 0


def test_rename(owner, device):
    url = f"{API}/devices/{device.id}"
    assert owner.patch(url, json={"name": "  Office  "}).json()["name"] == "Office"
    assert owner.patch(url, json={"name": "   "}).status_code == 422


@pytest.mark.parametrize(
    "age,expected", [(None, "never"), (30, "online"), (66, "delayed"), (301, "offline")]
)
def test_presence(age, expected):
    now = utcnow()
    seen = None if age is None else now - timedelta(seconds=age)
    assert presence(Device(status="active", last_seen_at=seen), 30, now) == expected


def test_phones_are_not_called_offline_between_background_reports(owner, app, new_code, state):
    phone = FakeDevice(TestClient(app, base_url=BASE))
    assert phone.enroll(new_code(), platform="android").json()["heartbeat_interval_seconds"] == 900
    with state.db.write() as db:
        db.execute(update(Device).values(last_seen_at=utcnow() - timedelta(minutes=20)))
    [d] = owner.get(f"{API}/devices").json()
    assert d["presence"] == "online" and d["report_interval_seconds"] == 900


def test_history_window_and_retention(owner, device, state):
    device.send("POST", "heartbeat", READING)
    device.send("POST", "heartbeat", READING)
    with state.db.write() as db:
        first = db.scalar(select(func.min(DeviceHeartbeat.id)))
        db.execute(
            update(DeviceHeartbeat)
            .where(DeviceHeartbeat.id == first)
            .values(received_at=utcnow() - timedelta(days=8))
        )
        db.execute(update(RequestNonce).values(seen_at=utcnow() - timedelta(hours=1)))
    assert len(owner.get(f"{API}/devices/{device.id}/heartbeats").json()) == 1
    removed = purge(state)
    assert removed["heartbeats"] == 1 and removed["nonces"] == 2
    assert purge(state)["heartbeats"] == 0
