from datetime import timedelta

import pytest
from conftest import API, BASE, CSRF, PASSWORD
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from starlette.websockets import WebSocketDisconnect

from sentinel_backend.app import create_app
from sentinel_backend.models import User, UserSession
from sentinel_backend.security import utcnow

# The test client ignores base_url for sockets and would send "Host: testserver".
WS = f"{BASE.replace('http', 'ws')}{API}/live"


def login(client, password=PASSWORD, username="owner"):
    return client.post(f"{API}/auth/login", json={"username": username, "password": password})


def code(response):
    return response.json()["error"]["code"]


def test_setup_needs_the_console_token(anon, state):
    body = {"setup_token": "guess", "username": "owner", "password": PASSWORD}
    assert code(anon.post(f"{API}/auth/setup", json=body)) == "wrong_setup_token"
    assert anon.get(f"{API}/health").json()["setup_required"] is True


def test_setup_works_once_and_survives_restart(owner, settings):
    body = {"setup_token": "x", "username": "second", "password": PASSWORD}
    assert code(owner.post(f"{API}/auth/setup", json=body)) == "already_set_up"
    assert create_app(settings).state.sentinel.setup_token is None


def test_short_password_rejected_without_echoing_it(anon, state):
    body = {"setup_token": state.setup_token, "username": "owner", "password": "hunter2"}
    r = anon.post(f"{API}/auth/setup", json=body)
    assert r.status_code == 422 and "hunter2" not in r.text


def test_secrets_are_not_stored_in_clear(owner, state):
    token = owner.cookies["sentinel_session"]
    with state.db.read() as db:
        assert db.scalar(select(User)).password_hash.startswith("$argon2id$")
        assert db.scalar(select(UserSession)).token_hash != token


def test_cookie_flags(anon, state):
    r = anon.post(
        f"{API}/auth/setup",
        json={"setup_token": state.setup_token, "username": "owner", "password": PASSWORD},
    )
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_login_logout(owner):
    owner.cookies.clear()
    assert owner.get(f"{API}/auth/me").status_code == 401
    assert login(owner, username="OWNER").status_code == 200
    stolen = owner.cookies["sentinel_session"]
    assert owner.post(f"{API}/auth/logout").status_code == 204
    owner.cookies.set("sentinel_session", stolen)
    assert owner.get(f"{API}/auth/me").status_code == 401


def test_unknown_user_and_wrong_password_look_the_same(owner):
    a, b = login(owner, "wrong"), login(owner, "wrong", "nobody")
    assert (a.status_code, a.json()) == (b.status_code, b.json())


def test_login_rate_limit(owner):
    for _ in range(5):
        assert login(owner, "wrong").status_code == 401
    r = login(owner)
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0


@pytest.mark.parametrize("field", ["idle", "absolute"])
def test_sessions_expire(owner, state, field):
    past = utcnow() - timedelta(days=2)
    values = {"last_seen_at": past} if field == "idle" else {"expires_at": past}
    with state.db.write() as db:
        db.execute(update(UserSession).values(**values))
    assert owner.get(f"{API}/auth/me").status_code == 401


def test_password_change_signs_out_other_sessions(owner, app):
    other = TestClient(app, base_url=BASE, headers=CSRF)
    login(other)
    new = "a different long password"
    bad = {"current_password": "nope", "new_password": new}
    assert code(owner.post(f"{API}/auth/password", json=bad)) == "wrong_password"
    good = {"current_password": PASSWORD, "new_password": new}
    assert owner.post(f"{API}/auth/password", json=good).status_code == 204
    assert owner.get(f"{API}/auth/me").status_code == 200
    assert other.get(f"{API}/auth/me").status_code == 401
    assert login(other).status_code == 401
    assert login(other, new).status_code == 200


def test_end_another_session(owner, app):
    other = TestClient(app, base_url=BASE, headers=CSRF)
    login(other)
    sessions = owner.get(f"{API}/auth/sessions").json()
    target = next(s for s in sessions if not s["current"])
    assert owner.delete(f"{API}/auth/sessions/{target['id']}").status_code == 204
    assert other.get(f"{API}/auth/me").status_code == 401


def test_viewer_cannot_act_as_owner(owner, state):
    with state.db.write() as db:
        db.execute(update(User).values(role="viewer"))
    assert owner.get(f"{API}/devices").status_code == 200
    assert code(owner.post(f"{API}/enrollment/codes")) == "owner_only"
    assert code(owner.get(f"{API}/system")) == "owner_only"


# --- Browser-side attacks


def test_csrf_header_and_origin(owner, app):
    url = f"{API}/enrollment/codes"
    bare = TestClient(app, base_url=BASE, cookies=dict(owner.cookies))
    assert code(bare.post(url)) == "csrf"
    assert code(owner.post(url, headers={"Origin": "https://evil.example"})) == "csrf"
    assert owner.post(url, headers={"Origin": BASE}).status_code == 201


def test_dns_rebinding_host_rejected(owner):
    assert owner.get(f"{API}/health", headers={"Host": "evil.example"}).status_code == 400


def test_security_headers(owner):
    h = owner.get(f"{API}/health").headers
    assert h["x-frame-options"] == "DENY" and h["cache-control"] == "no-store"
    assert "default-src 'none'" in h["content-security-policy"]


def test_body_limit(owner):
    r = owner.post(f"{API}/auth/login", content=b"x" * 600_000)
    assert r.status_code == 413


@pytest.mark.parametrize(
    "path", ["auth/me", "auth/sessions", "devices", "devices/x", "audit", "audit/verify",
             "system", "catalog", "devices/x/heartbeats", "enrollment/codes/x"],
)  # fmt: skip
def test_reads_need_sign_in(anon, path):
    assert anon.get(f"{API}/{path}").status_code == 401


def test_socket_rejects_strangers_and_foreign_origins(owner, app):
    url = WS
    with pytest.raises(WebSocketDisconnect) as e:
        with owner.websocket_connect(url, headers={"Origin": "https://evil.example"}):
            pass
    assert e.value.code == 4403
    with pytest.raises(WebSocketDisconnect) as e:
        with TestClient(app, base_url=BASE).websocket_connect(url):
            pass
    assert e.value.code == 4401


def test_socket_announces_changes(owner, device):
    with owner.websocket_connect(WS) as ws:
        assert device.send("POST", "heartbeat", {}).status_code == 200
        assert ws.receive_json() == {"topic": "devices"}


def test_closed_sockets_are_forgotten(owner, device, state):
    for _ in range(20):
        with owner.websocket_connect(WS) as ws:
            device.send("POST", "heartbeat", {})
            assert ws.receive_json() == {"topic": "devices"}
    assert not state.hub._queues
