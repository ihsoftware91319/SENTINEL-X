import base64
import json
import secrets
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from sentinel_backend.app import create_app
from sentinel_backend.config import Settings
from sentinel_backend.security import canonical_request

BASE = "http://127.0.0.1:8765"
API = "/api/v1"
PASSWORD = "correct horse battery"
CSRF = {"X-Sentinel-Request": "1"}


class FakeDevice:
    """An independent signer, so tests can also build invalid requests."""

    def __init__(self, http: TestClient, curve=None):
        self.http, self.id = http, "enroll"
        self.key = ec.generate_private_key(curve or ec.SECP256R1())
        self.pem = (
            self.key.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode()
        )

    def headers(self, method, path, body, *, ts=None, nonce=None, key=None):
        ts = str(int(time.time()) if ts is None else ts)
        nonce = nonce or secrets.token_urlsafe(18)
        message = canonical_request(self.id, method, path, ts, nonce, body)
        signature = (key or self.key).sign(message, ec.ECDSA(hashes.SHA256()))
        return {
            "Content-Type": "application/json",
            "X-Sentinel-Device": self.id,
            "X-Sentinel-Timestamp": ts,
            "X-Sentinel-Nonce": nonce,
            "X-Sentinel-Signature": base64.b64encode(signature).decode(),
        }

    def send(self, method, path, payload, **kw):
        body = json.dumps(payload).encode()
        path = f"{API}/agent/{path}"
        headers = self.headers(method, path, body, **kw)
        return self.http.request(method, path, content=body, headers=headers)

    def enroll(self, code, **over):
        payload = {
            "code": code, "name": "Test laptop", "platform": "windows",
            "agent_version": "0.1.0", "public_key": self.pem, "key_storage": "test", **over,
        }  # fmt: skip
        r = self.send("POST", "enroll", payload)
        if r.status_code == 201:
            self.id = r.json()["device_id"]
        return r


@pytest.fixture
def settings(tmp_path):
    return Settings(data_dir=tmp_path / "data", dashboard_dir=tmp_path / "none")


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def state(app):
    return app.state.sentinel


@pytest.fixture
def anon(app):
    with TestClient(app, base_url=BASE, headers=CSRF) as c:
        yield c


@pytest.fixture
def owner(anon, state):
    r = anon.post(
        f"{API}/auth/setup",
        json={"setup_token": state.setup_token, "username": "owner", "password": PASSWORD},
    )
    assert r.status_code == 201, r.text
    return anon


@pytest.fixture
def new_code(owner):
    return lambda: owner.post(f"{API}/enrollment/codes").json()["code"]


@pytest.fixture
def device(owner, app, new_code):
    d = FakeDevice(TestClient(app, base_url=BASE))
    assert d.enroll(new_code()).status_code == 201
    return d
