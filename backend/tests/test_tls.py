"""LAN mode for real: separate server process, real certificate, real agent client."""

import hashlib
import os
import re
import socket
import ssl
import subprocess
import sys

import httpx
import pytest
from conftest import API, CSRF, PASSWORD
from cryptography.hazmat.primitives.asymmetric import ec

client_module = pytest.importorskip("sentinel_agent.client")
from sentinel_agent import __version__  # noqa: E402


@pytest.fixture
def tls_server(settings):
    from sentinel_backend import cli

    assert cli.make_cert(settings, []) == 0
    cert = settings.data_dir / "tls-cert.pem"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {
        **os.environ,
        "SENTINEL_DATA_DIR": str(settings.data_dir), "SENTINEL_HOST": "0.0.0.0",
        "SENTINEL_PORT": str(port), "SENTINEL_TLS_CERT": str(cert),
        "SENTINEL_TLS_KEY": str(settings.data_dir / "tls-key.pem"),
    }  # fmt: skip
    process = subprocess.Popen(
        [sys.executable, "-m", "sentinel_backend.cli", "serve"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )  # fmt: skip
    token = None
    for line in process.stdout:
        if found := re.search(r"Setup token: (\S+)", line):
            token = found[1]
        if "Uvicorn running" in line:
            break
    assert token, "server did not start"
    yield f"https://127.0.0.1:{port}", cert.read_text(), token
    process.terminate()
    process.communicate(timeout=10)


def test_pinned_tls_enrollment(tls_server):
    url, pem, token = tls_server
    context = ssl.create_default_context(cadata=pem)
    with httpx.Client(base_url=url, verify=context, headers=CSRF, trust_env=False) as owner:
        body = {"setup_token": token, "username": "owner", "password": PASSWORD}
        r = owner.post(f"{API}/auth/setup", json=body)
        assert r.status_code == 201
        assert "secure" in r.headers["set-cookie"].lower()
        assert "strict-transport-security" in r.headers
        code = owner.post(f"{API}/enrollment/codes").json()["code"]
        served = ssl.get_server_certificate(("127.0.0.1", owner.base_url.port))
        actual = hashlib.sha256(ssl.PEM_cert_to_DER_cert(served)).hexdigest()
        assert owner.get(f"{API}/system").json()["tls_fingerprint"] == actual

    key = ec.generate_private_key(ec.SECP256R1())
    payload = {
        "code": code, "name": "LAN", "platform": "linux", "agent_version": __version__,
        "key_storage": "test",
    }  # fmt: skip
    stranger = client_module.Client(url, key)
    with pytest.raises(httpx.ConnectError, match="(?i)certificate"):
        stranger.send("POST", "enroll", {**payload, "public_key": stranger.public_key_pem()})
    pinned = client_module.Client(url, key, ca_pem=pem)
    done = pinned.send("POST", "enroll", {**payload, "public_key": pinned.public_key_pem()})
    assert done["device_id"]
