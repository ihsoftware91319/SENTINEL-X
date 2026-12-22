"""Signed HTTP client. Matches canonical_request() in the backend's security.py."""

import base64
import hashlib
import ipaddress
import json
import secrets
import ssl
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from . import __version__


class ServerError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code = status, code


def canonical_request(
    device_id: str, method: str, path: str, timestamp: str, nonce: str, body: bytes
) -> bytes:
    digest = hashlib.sha256(body).hexdigest()
    return "\n".join(
        ["SENTINELX-V1", device_id, method.upper(), path, timestamp, nonce, digest]
    ).encode()


def check_server_url(url: str) -> str:
    """Plain HTTP is accepted only for this same machine."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.path not in ("", "/"):
        raise ValueError("Server must look like https://192.168.1.10:8765")
    host = parts.hostname
    try:
        local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = host == "localhost"
    if parts.scheme == "http" and not local:
        raise ValueError("Refusing plain HTTP to another machine. Use https:// with --ca.")
    return f"{parts.scheme}://{parts.netloc}"


class Client:
    def __init__(
        self,
        server: str,
        key: ec.EllipticCurvePrivateKey,
        device_id: str = "enroll",
        ca_pem: str | None = None,
        transport: httpx.BaseTransport | None = None,
        server_key: str | None = None,
    ) -> None:
        self._key, self.device_id = key, device_id
        self.server_key = server_key
        self.server = check_server_url(server)
        # With a pinned certificate the public CAs are not trusted at all.
        context = ssl.create_default_context(cadata=ca_pem)
        self._http = httpx.Client(
            base_url=self.server,
            verify=context,
            timeout=15,
            trust_env=False,
            transport=transport,
            headers={"User-Agent": f"sentinel-agent/{__version__}"},
        )

    def close(self) -> None:
        self._http.close()

    def public_key_pem(self) -> str:
        return (
            self._key.public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode()
        )

    def is_from_server(self, message: bytes, signature: str) -> bool:
        """Whether the backend this computer was enrolled with signed this text."""
        if self.server_key is None:
            return False
        try:
            key = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(self.server_key))
            key.verify(base64.b64decode(signature), message)
        except (InvalidSignature, ValueError):
            return False
        return True

    def send(self, method: str, path: str, payload: dict[str, Any]) -> Any:
        path = f"/api/v1/agent/{path}"
        body = json.dumps(payload, separators=(",", ":")).encode()
        timestamp, nonce = str(int(time.time())), secrets.token_urlsafe(18)
        message = canonical_request(self.device_id, method, path, timestamp, nonce, body)
        signature = self._key.sign(message, ec.ECDSA(hashes.SHA256()))
        response = self._http.request(
            method,
            path,
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-Sentinel-Device": self.device_id,
                "X-Sentinel-Timestamp": timestamp,
                "X-Sentinel-Nonce": nonce,
                "X-Sentinel-Signature": base64.b64encode(signature).decode(),
            },
        )
        if response.is_success:
            return response.json() if response.content else {}
        try:
            error = response.json()["error"]
            raise ServerError(response.status_code, error["code"], error["message"])
        except (ValueError, KeyError, TypeError):
            raise ServerError(
                response.status_code, "unknown", f"HTTP {response.status_code}"
            ) from None
