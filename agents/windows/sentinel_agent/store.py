"""Local agent state: which server, which device, and the private key.

The private key is encrypted with DPAPI on Windows (bound to the signed-in Windows account) and
kept in a 0600 file elsewhere. It is never sent anywhere.
"""

import ctypes
import json
import os
import sys
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

KEY_STORAGE = "windows_dpapi" if sys.platform == "win32" else "file_0600"


def default_dir() -> Path:
    if override := os.environ.get("SENTINEL_AGENT_DIR"):
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ["LOCALAPPDATA"]) / "SentinelX" / "agent"
    return Path.home() / ".sentinel-x-agent"


@dataclass(frozen=True)
class Enrollment:
    server: str
    device_id: str
    name: str
    ca_pem: str | None
    interval: int
    # Changes to this computer are accepted only when signed with the matching key. Missing after
    # an update from a version that made no changes, until the backend's first answer.
    server_key: str | None = None


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_char))]


def _dpapi(function: str, data: bytes) -> bytes:
    """Call CryptProtectData or CryptUnprotectData for the current user, without any UI."""
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.create_string_buffer(data, len(data))
    source = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = _Blob()
    ui_forbidden = 0x1
    call = getattr(crypt32, function)
    if not call(ctypes.byref(source), None, None, None, None, ui_forbidden, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        kernel32.LocalFree(result.data)


def protect(data: bytes) -> bytes:
    return _dpapi("CryptProtectData", data) if sys.platform == "win32" else data


def unprotect(data: bytes) -> bytes:
    return _dpapi("CryptUnprotectData", data) if sys.platform == "win32" else data


class Store:
    def __init__(self, directory: Path | None = None) -> None:
        self.dir = directory or default_dir()
        self._config, self._key = self.dir / "agent.json", self.dir / "device.key"

    def load(self) -> tuple[Enrollment, ec.EllipticCurvePrivateKey] | None:
        if not self._config.exists():
            return None
        enrollment = Enrollment(**json.loads(self._config.read_text("utf-8")))
        key = serialization.load_der_private_key(unprotect(self._key.read_bytes()), None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("stored key has the wrong type")
        return enrollment, key

    def save(self, enrollment: Enrollment, key: ec.EllipticCurvePrivateKey) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            self.dir.chmod(0o700)
        der = key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        self._write(self._key, protect(der))
        self._write(self._config, json.dumps(asdict(enrollment), indent=2).encode())

    def remember_server_key(self, server_key: str) -> None:
        loaded = self.load()
        if loaded and loaded[0].server_key is None:
            enrollment = replace(loaded[0], server_key=server_key)
            self._write(self._config, json.dumps(asdict(enrollment), indent=2).encode())

    @staticmethod
    def _write(path: Path, data: bytes) -> None:
        # Write then rename, so a crash cannot leave half a key behind.
        temp = path.with_suffix(".tmp")
        temp.unlink(missing_ok=True)
        with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(data)
        os.replace(temp, path)

    def clear(self) -> None:
        self._config.unlink(missing_ok=True)
        self._key.unlink(missing_ok=True)
