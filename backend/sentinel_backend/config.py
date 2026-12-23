"""Runtime configuration. Every value can be overridden with a SENTINEL_* variable."""

import ipaddress
import os
from functools import cached_property
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def home_only(address: str) -> str:
    """Only an address of a private network. A public one would open a door to the internet."""
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError(f"{address} is not an address like 192.168.1.10") from None
    if ip.is_loopback or ip.is_unspecified or not ip.is_private:
        raise ValueError(f"{address} is not an address in a home network")
    return str(ip)


def fingerprint_of(cert: Path) -> str:
    """What a phone shows its owner before trusting this server."""
    return x509.load_pem_x509_certificate(cert.read_bytes()).fingerprint(hashes.SHA256()).hex()


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", extra="ignore")

    data_dir: Path = Path.home() / ".sentinel-x"
    host: str = "127.0.0.1"
    port: int = Field(8765, ge=1, le=65535)
    database_url: str | None = None
    dashboard_dir: Path | None = None

    # Extra Host-header names to accept, e.g. the laptop's LAN address. Comma separated.
    allowed_hosts: str = ""
    # Extra browser origins allowed to change state. Only needed for `next dev`.
    dev_origins: str = ""

    tls_cert: Path | None = None
    tls_key: Path | None = None

    # Set by `serve --phone`: a second, encrypted door on the home network, for agents only.
    phone_host: str | None = None
    phone_port: int = Field(8766, ge=1, le=65535)

    # The AI analyst's model runs here. Only this computer, because it gets security records.
    ollama_url: str = "http://127.0.0.1:11434"

    session_idle_minutes: int = 60
    session_absolute_hours: int = 24
    enrollment_code_minutes: int = 10
    clock_skew_seconds: int = 120
    heartbeat_interval_seconds: int = Field(30, ge=5, le=3600)
    # Android allows background work no more often than every 15 minutes.
    android_interval_seconds: int = Field(900, ge=60, le=86400)
    heartbeat_retention_days: int = Field(7, ge=1)
    connection_retention_days: int = Field(3, ge=1, le=30)
    change_retention_days: int = Field(90, ge=1)
    event_retention_days: int = Field(90, ge=1)
    max_body_bytes: int = 512 * 1024

    @model_validator(mode="after")
    def _check_exposure(self) -> "Settings":
        if bool(self.tls_cert) != bool(self.tls_key):
            raise ValueError("SENTINEL_TLS_CERT and SENTINEL_TLS_KEY must be set together")
        if not is_loopback(self.host) and not self.tls_cert:
            raise ValueError(
                f"Refusing to listen on {self.host} without TLS. Run "
                "`sentinel-backend make-cert` and set SENTINEL_TLS_CERT/SENTINEL_TLS_KEY."
            )
        return self

    @field_validator("phone_host")
    @classmethod
    def _home_only(cls, v: str | None) -> str | None:
        # Loopback is harmless, and tests use it.
        return v if v is None or is_loopback(v) else home_only(v)

    @field_validator("ollama_url")
    @classmethod
    def _this_computer(cls, v: str) -> str:
        url = urlsplit(v)
        if url.scheme != "http" or not is_loopback(url.hostname or "") or url.username:
            raise ValueError("Ollama must run on this computer, such as http://127.0.0.1:11434")
        return v.rstrip("/")

    @property
    def tls_enabled(self) -> bool:
        return self.tls_cert is not None

    def report_interval(self, platform: str) -> int:
        """How often a device of this kind is expected to report."""
        if platform == "android":
            return self.android_interval_seconds
        return self.heartbeat_interval_seconds

    @cached_property
    def tls_fingerprint(self) -> str | None:
        return fingerprint_of(self.tls_cert) if self.tls_cert else None

    @property
    def phone_cert(self) -> Path:
        return self.data_dir / "phone-cert.pem"

    @property
    def phone_key(self) -> Path:
        return self.data_dir / "phone-key.pem"

    @cached_property
    def db_url(self) -> str:
        return self.database_url or f"sqlite:///{(self.data_dir / 'sentinel.db').as_posix()}"

    @cached_property
    def host_names(self) -> list[str]:
        names = ["localhost", "127.0.0.1", "[::1]"]
        if self.host not in ("0.0.0.0", "::"):  # noqa: S104 - comparison, not a bind
            names.append(self.host)
        if self.phone_host:
            names.append(self.phone_host)
        return names + [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]

    @cached_property
    def dev_origin_list(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.dev_origins.split(",") if o.strip()]

    def ensure_data_dir(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            self.data_dir.chmod(0o700)
