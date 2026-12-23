"""sentinel-backend: run the server and do local administration."""

import argparse
import contextlib
import getpass
import ipaddress
import json
import logging
import os
import sqlite3
import sys
from datetime import timedelta
from pathlib import Path

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pydantic import ValidationError
from sqlalchemy import delete, select

from . import phone
from .app import create_app
from .config import Settings, home_only
from .db import Database
from .models import User, UserSession
from .security import ServerKey, hash_password, utcnow
from .services import audit


def serve(settings: Settings, phone_address: str | None = None) -> int:
    """`phone_address` opens the door for phones. "auto" finds this computer's own address."""
    if phone_address:
        try:
            found = phone.home_address() if phone_address == "auto" else phone_address
            settings.phone_host = home_only(found)
        except ValueError as exc:
            print(f"Phones cannot connect: {exc}. Everything else works.", file=sys.stderr)
    if settings.phone_host and not settings.phone_cert.exists():
        settings.ensure_data_dir()
        # Long, because a phone trusts exactly this certificate and must enroll again for a new one.
        _create_cert(settings.phone_cert, settings.phone_key, [], timedelta(days=3650))
    app = create_app(settings)
    main_server = uvicorn.Config(
        app,
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        server_header=False,
        ssl_certfile=settings.tls_cert,
        ssl_keyfile=settings.tls_key,
        ws="websockets-sansio",
        # Without a limit, Ctrl+C waits for every open dashboard tab to disconnect.
        timeout_graceful_shutdown=3,
    )
    server = uvicorn.Server(main_server)
    door = None
    if settings.phone_host:
        try:
            door = phone.open_door(app, settings)
        except OSError as exc:
            print(f"Phones cannot connect: {exc}. Everything else works.", file=sys.stderr)
            settings.phone_host = None
    with contextlib.suppress(KeyboardInterrupt):
        if door:
            print(
                f"\n  Phones on your home network: {settings.phone_host}:{settings.phone_port}\n",
                flush=True,
            )
            phone.run(server, *door)
        else:
            server.run()
    return 0 if server.started else 3


def _open(settings: Settings) -> tuple[Database, ServerKey]:
    settings.ensure_data_dir()
    db = Database(settings.db_url)
    db.migrate()
    return db, ServerKey.load_or_create(settings.data_dir / "server.key")


def reset_password(settings: Settings, username: str) -> int:
    """Account recovery: needs access to the data directory, which already implies full control."""
    password = getpass.getpass("New password (12 characters or more): ")
    if len(password) < 12 or password != getpass.getpass("Repeat it: "):
        print("Passwords must match and have at least 12 characters.", file=sys.stderr)
        return 1
    db, key = _open(settings)
    with db.write() as s:
        user = s.scalar(select(User).where(User.username == username))
        if user is None:
            print(f"No user called {username}.", file=sys.stderr)
            return 1
        user.password_hash = hash_password(password)
        s.execute(delete(UserSession).where(UserSession.user_id == user.id))
        audit.record(s, key, audit.SYSTEM, "auth.password_reset_locally", target_id=user.id)
    print("Password changed. All sessions were signed out.")
    return 0


def verify_audit(settings: Settings) -> int:
    db, key = _open(settings)
    with db.read() as s:
        result = audit.verify(s, key)
    if result.ok:
        print(f"Audit log intact: {result.entries} entries.")
        return 0
    print(f"AUDIT LOG DAMAGED at entry {result.broken_at}: {result.reason}", file=sys.stderr)
    return 2


def backup(settings: Settings, target: Path) -> int:
    """Consistent copy of a live SQLite database, plus the key needed to verify its audit log."""
    source = Path(settings.db_url.removeprefix("sqlite:///"))
    if not settings.db_url.startswith("sqlite:///") or not source.exists():
        print("Backup supports an existing SQLite database only.", file=sys.stderr)
        return 1
    target.mkdir(parents=True, exist_ok=False, mode=0o700)
    src, dst = sqlite3.connect(source), sqlite3.connect(target / "sentinel.db")
    with dst:
        src.backup(dst)
    src.close()
    dst.close()
    _write_private(target / "server.key", (settings.data_dir / "server.key").read_bytes())
    print(f"Backup written to {target}. It contains secrets: store it encrypted.")
    return 0


def _write_private(path: Path, data: bytes) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)


def _create_cert(
    cert_path: Path, key_path: Path, names: list[str], valid: timedelta
) -> x509.Certificate:
    alt: list[x509.GeneralName] = []
    for n in dict.fromkeys(["localhost", "127.0.0.1", *names]):
        try:
            alt.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            alt.append(x509.DNSName(n))
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SENTINEL X backend")])
    now = utcnow()
    public = key.public_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + valid)
        .add_extension(x509.SubjectAlternativeName(alt), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=False,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    _write_private(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert


def make_cert(settings: Settings, names: list[str]) -> int:
    """Self-signed certificate for LAN use. Agents pin it as their only trusted issuer."""
    settings.ensure_data_dir()
    cert_path, key_path = settings.data_dir / "tls-cert.pem", settings.data_dir / "tls-key.pem"
    if key_path.exists() or cert_path.exists():
        print(f"{cert_path} already exists. Delete it and its key first.", file=sys.stderr)
        return 1
    cert = _create_cert(cert_path, key_path, names, timedelta(days=397))
    print(f"Certificate: {cert_path}\nPrivate key: {key_path}")
    print(f"SHA-256 fingerprint: {cert.fingerprint(hashes.SHA256()).hex()}")
    print("Copy only the certificate to other devices.")
    return 0


def openapi(settings: Settings) -> int:
    print(json.dumps(create_app(settings).openapi(), indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="sentinel-backend", description=__doc__)
    sub = parser.add_subparsers(dest="command")
    p = sub.add_parser("serve", help="run the server (default)")
    p.add_argument(
        "--phone", nargs="?", const="auto", metavar="ADDRESS",
        help="let enrolled phones on your home network connect, encrypted",
    )  # fmt: skip
    p = sub.add_parser("reset-password", help="recover an account from this machine")
    p.add_argument("username")
    sub.add_parser("verify-audit", help="check the audit log for tampering")
    p = sub.add_parser("backup", help="copy the database and server key to a new directory")
    p.add_argument("target", type=Path)
    p = sub.add_parser("make-cert", help="create a self-signed TLS certificate for LAN use")
    p.add_argument("names", nargs="*", help="LAN addresses or host names of this machine")
    sub.add_parser("openapi", help="print the OpenAPI document")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        settings = Settings()
    except ValidationError as exc:
        for e in exc.errors():
            print(f"Configuration error: {e['msg']}", file=sys.stderr)
        return 1
    match args.command:
        case "reset-password":
            return reset_password(settings, args.username)
        case "verify-audit":
            return verify_audit(settings)
        case "backup":
            return backup(settings, args.target)
        case "make-cert":
            return make_cert(settings, args.names)
        case "openapi":
            return openapi(settings)
        case _:
            return serve(settings, getattr(args, "phone", None))


if __name__ == "__main__":
    sys.exit(main())
