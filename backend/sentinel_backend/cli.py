"""sentinel-backend: run the server and do local administration."""

import argparse
import asyncio
import contextlib
import getpass
import ipaddress
import json
import logging
import os
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from pydantic import ValidationError
from sentinel_core import private
from sqlalchemy import delete, select

from . import phone
from .app import create_app
from .config import Settings, home_only
from .db import Database
from .models import User, UserSession
from .phone import Door
from .running import Running
from .security import ServerKey, hash_password, utcnow
from .services import audit, second_step
from .services.vault import Folder, VaultError, export, unpack

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"


FIRST_RUN = 4  # The exit code that the icon explains.


def serve(settings: Settings, phone_address: str | None = None, background: bool = False) -> int:
    """`phone_address` opens the door for phones. "auto" follows this computer's own address."""
    running = Running(settings.data_dir)
    if not running.take():
        print(
            "SENTINEL X is already running. Open it in the browser, or stop it first: "
            "bash scripts/icon.sh stop",
            file=sys.stderr,
        )
        return 3
    try:
        if background:
            to_file(settings.data_dir / "server.log")
        return _serve(settings, phone_address, running, background)
    finally:
        running.release()


def _door(app: FastAPI, settings: Settings, wanted: str | None, background: bool) -> Door | None:
    if fixed := wanted if wanted and wanted != "auto" else settings.phone_host:

        def find() -> str:
            # Loopback comes only from the settings, where it is checked. Tests use it.
            return fixed if fixed == settings.phone_host else home_only(fixed)

    elif wanted:
        ask = background and sys.platform == "win32"
        find = phone.AtHome(settings.data_dir) if ask else phone.home_address
    else:
        return None

    def certificate() -> None:
        if not settings.phone_cert.exists():
            # Long, because a phone trusts exactly this one and must enroll again for a new one.
            _create_cert(settings.phone_cert, settings.phone_key, [], timedelta(days=3650))

    return Door(app, settings, find, certificate)


def _serve(settings: Settings, wanted: str | None, running: Running, background: bool) -> int:
    app = create_app(settings)
    state = app.state.sentinel
    if background and state.setup_token:
        # The token proves who sits at this computer, so it needs a window to appear in.
        return FIRST_RUN
    state.door = _door(app, settings, wanted, background)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=settings.host,
            port=settings.port,
            proxy_headers=False,
            server_header=False,
            ssl_certfile=settings.tls_cert,
            ssl_keyfile=settings.tls_key,
            ws="websockets-sansio",
            # Nobody reads along in the background, and the file would only grow.
            access_log=not background,
            # Without a limit, Ctrl+C waits for every open dashboard tab to disconnect.
            timeout_graceful_shutdown=3,
        )
    )

    async def beside() -> None:
        while not server.started:  # noqa: ASYNC110 - uvicorn offers nothing to wait for
            await asyncio.sleep(0.05)
        scheme = "https" if settings.tls_enabled else "http"
        url = f"{scheme}://{settings.host}:{settings.port}"
        running.ready(url=url, background=background)
        await running.until_asked()
        server.should_exit = True

    async def everything() -> None:
        tasks = [asyncio.create_task(beside())]
        if state.door:
            tasks.append(asyncio.create_task(state.door.keep()))
        try:
            await server.serve()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    with contextlib.suppress(KeyboardInterrupt):
        with asyncio.Runner(loop_factory=server.config.get_loop_factory()) as runner:
            runner.run(everything())
    return 0 if server.started else 3


def to_file(path: Path) -> None:
    """Without a window, whatever would be printed goes into a file."""
    if path.exists() and path.stat().st_size > 1_000_000:
        path.replace(path.with_suffix(".old.log"))
    out = path.open("a", encoding="utf-8", errors="replace", buffering=1)
    sys.stdout = sys.stderr = out
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT, stream=out, force=True)
    logging.getLogger("httpx").setLevel(logging.WARNING)


def _open(settings: Settings) -> tuple[Database, ServerKey]:
    settings.ensure_data_dir()
    key = ServerKey.load_or_create(settings.data_dir / "server.key")
    db = Database(settings.db_url, key.database)
    db.migrate()
    return db, key


def reset_password(settings: Settings, username: str) -> int:
    """Account recovery: needs access to the data directory, which already implies full control."""
    password = ask_secret("New password (12 characters or more): ")
    if len(password) < 12 or password != ask_secret("Repeat it: "):
        print("Passwords must match and have at least 12 characters.", file=sys.stderr)
        return 1
    db, key = _open(settings)
    with db.write() as s:
        user = s.scalar(select(User).where(User.username == username))
        if user is None:
            print(f"No user called {username}.", file=sys.stderr)
            return 1
        user.password_hash = hash_password(password)
        had_step = user.second_step is not None
        second_step.turn_off(user)  # The phone with the codes may be what was lost.
        s.execute(delete(UserSession).where(UserSession.user_id == user.id))
        audit.record(s, key, audit.SYSTEM, "auth.password_reset_locally", target_id=user.id)
    print("Password changed. All sessions were signed out.")
    if had_step:
        print("The second step at sign-in is off now. Turn it on again under Settings.")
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
    key = ServerKey.load_or_create(settings.data_dir / "server.key")
    src = private.connect(source, key.database)
    if private.is_plain(source):
        dst = private.dbapi2.connect(str(target / "sentinel.db"))
    else:
        dst = private.connect(target / "sentinel.db", key.database)
    with dst:
        src.backup(dst)
    src.close()
    dst.close()
    # Not bound to this Windows account, or the backup would be useless on a new computer.
    _write_private(target / "server.key", key.raw())
    vault = Folder(settings.data_dir / "vault")
    if vault.exists:
        files = vault.copy_to(target / "vault")
        print(f"The vault is in it, still encrypted: {files} files.")
    print(f"Backup written to {target}. It contains secrets: store it encrypted.")
    return 0


def ask_secret(prompt: str) -> str:
    """Git Bash often gives Windows programs no console. A hidden question would wait forever."""
    if sys.platform == "win32" and not sys.stdin.isatty():
        print("This window cannot hide what you type. Make sure that nobody is watching.")
        print(prompt, end="", flush=True)
        return sys.stdin.readline().rstrip("\r\n")
    return getpass.getpass(prompt)


def open_vault(source: Path, target: Path, recovery: bool) -> int:
    """Decrypt a vault, or a copy of one, without the server, the database or an account."""
    if target.exists():
        print(f"{target} already exists. Name a new folder.", file=sys.stderr)
        return 1
    try:
        with tempfile.TemporaryDirectory(prefix="sentinel-vault-") as unpacked:
            # The phone saves its copy as one file.
            folder = unpack(source, Path(unpacked)) if source.is_file() else Folder(source)
            secret = ask_secret("Recovery code: " if recovery else "Vault password: ")
            done, damaged = export(folder, folder.unlock(secret, recovery), target)
    except (VaultError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"{done} files decrypted into {target}. They are readable by anyone there now.")
    for name in damaged:
        print(f"Damaged, not saved: {name}", file=sys.stderr)
    return 2 if damaged else 0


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
    # Used by the icon.
    p.add_argument("--background", action="store_true", help=argparse.SUPPRESS)
    p = sub.add_parser("reset-password", help="recover an account from this machine")
    p.add_argument("username")
    sub.add_parser("verify-audit", help="check the audit log for tampering")
    p = sub.add_parser("backup", help="copy the database and server key to a new directory")
    p.add_argument("target", type=Path)
    p = sub.add_parser("open-vault", help="decrypt a vault, or a copy of it, into a new folder")
    p.add_argument(
        "vault", type=Path, help="the folder that holds vault.json, or the copy that a phone saved"
    )
    p.add_argument("target", type=Path)
    p.add_argument("--recovery", action="store_true", help="use the recovery code")
    p = sub.add_parser("make-cert", help="create a self-signed TLS certificate for LAN use")
    p.add_argument("names", nargs="*", help="LAN addresses or host names of this machine")
    sub.add_parser("openapi", help="print the OpenAPI document")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)
    try:
        settings = Settings()
    except ValidationError as exc:
        for e in exc.errors():
            print(f"Configuration error: {e['msg']}", file=sys.stderr)
        return 1
    try:
        return _run(args, settings)
    except private.KeyLocked as exc:
        print(f"SENTINEL X cannot start. {exc}", file=sys.stderr)
        print(
            "Its records cannot be read without that key. Go back to a backup, or rename the "
            f"folder {settings.data_dir} to start again. See docs/INSTALLATION.md.",
            file=sys.stderr,
        )
        return 1


def _run(args: argparse.Namespace, settings: Settings) -> int:
    match args.command:
        case "reset-password":
            return reset_password(settings, args.username)
        case "verify-audit":
            return verify_audit(settings)
        case "backup":
            return backup(settings, args.target)
        case "open-vault":
            return open_vault(args.vault, args.target, args.recovery)
        case "make-cert":
            return make_cert(settings, args.names)
        case "openapi":
            return openapi(settings)
        case _:
            return serve(settings, getattr(args, "phone", None), getattr(args, "background", False))


if __name__ == "__main__":
    sys.exit(main())
