"""Password hashing, opaque tokens, the server MAC key and device request signatures."""

import base64
import hashlib
import hmac
import secrets
from datetime import UTC, datetime
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sentinel_core import private

_hasher = PasswordHasher()
# Verified when the username does not exist, so both cases cost the same time.
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))

# Crockford base32: no I, L, O or U, so a code can be read aloud and typed.
_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def utcnow() -> datetime:
    return datetime.now(UTC)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        ok = _hasher.verify(password_hash or _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False
    return ok and password_hash is not None


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Tokens carry 256 bits of entropy, so a plain fast hash is sufficient."""
    return hashlib.sha256(token.encode()).hexdigest()


def new_enrollment_code() -> str:
    raw = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(10))
    return f"{raw[:5]}-{raw[5:]}"


def normalize_code(code: str) -> str:
    cleaned = code.upper().replace("-", "").replace(" ", "")
    return cleaned.replace("O", "0").replace("I", "1").replace("L", "1")


class ServerKey:
    """A 256-bit key kept outside the database.

    On Windows only the account that runs the backend can open it. It MACs audit entries and
    enrollment codes, encrypts the database and the owner's API keys, and signs the changes that
    computers are asked to make.
    """

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("the server key file is corrupt: expected 32 bytes")
        self._key = key

    @classmethod
    def load_or_create(cls, path: Path) -> "ServerKey":
        return cls(private.load_or_create_key(path))

    def raw(self) -> bytes:
        """The key itself, for a backup that must open on another computer."""
        return self._key

    @property
    def database(self) -> bytes:
        """The key of the database file."""
        return bytes.fromhex(self.mac("database", b""))

    def mac(self, purpose: str, message: bytes) -> str:
        return hmac.new(self._key, purpose.encode() + b"\0" + message, hashlib.sha256).hexdigest()

    def _cipher(self) -> AESGCM:
        return AESGCM(bytes.fromhex(self.mac("seal", b"")))

    def seal(self, purpose: str, secret: str) -> str:
        """Encrypt something the database must hold but not reveal, such as an API key."""
        nonce = secrets.token_bytes(12)
        data = self._cipher().encrypt(nonce, secret.encode(), purpose.encode())
        return base64.b64encode(nonce + data).decode()

    def unseal(self, purpose: str, sealed: str) -> str:
        data = base64.b64decode(sealed)
        try:
            return self._cipher().decrypt(data[:12], data[12:], purpose.encode()).decode()
        except InvalidTag:
            raise ValueError("sealed with another server key") from None

    def _signer(self) -> ed25519.Ed25519PrivateKey:
        return ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.mac("sign", b"")))

    def sign(self, message: bytes) -> str:
        return base64.b64encode(self._signer().sign(message)).decode()

    @property
    def public(self) -> str:
        """What a computer remembers, to recognise changes that come from this backend."""
        return base64.b64encode(self._signer().public_key().public_bytes_raw()).decode()


def canonical_request(
    device_id: str, method: str, path: str, timestamp: str, nonce: str, body: bytes
) -> bytes:
    """The exact bytes an agent signs. Agents in every language must match this."""
    digest = hashlib.sha256(body).hexdigest()
    return "\n".join(
        ["SENTINELX-V1", device_id, method.upper(), path, timestamp, nonce, digest]
    ).encode()


def load_device_key(pem: str) -> ec.EllipticCurvePublicKey:
    """Accept only P-256: the strongest curve every Android hardware keystore supports."""
    try:
        key = serialization.load_pem_public_key(pem.encode())
    except (ValueError, TypeError) as exc:
        raise ValueError("public key is not valid PEM") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("public key must be ECDSA P-256")
    return key


def key_fingerprint(key: ec.EllipticCurvePublicKey) -> str:
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def verify_signature(key: ec.EllipticCurvePublicKey, signature: bytes, message: bytes) -> bool:
    try:
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True
