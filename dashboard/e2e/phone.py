"""A stand-in for a phone whose app checks itself: enrolls, says what it checked, sends one event."""

import re
import sys

from cryptography.hazmat.primitives.asymmetric import ec
from sentinel_agent.client import Client

server, code = sys.argv[1:]
assert re.match(r"http://127\.0\.0\.1:", server), "only for the test backend"
key = ec.generate_private_key(ec.SECP256R1())
client = Client(server, key)
phone = client.send("POST", "enroll", {
    "code": code, "name": "Stand-in phone", "platform": "android", "agent_version": "0.7.0",
    "os_version": "Android (stand-in)", "public_key": client.public_key_pem(),
    "key_storage": "test",
})  # fmt: skip
client = Client(server, key, phone["device_id"], server_key=phone["server_key"])
at = "2026-12-23T10:00:00Z"
client.send("PUT", "capabilities", {"agent_version": "0.7.0", "capabilities": [
    {"key": "guard.local", "status": "LIMITED", "detail": "Stand-in.", "data": {
        "checked_at": at, "read": ["12 added apps", "screen lock"],
        "missing": ["added certificates: Android denied access"],
        "rules": ["An app without an icon has sensitive permissions"]}},
    {"key": "security.config", "status": "AVAILABLE", "detail": "Stand-in.",
     "data": {"screen_lock": True}},
]})  # fmt: skip
client.send("POST", "heartbeat", {"battery_percent": 80})
client.send("POST", "events", {"events": [{
    "fingerprint": "ab" * 32, "rule": "app.hidden", "level": "suspicious", "evidence": "INFERRED",
    "title": "Torch has no icon but may use sensitive data", "reason": "Stand-in.",
    "action": "Uninstall it.", "facts": [{"label": "App", "value": "com.example.torch"}],
    "seen": [], "subjects": ["app:com.example.torch"],
    "first_at": at, "last_at": at, "noticed_at": at,
}]})  # fmt: skip
