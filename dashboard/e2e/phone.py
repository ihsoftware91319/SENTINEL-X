"""A stand-in for a phone whose app checks itself: enrolls, says what it checked, sends one event."""

import re
import sys
from datetime import UTC, datetime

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
now = datetime.now(UTC).isoformat()
client.send("PUT", "capabilities", {"agent_version": "0.7.0", "capabilities": [
    {"key": "guard.local", "status": "LIMITED", "detail": "Stand-in.", "data": {
        "checked_at": at, "read": ["12 added apps", "screen lock"],
        "missing": ["added certificates: Android denied access"],
        "rules": ["An app without an icon has sensitive permissions"]}},
    {"key": "security.config", "status": "AVAILABLE", "detail": "Stand-in.",
     "data": {"screen_lock": True}},
    {"key": "presence.estimate", "status": "AVAILABLE", "detail": "Stand-in.", "data": {
        "state": "unusual_movement", "confidence": 25, "at": now, "running": True, "reasons": [
            {"text": "Starting point, without any sign", "points": 40},
            {"text": "Unlocked 2 hours ago", "points": 15},
            {"text": "Your Bluetooth device disconnected 14 minutes ago. That alone means little",
             "points": -10},
            {"text": "Carried away after a long rest, and not unlocked for 12 minutes",
             "points": -20}]}},
    {"key": "theft.guard", "status": "AVAILABLE", "detail": "Stand-in.", "data": {
        "phase": "off", "sound": True, "last": {
            "from": "2026-12-23T06:00:00Z", "to": "2026-12-23T08:30:00Z", "ended": "unlocked",
            "battery_from": 90, "battery_to": 86, "charged": False, "alarms": 1}}},
    {"key": "agent.drill", "status": "AVAILABLE", "detail": "Stand-in.", "data": {
        "at": now, "warnings": [], "left": [], "results": [
            {"id": "spy_app", "name": "A hidden app that reads your messages and listens",
             "outcome": "caught", "detail": "Stand-in."},
            {"id": "tag", "name": "A hidden AirTag travels with you", "outcome": "missed",
             "detail": "Bluetooth is off, so tags cannot be heard.", "fix": "BLUETOOTH"}]}},
]})  # fmt: skip
client.send("POST", "heartbeat", {"battery_percent": 80})
client.send("POST", "events", {"events": [{
    "fingerprint": "ab" * 32, "rule": "app.hidden", "level": "suspicious", "evidence": "INFERRED",
    "title": "Torch has no icon but may use sensitive data", "reason": "Stand-in.",
    "action": "Uninstall it.", "facts": [{"label": "App", "value": "com.example.torch"}],
    "seen": [], "subjects": ["app:com.example.torch"],
    "first_at": at, "last_at": at, "noticed_at": at,
}, {
    "fingerprint": "cd" * 32, "rule": "theft.moved", "level": "suspicious", "evidence": "INFERRED",
    "title": "The guarded phone was moved", "reason": "Stand-in.",
    "action": "If it was you, say so.", "facts": [{"label": "Alarms", "value": "1"}],
    "seen": [], "subjects": [], "first_at": at, "last_at": at, "noticed_at": at,
}]})  # fmt: skip
