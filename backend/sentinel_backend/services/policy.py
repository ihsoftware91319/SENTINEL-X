"""Decides what may be changed on a computer. Fixed rules: no AI, no score and no exceptions.

Every change passes `refusal` three times: when it is asked for, when the owner approves it and when
the computer collects it. The agent then applies its own, stricter copy of these rules.

No policy can approve a change. The optional ones only prepare a request for the owner.
"""

import re
from dataclasses import dataclass
from typing import Any

from sentinel_core.rules import plain, public_address
from sqlalchemy.orm import Session

from ..models import (
    ActionKind,
    CapabilityStatus,
    Device,
    DeviceCapability,
    Platform,
    SecurityPolicy,
)

Target = dict[str, Any]

BLOCKS = {ActionKind.BLOCK_ADDRESS, ActionKind.BLOCK_PORT, ActionKind.BLOCK_PROGRAM}

# Windows gets its network address through these. A block would cut the computer off.
_NEEDED_UDP = {67, 68, 546, 547}
_PROTECTED = re.compile(r"^[a-z]:\\windows\\|\\(?:windows defender|sentinel-?x)[^\\]*\\")


@dataclass(frozen=True)
class Policy:
    name: str
    about: str
    default: bool


SUGGEST_ADDRESS, SUGGEST_FIREWALL = "suggest_address", "suggest_firewall"
POLICIES = {
    SUGGEST_ADDRESS: Policy(
        "Suggest blocking known malicious addresses",
        "When a threat database you turned on lists an address as malicious and your computer was "
        "in contact with it, a block is prepared.",
        True,
    ),
    SUGGEST_FIREWALL: Policy(
        "Suggest turning Windows Firewall back on",
        "When the firewall is off for a type of network, turning it on is prepared.",
        True,
    ),
}


def enabled(db: Session, policy: str) -> bool:
    row = db.get(SecurityPolicy, policy)
    return row.enabled if row else POLICIES[policy].default


def refusal(db: Session, device: Device, kind: str, target: Target, server_port: int) -> str | None:
    """Why this change is not allowed, or None when the owner may approve it."""
    if device.status != "active":
        return "This device has been revoked."
    if device.platform != Platform.WINDOWS:
        return "Only the firewall of a Windows computer can be changed."
    found = db.get(DeviceCapability, (device.id, "firewall.manage"))
    if found is None or kind not in found.data.get("actions", []):
        return "Update the agent on this computer first. The one it runs cannot do this."
    if found.status != CapabilityStatus.AVAILABLE:
        return "Start the agent on this computer as administrator first."

    if kind == ActionKind.BLOCK_ADDRESS and public_address(target["address"]) is None:
        return (
            "Only a single address on the internet can be blocked. Blocking one in your home "
            "network could cut the computer off."
        )
    if kind == ActionKind.BLOCK_PORT:
        if target["protocol"] == "udp" and target["port"] in _NEEDED_UDP:
            return "Windows needs this port to join a network."
        if target["port"] == server_port:
            return "Your devices report to SENTINEL X through this port."
    if kind == ActionKind.BLOCK_PROGRAM and _PROTECTED.search(plain(target["path"])):
        return "Parts of Windows, Microsoft Defender and SENTINEL X cannot be blocked."
    return None


def title(kind: str, target: Target) -> str:
    match kind:
        case ActionKind.BLOCK_ADDRESS:
            return f"Block {target['address']}"
        case ActionKind.BLOCK_PORT:
            return f"Block incoming {target['protocol'].upper()} port {target['port']}"
        case ActionKind.BLOCK_PROGRAM:
            return f"Keep {target['path'].rsplit(chr(92), 1)[-1]} off the network"
        case ActionKind.FIREWALL_ON:
            return f"Turn on the firewall for {target['profile']} networks"
        case _:
            return f"Undo: {target['title']}"


def effects(kind: str, target: Target) -> list[str]:
    """What the owner should know before approving."""
    undo = "You can undo this here at any time."
    match kind:
        case ActionKind.BLOCK_ADDRESS:
            return [
                f"Adds two rules to Windows Firewall, so nothing on this computer can connect to "
                f"{target['address']} and it cannot connect to this computer.",
                "One address can serve many websites, so an unrelated site may stop loading.",
                undo,
            ]
        case ActionKind.BLOCK_PORT:
            name = f"{target['protocol'].upper()} port {target['port']}"
            return [
                f"Adds a rule to Windows Firewall, so other devices can no longer connect to "
                f"{name} on this computer. Programs on this computer can still use it.",
                "If you share files, print or use Remote Desktop through this port from another "
                "device, that stops working.",
                undo,
            ]
        case ActionKind.BLOCK_PROGRAM:
            return [
                f"Adds two rules to Windows Firewall, so {target['path']} can neither connect to "
                "the network nor be reached from it.",
                "It does not remove or stop the program. If it moves to another folder, for "
                "example through an update, the rules no longer apply to it.",
                undo,
            ]
        case ActionKind.FIREWALL_ON:
            return [
                "Turns Windows Firewall on for this type of network. Your existing rules apply "
                "again.",
                "A program that other devices connect to may stop working until Windows allows it.",
                "SENTINEL X cannot turn the firewall off. If you ever need that, use Windows "
                "Security.",
            ]
        case _:
            return ["Removes the rules that SENTINEL X added for this. No other rule is touched."]
