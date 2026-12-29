"""Words that the rules, the backend and the agent share."""

from enum import StrEnum


class EvidenceClass(StrEnum):
    """Where a displayed fact came from. Never optional, never defaulted by the UI."""

    REAL_OBSERVATION = "REAL_OBSERVATION"
    EXTERNAL_INTEL = "EXTERNAL_INTEL"
    INFERRED = "INFERRED"
    DEMO = "DEMO"


class InventoryKind(StrEnum):
    PROCESSES = "processes"
    CONNECTIONS = "connections"
    SERVICES = "services"
    STARTUP = "startup"
    SOFTWARE = "software"
    SECURITY_LOG = "security_log"
    DEFENDER = "defender"
    FIREWALL = "firewall"
    PRIVACY = "privacy"
    NAMES = "names"
    NEIGHBORS = "neighbors"
    HARDWARE = "hardware"


class ThreatLevel(StrEnum):
    """MALICIOUS needs a match in a threat database or a serious detection by Microsoft Defender.

    The project's own rules about behaviour give at most SUSPICIOUS.
    """

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    UNUSUAL = "unusual"


class EventState(StrEnum):
    OPEN = "open"
    # The owner recognised it. Repeats stay quiet.
    EXPECTED = "expected"
    # The owner dealt with it. It opens again if it comes back.
    RESOLVED = "resolved"
